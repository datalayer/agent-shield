# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The decision API: one tool call in, *allow*, *deny*, *ask* or *defer* out, with its reason and its record.

``Shield.decide(principal, run_as, agent, session, call)`` is the one thing a
host calls before a tool runs. It is synchronous and decides **in memory**,
from what it is handed: the agent's Rules and the action tables
(:class:`AgentSnapshot`), the session's rules, switches, documents in force
and approvals given in advance (:class:`SessionSnapshot`). It makes no
network call and reads no policy source; a host refreshes its snapshots in
the background and passes the latest.

The order:

1. the agent's **Rules** (:mod:`agent_shield.rules`) say what the call does
   and one of four behaviours; an unknown tool is left to the person;
2. the conversation's **switches** and the **session's rules** tighten it;
3. **who the turn is for** narrows it: a visitor only reads and nobody is
   asked for them; nobody is asked from a channel; with nobody present, what
   acts is done only when a rule of the agent's own says so;
4. *do it if I asked* is done when an **approval given in advance** covers
   the call; *ask me first* is done when the person **approved the tool for
   this conversation** — a standing approval, found by its binding;
5. the **mediator** (:mod:`agent_shield.aarm`) puts the result beside the
   documents in force — the organization's, the teams' — and what the
   session accumulated: the strictest stands, and it writes the signed,
   chained receipt.

**Fail closed.** Any error on the way — a rule that cannot be read, a
snapshot that is missing, a mediator that cannot sign, an audit record that
cannot be kept — is a ``deny`` with a sentence. Every decision has an audit
record (:attr:`Decision.record`), handed to the host's sink; with no record
there is no call.

``ask`` carries the :class:`~agent_shield.approvals.model.ApprovalRequest`:
bound to the call, its scope said. :meth:`Shield.asked` files it, asks
through the host's :class:`~agent_shield.host.Approver` and settles;
:meth:`Shield.settle` takes an answer the host brought itself. ``defer``
carries the mediator's deferral, resolved from outside the session.
"""

from __future__ import annotations

import asyncio
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from agent_shield.aarm.deferral import Deferrals, MemoryDeferrals
from agent_shield.aarm.mediator import DEFER, STEP_UP, AgentIdentity, Mediator, Outcome
from agent_shield.aarm.receipts import ReceiptLog, Signer
from agent_shield.approvals.model import (
    APPROVED,
    CALL,
    EXPIRED,
    MAX_WAIT_SECONDS,
    PENDING,
    PERSON,
    REJECTED,
    SCOPES,
    TOOL,
    USED,
    VISITOR,
    WAIT_SECONDS,
    Answer,
    AnswerRefused,
    ApprovalError,
    ApprovalRequest,
    Principal,
    ToolRef,
    binding_of,
    new_request,
)
from agent_shield.approvals.model import CHANNEL as CHANNEL_KIND
from agent_shield.approvals.store import ApprovalStore, MemoryApprovals
from agent_shield.policy.authorize import Authorization, AuthorizeHook, EvaluationRequest, Subject
from agent_shield.policy.decide import Context
from agent_shield.policy.model import Action, Policy, Rule
from agent_shield.rules.advance import AdvanceApproval, covering
from agent_shield.rules.bridge import SHIELD_LABEL, agent_document, shield_class
from agent_shield.rules.engine import (
    ASK_FIRST,
    DO_IT,
    IF_ASKED,
    LEAVE_TO_ME,
    SESSION_RULE,
    ActionTables,
    RuleDecision,
    RulesSpec,
    decision_for,
    is_read_only,
)
from agent_shield.rules.session import tightened
from agent_shield.rules.switches import ConversationSwitches, must_ask, switched_off

ALLOW, DENY, ASK, DEFERRED = "allow", "deny", "ask", "defer"
VERDICTS: tuple[str, ...] = (ALLOW, DENY, ASK, DEFERRED)

#: Where a tool call is made from.
ORIGINS: tuple[str, ...] = ("model", "code", "mention", "attached", "subagent")

#: Which layer decided, as a decision says it (``by``).
RULES = "rules"
SWITCH = "switch"
WHO = "who"
ADVANCE = "approved_in_advance"
STANDING = "standing_approval"
POLICY = "policy"
PERSON_ANSWER = "person"
SHIELD = "shield"

#: Who refuses, as a receipt names the authorizer of a final refusal.
SHIELD_AUTHORIZER = "agent-shield"

#: How many sessions' mediators a Shield holds; the oldest goes first.
SESSIONS_HELD = 512


class ShieldError(ValueError):
    """What the Shield was handed cannot be decided from, in a sentence: the call is refused."""


class CallRefused(PermissionError):
    """A call that is not made, with the decision that says why."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


@dataclass(frozen=True)
class ToolCall:
    """One tool call, as the host sees it before it runs."""

    name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    server: str | None = None
    """The MCP server the tool is of; ``None`` for a tool of the host's or the agent's own."""

    definition: str = ""
    """The hash of the tool's definition (``definition_hash``). A call that asks without one is refused:
    an approval is for a definition."""

    annotations: Mapping[str, Any] | None = None
    origin: str = "model"
    call_id: str = ""
    classes: Sequence[str] | None = None
    """What the call does, when the host knows better than the tables (a tool met at run time that says it)."""

    runs_code: bool = False
    resource: str | None = None
    """What an authorizer is asked about, as ``type:id``, when it is not the tool."""

    approval_scope: str = TOOL
    """What approving it covers when the Rules ask: ``tool`` (the tool, for the rest of the session) or
    ``call`` (this call alone)."""

    @property
    def ref(self) -> str:
        return f"{self.server}.{self.name}" if self.server else self.name


@dataclass(frozen=True)
class AgentSnapshot:
    """The agent, as much of it as a decision reads."""

    uid: str
    spec: RulesSpec
    """Its Rules and connections; an agent made with none is ``PlainSpec`` with its servers."""

    tables: ActionTables
    role: str = "agent"
    privileges: tuple[str, ...] = ()


@dataclass(frozen=True)
class SessionSnapshot:
    """The session, as much of it as a decision reads: what the host held when the call came."""

    uid: str
    documents: Sequence[Policy] | None
    """The documents in force above the agent (the organization's, the teams', a local file's).
    ``None`` says they could not be read: nothing is decided without them."""

    rules: Sequence[Rule] = ()
    """The rules a person added to the session (``SessionRules.of``)."""

    switches: ConversationSwitches | None = None
    advance: Sequence[AdvanceApproval] = ()
    """What the person approved in advance, as the host last read it; empty when it could not."""

    attended: bool = True
    """Whether somebody is there: with nobody, what acts is done only by a rule of the agent's own."""

    intent: str = ""
    """What the session was asked first, in the person's words."""

    workspace: str = ""


@dataclass(frozen=True)
class Decision:
    """What the Shield decided of one call."""

    verdict: str
    """``allow``, ``deny``, ``ask`` or ``defer``."""

    reason: str
    """Why, in a sentence a person reads."""

    rule: str
    """The rule that decided, in its author's words; empty when none did."""

    by: str
    """Which layer decided: the Rules, a switch, who the turn is for, an approval, a policy document, the Shield."""

    arguments: Mapping[str, Any]
    """The arguments as the call must run: the call's own, or modified by a document."""

    record: Mapping[str, Any]
    """The audit record: who, what, the decision and why — with the receipt's id when one was signed."""

    receipt: Mapping[str, Any] | None = None
    """The signed, chained receipt of the mediator; ``None`` only for a refusal made before it could be reached."""

    approval: ApprovalRequest | None = None
    """For ``ask``: what a person is asked, bound to this call, with who may answer and until when."""

    deferral: Mapping[str, Any] | None = None
    """For ``defer``: the mediator's deferral, resolved from outside the session."""

    behaviour: str = LEAVE_TO_ME
    classes: tuple[str, ...] = ()
    _held: Any = field(default=None, repr=False, compare=False)

    @property
    def goes_on(self) -> bool:
        return self.verdict == ALLOW

    @property
    def waits(self) -> bool:
        return self.verdict in (ASK, DEFERRED)


@dataclass
class _Held:
    """What a decision that waits needs to be settled: the mediator's own."""

    mediator: Mediator
    outcome: Outcome
    context: Context
    policies: list[Policy]
    said: dict[str, Any]


class SessionMediators:
    """The mediator of each session of one agent, made at its first call and held while it is used."""

    def __init__(
        self,
        *,
        signer: Callable[[], Signer],
        receipts: Callable[[], ReceiptLog],
        deferrals: Callable[[], Deferrals] = MemoryDeferrals,
        telemetry_labels: Mapping[str, Any] | None = None,
        held: int = SESSIONS_HELD,
    ) -> None:
        self._signer = signer
        self._receipts = receipts
        self._deferrals = deferrals
        self._labels = dict(telemetry_labels or {"host": "agent-shield"})
        self._held: OrderedDict[tuple[str, str], Mediator] = OrderedDict()
        self._most = held

    def of(self, agent: AgentIdentity, session: str) -> Mediator:
        key = (agent.id, session)
        held = self._held.get(key)
        if held is not None:
            self._held.move_to_end(key)
            return held
        mediator = Mediator(
            signer=self._signer(),
            agent=agent,
            receipts=self._receipts(),
            session_id=session,
            deferrals=self._deferrals(),
            telemetry_labels=self._labels,
        )
        mediator.carry(SHIELD_LABEL)
        self._held[key] = mediator
        while len(self._held) > self._most:
            self._held.popitem(last=False)
        return mediator

    def forget(self, agent: str, session: str) -> None:
        self._held.pop((agent, session), None)


def _now() -> datetime:
    return datetime.now(timezone.utc)


@lru_cache(maxsize=1024)
def _call_document(verdict: str, action_class: str, rule: str, final: bool) -> Policy:
    """A call's own document, kept: the same few are read at every call, and never changed."""
    return agent_document(verdict, action_class, rule, final=final)


class Shield:
    """Decides every tool call of a host. One per process; it holds each session's mediator and nothing else.

    Parameters
    ----------
    signer : Callable[[], Signer]
        The agent's key, for the receipts (asked once per session).
    receipts : Callable[[], ReceiptLog]
        The log the receipts are chained in.
    approvals : ApprovalStore
        Where approvals are kept; in memory unless the host gives its own.
    authorize : AuthorizeHook, optional
        The authorizer the documents send some classes to. With none, every
        class a document names under ``authorize`` is refused.
    audit : Callable[[Mapping], None], optional
        The sink of every decision's record (``Host.record``). When it
        raises, the call is refused.
    deferrals : Callable[[], Deferrals]
        Where the mediator keeps what it defers.
    """

    def __init__(
        self,
        *,
        signer: Callable[[], Signer],
        receipts: Callable[[], ReceiptLog],
        approvals: ApprovalStore | None = None,
        authorize: AuthorizeHook | None = None,
        audit: Callable[[Mapping[str, Any]], None] | None = None,
        deferrals: Callable[[], Deferrals] = MemoryDeferrals,
        telemetry_labels: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self.approvals: ApprovalStore = approvals if approvals is not None else MemoryApprovals()
        self.mediators = SessionMediators(
            signer=signer, receipts=receipts, deferrals=deferrals, telemetry_labels=telemetry_labels
        )
        self._authorize = authorize
        self._audit = audit
        self._clock = clock

    # -- deciding ------------------------------------------------------------

    def decide(
        self,
        *,
        principal: Principal,
        run_as: str,
        agent: AgentSnapshot,
        session: SessionSnapshot,
        call: ToolCall,
    ) -> Decision:
        """Decide one call (see the module). Never raises: what cannot be decided or recorded is a ``deny``."""
        said = self._said(principal, run_as, agent, session, call)
        try:
            decision = self._decide(principal, run_as, agent, session, call, said)
        except Exception as error:
            decision = self._undecided(agent, session, call, said, error)
        return self._recorded(decision)

    @staticmethod
    def _said(principal: Any, run_as: Any, agent: Any, session: Any, call: Any) -> dict[str, Any]:
        """The start of the audit record: who, what and where, whatever was handed in."""
        arguments = getattr(call, "arguments", None)
        return {
            "id": uuid.uuid4().hex,
            "principal": {
                "uid": str(getattr(principal, "uid", "") or ""),
                "kind": str(getattr(principal, "kind", "") or ""),
                "account_uid": str(getattr(principal, "account_uid", "") or ""),
                "agent_uid": str(getattr(principal, "agent_uid", "") or ""),
                "credential": str(getattr(principal, "credential", "") or ""),
            },
            "run_as": str(run_as or ""),
            "agent": str(getattr(agent, "uid", "") or ""),
            "session": str(getattr(session, "uid", "") or ""),
            "tool": str(getattr(call, "ref", "") or ""),
            "server": getattr(call, "server", None),
            "definition": str(getattr(call, "definition", "") or ""),
            "origin": str(getattr(call, "origin", "") or ""),
            "call_id": str(getattr(call, "call_id", "") or ""),
            "argument_names": sorted(str(key) for key in arguments) if isinstance(arguments, Mapping) else [],
        }

    def _decide(  # noqa: C901
        self,
        principal: Principal,
        run_as: str,
        agent: AgentSnapshot,
        session: SessionSnapshot,
        call: ToolCall,
        said: dict[str, Any],
    ) -> Decision:
        if not isinstance(principal, Principal):
            raise ShieldError("nobody the turn is for was named")
        for name, value in (
            ("the account the agent is run as", run_as),
            ("the agent", agent.uid),
            ("the session", session.uid),
            ("the tool", call.name),
        ):
            if not value or not isinstance(value, str):
                raise ShieldError(f"{name} was not named")
        if call.origin not in ORIGINS:
            raise ShieldError(f"a call comes from one of {', '.join(ORIGINS)}, not {call.origin!r}")
        if call.approval_scope not in SCOPES:
            raise ShieldError(f"an approval covers one of {', '.join(SCOPES)}, not {call.approval_scope!r}")
        if not isinstance(call.arguments, Mapping):
            raise ShieldError("the call's arguments are not a mapping")
        if session.documents is None:
            raise ShieldError("the policies in force could not be read")

        # 1. The agent's Rules.
        ruled = decision_for(agent.spec, call.ref, tables=agent.tables, arguments=call.arguments, classes=call.classes)
        behaviour, by, rule, reason = ruled.behaviour, RULES, ruled.rule, ruled.sentence
        forced = False

        # 2. What the conversation switched, then the session's rules: they only tighten.
        if call.server and switched_off(session.switches, call.server, call.name):
            behaviour, by = LEAVE_TO_ME, SWITCH
            reason = f"`{call.ref}` is switched off in this conversation."
        elif call.server and must_ask(session.switches, call.server, call.name) and behaviour in (DO_IT, IF_ASKED):
            behaviour, by, forced = ASK_FIRST, SWITCH, True
            reason = f"You said `{call.ref}` asks first in this conversation."
        tighter, session_rule = tightened(session.rules, ruled.classes, behaviour)
        if session_rule is not None:
            behaviour, by, rule = tighter, SESSION_RULE, session_rule
            reason = replace(ruled, behaviour=behaviour, because=SESSION_RULE, rule=session_rule).sentence

        # 3. Who the turn is for.
        if behaviour != LEAVE_TO_ME:
            refusal = self._nobody_to_ask(principal, session, call, ruled, behaviour)
            if refusal:
                behaviour, by, reason = LEAVE_TO_ME, WHO, refusal
        final = behaviour == LEAVE_TO_ME

        # 4. Approved in advance, or for this conversation.
        verdict = {DO_IT: ALLOW, IF_ASKED: ASK, ASK_FIRST: ASK, LEAVE_TO_ME: DENY}[behaviour]
        standing = None
        if behaviour == IF_ASKED and not forced:
            approved = covering(session.advance, agent.uid, ruled, call.arguments, now=self._clock())
            if approved is not None:
                verdict, by, reason = ALLOW, ADVANCE, approved.sentence
                said["approved_in_advance"] = approved.uid
        if verdict == ASK and not forced and principal.kind == PERSON and call.definition:
            standing = self.approvals.standing(
                self._binding(TOOL, principal, run_as, agent, session, call, ruled), now=self._clock()
            )
            if standing is not None:
                verdict, by, reason = ALLOW, STANDING, standing.sentence
                said["standing_approval"] = standing.id

        # 5. The mediator: the documents in force, the session's context, the receipt.
        action_class = shield_class(ruled.classes, runs_code=call.runs_code)
        action = Action(
            kind="mcp" if call.server else "tool",
            action_class=action_class,
            title=f"`{call.ref}`",
            tool=f"{call.server}___{call.name}" if call.server else call.name,
            input=dict(call.arguments),
            resource=call.resource,
        )
        policies = [*session.documents, _call_document(verdict, action_class, rule or "the agent's rules", final)]
        subject = Subject(type=principal.kind, id=principal.uid)
        context = Context(
            workspace=session.workspace,
            session_id=session.uid,
            subject=subject,
            authorize=self._authorizer(reason if final else None, by),
            now=self._clock(),
        )
        mediator = self.mediators.of(
            AgentIdentity(id=agent.uid, role=agent.role, privileges=tuple(agent.privileges)), session.uid
        )
        mediator.requester = subject
        mediator.delegation = ({"type": "account", "id": run_as, "relation": "run_as"},)
        if session.intent:
            mediator.state_intent(session.intent)
        outcome = mediator.evaluate(action, context, policies, annotations=call.annotations)
        if outcome.receipt is None:
            raise ShieldError("the decision could not be receipted")
        held = _Held(mediator, outcome, context, policies, said)
        said.update(classes=list(ruled.classes), action_class=action_class, because=ruled.because)

        if outcome.goes_on:
            arguments = dict(outcome.action.input or {}) if outcome.modifications else call.arguments
            return self._decision(ALLOW, reason, rule, by, arguments, held, ruled, behaviour=DO_IT)
        if outcome.decision == STEP_UP:
            if verdict == ASK:
                scope = call.approval_scope if principal.kind == PERSON and not forced else CALL
            else:
                # The agent would do it; a document, the session's drift or its context asks: this call alone.
                scope, by, rule = CALL, POLICY, outcome.context_rule or outcome.base.rule or rule
                reason = outcome.sentence
            unasked = ""
            request = None
            if principal.kind in (VISITOR, CHANNEL_KIND) or not session.attended:
                unasked = "nobody is there to ask"
            else:
                try:
                    request = new_request(
                        scope,
                        asker=principal,
                        run_as=run_as,
                        agent=agent.uid,
                        session=session.uid,
                        tool=ToolRef(name=call.name, server=call.server or "", definition=call.definition),
                        arguments=call.arguments,
                        classes=ruled.classes,
                        reason=reason,
                        rule=rule,
                        call_id=call.call_id,
                        wait_seconds=min(outcome.timeout_seconds or WAIT_SECONDS, MAX_WAIT_SECONDS),
                        now=self._clock(),
                    )
                except ApprovalError as error:
                    unasked = f"it cannot be asked ({error})"
            if request is None:
                # The step-up is closed as unanswered: nothing is left waiting that nobody can answer.
                refused = mediator.step_up_resolved(outcome, None, by=SHIELD, context=context, policies=policies)
                held = _Held(mediator, refused, context, policies, said)
                return self._decision(
                    DENY, f"`{call.ref}` waits for a person, and {unasked}: it did nothing.", rule, WHO, {}, held, ruled
                )
            return self._decision(
                ASK, reason, rule, by, call.arguments, held, ruled, behaviour=ASK_FIRST, approval=request
            )
        if outcome.decision == DEFER:
            return self._decision(
                DEFERRED, outcome.sentence, rule, POLICY, call.arguments, held, ruled, behaviour=ASK_FIRST
            )
        if verdict != DENY:
            by, reason = POLICY, outcome.sentence
            rule = outcome.context_rule or outcome.base.rule or rule
        return self._decision(DENY, reason, rule, by, {}, held, ruled)

    @staticmethod
    def _nobody_to_ask(
        principal: Principal, session: SessionSnapshot, call: ToolCall, ruled: RuleDecision, behaviour: str
    ) -> str:
        """Why a turn that is nobody's to ask does not make a call, or ``""``."""
        if principal.kind == VISITOR:
            if not is_read_only(ruled.classes):
                return (
                    f"Without an account it only reads: `{call.ref}` would do more than read, "
                    "so it asked nobody and did nothing."
                )
            if behaviour != DO_IT:
                return f"Without an account nobody is asked: `{call.ref}` waits for a person, so it did nothing."
        if principal.kind == CHANNEL_KIND and behaviour == ASK_FIRST:
            return f"Nobody is asked from a channel: `{call.ref}` waits for a person, so it did nothing."
        if not session.attended and any(item != "read" for item in ruled.classes) and not ruled.rule:
            does = " and ".join(ruled.classes) or "act"
            return f"Nobody is there, and no rule of the agent's own says `{call.ref}` may {does}: it did nothing."
        return ""

    def _authorizer(self, refusal: str | None, by: str) -> AuthorizeHook:
        """The authorize hook of one call: the Shield's final refusal first, then the host's authorizer."""
        host = self._authorize

        def ask(request: EvaluationRequest) -> Authorization:
            if refusal is not None:
                return Authorization(verdict="deny", reason=refusal, authorizer=f"{SHIELD_AUTHORIZER}:{by}")
            if host is not None:
                return host(request)
            return Authorization(verdict="deny", reason="no authorizer is configured", authorizer=SHIELD_AUTHORIZER)

        return ask

    @staticmethod
    def _binding(
        scope: str,
        principal: Principal,
        run_as: str,
        agent: AgentSnapshot,
        session: SessionSnapshot,
        call: ToolCall,
        ruled: RuleDecision,
    ) -> str:
        return binding_of(
            scope,
            asker=principal,
            run_as=run_as,
            agent=agent.uid,
            session=session.uid,
            tool=ToolRef(name=call.name, server=call.server or "", definition=call.definition),
            arguments=call.arguments,
            classes=ruled.classes,
        )

    def _decision(
        self,
        verdict: str,
        reason: str,
        rule: str,
        by: str,
        arguments: Mapping[str, Any],
        held: _Held,
        ruled: RuleDecision | None,
        *,
        behaviour: str = LEAVE_TO_ME,
        approval: ApprovalRequest | None = None,
    ) -> Decision:
        outcome = held.outcome
        record = {
            **held.said,
            "verdict": verdict,
            "reason": reason,
            "rule": rule,
            "by": by,
            "at": self._clock().isoformat(timespec="milliseconds"),
            "receipt": outcome.id,
            "aarm": outcome.decision,
        }
        if approval is not None:
            record["approval"] = {"id": approval.id, "scope": approval.scope, "binding": approval.binding}
        if outcome.deferral is not None and verdict == DEFERRED:
            record["deferral"] = outcome.deferral.get("id")
        return Decision(
            verdict=verdict,
            reason=reason,
            rule=rule,
            by=by,
            arguments=arguments,
            record=record,
            receipt=outcome.receipt,
            approval=approval,
            deferral=outcome.deferral if verdict == DEFERRED else None,
            behaviour=behaviour,
            classes=tuple(ruled.classes) if ruled is not None else (),
            _held=held,
        )

    def _undecided(self, agent: Any, session: Any, call: Any, said: dict[str, Any], error: BaseException) -> Decision:
        """The refusal of what could not be decided: receipted when the session's mediator can be reached."""
        tool = said.get("tool") or "the call"
        why = str(error) if isinstance(error, ShieldError) else f"{type(error).__name__}: {error}"
        reason = f"`{tool}` was not made: the Shield could not decide it ({why}). Nothing goes on undecided."
        receipt = None
        try:
            mediator = self.mediators.of(AgentIdentity(id=str(agent.uid)), str(session.uid))
            refused = mediator.refused(
                Action(kind="tool", action_class="write", title=f"`{tool}`"), f"the Shield could not decide it ({why})"
            )
            receipt = refused.receipt
        except Exception:
            receipt = None
        record = {
            **said,
            "verdict": DENY,
            "reason": reason,
            "rule": "",
            "by": SHIELD,
            "failed": True,
            "at": self._clock().isoformat(timespec="milliseconds"),
            "receipt": str(receipt["id"]) if receipt else None,
        }
        return Decision(verdict=DENY, reason=reason, rule="", by=SHIELD, arguments={}, record=record, receipt=receipt)

    def _recorded(self, decision: Decision) -> Decision:
        """Hand the record to the host's sink; a record that cannot be kept refuses the call."""
        if self._audit is None:
            return decision
        try:
            self._audit(decision.record)
        except Exception as error:
            if decision.verdict == DENY:
                return decision
            reason = (
                f"`{decision.record.get('tool') or 'the call'}` was not made: its decision could not be "
                f"recorded ({type(error).__name__}: {error}). Nothing goes on unrecorded."
            )
            record = {**decision.record, "verdict": DENY, "reason": reason, "by": SHIELD, "failed": True}
            return replace(
                decision, verdict=DENY, reason=reason, by=SHIELD, arguments={}, record=record, approval=None, _held=None
            )
        return decision

    # -- settling ------------------------------------------------------------

    async def settle(self, decision: Decision, answer: Answer | Mapping[str, Any] | None) -> Decision:
        """The decision once what it waited for came: a person's answer, a deferral's resolution, or nothing.

        For ``ask``, ``answer`` is an :class:`Answer` — or ``None`` when
        nobody answered in time, a ``deny``. The answer is put to the
        approvals store, which refuses whoever may not give it: then
        :class:`AnswerRefused` is raised and the approval still waits. An
        approval is used here, once.

        For ``defer``, ``answer`` is the resolved deferral (the mediator's
        store's row), or ``None``.

        Anything else that fails is a ``deny``.
        """
        held: _Held | None = decision._held
        if held is None or not decision.waits:
            raise ShieldError("only a decision that waits is settled")
        try:
            settled = self._settle(decision, held, answer)
        except AnswerRefused:
            raise
        except Exception as error:
            settled = self._unsettled(
                decision, held, f"its answer could not be settled ({type(error).__name__}: {error})"
            )
        return self._recorded(settled)

    def _unsettled(self, decision: Decision, held: _Held, why: str) -> Decision:
        """The refusal of a decision that waited and could not be settled, with its receipt."""
        refused = held.mediator.refused(held.outcome.original, why, held.policies)
        return self._decision(
            DENY,
            f"`{held.said.get('tool')}` was not made: {why}.",
            decision.rule,
            SHIELD,
            {},
            _Held(held.mediator, refused, held.context, held.policies, {**held.said, "failed": True}),
            None,
        )

    def _settle(  # noqa: C901
        self, decision: Decision, held: _Held, answer: Answer | Mapping[str, Any] | None
    ) -> Decision:
        mediator, context, policies = held.mediator, held.context, held.policies
        said = {**held.said, "settles": decision.record.get("id"), "id": uuid.uuid4().hex}
        classes = decision.classes

        def done(outcome: Outcome, by: str, reason: str | None = None) -> Decision:
            now_held = _Held(mediator, outcome, context, policies, said)
            ruled = RuleDecision(decision.behaviour, str(said.get("tool")), classes, "")
            if not outcome.goes_on:
                return self._decision(DENY, reason or outcome.sentence, decision.rule, by, {}, now_held, ruled)
            arguments = dict(outcome.action.input or {}) if outcome.modifications else decision.arguments
            return self._decision(
                ALLOW, reason or outcome.sentence, decision.rule, by, arguments, now_held, ruled, behaviour=DO_IT
            )

        if decision.verdict == DEFERRED:
            if answer is None:
                raise ShieldError("the deferral was not resolved")
            if not isinstance(answer, Mapping):
                raise ShieldError("a deferral is settled by its resolution")
            return done(mediator.deferral_resolved(held.outcome, answer, context=context, policies=policies), POLICY)

        request = decision.approval
        if request is None:
            raise ShieldError("the decision asks nobody")
        if answer is None:
            return done(
                mediator.step_up_resolved(held.outcome, None, by=SHIELD, context=context, policies=policies), SHIELD
            )
        if not isinstance(answer, Answer):
            raise ShieldError("an approval is settled by a person's answer")
        now = self._clock()
        record = self.approvals.get(request.id) or self.approvals.create(request)
        if record.status == PENDING:
            record = self.approvals.decide(record.id, answer, now=now)
        elif record.status != EXPIRED and (
            record.answered_by != answer.by or (record.status in (APPROVED, USED)) != answer.approved
        ):
            raise ShieldError("the answer is not the one the approval was given")
        said["approval"] = {
            "id": record.id,
            "scope": record.request.scope,
            "binding": record.request.binding,
            "answered_by": answer.by.to_json(),
            "approved": answer.approved,
        }
        approved = record.status in (APPROVED, USED) and answer.approved
        if approved and record.request.scope == CALL:
            # Used here, once: a second settling of the same approval finds nothing to use.
            approved = self.approvals.consume(record.request.binding, now=now) is not None
        elif approved:
            standing = self.approvals.standing(record.request.binding, now=now)
            approved = standing is not None
            if standing is not None:
                said["standing_approval"] = standing.id
        if record.status == REJECTED or not answer.approved:
            approved = False
        outcome = mediator.step_up_resolved(
            held.outcome, approved, by=f"{answer.by.kind}:{answer.by.uid}", context=context, policies=policies
        )
        reason = None
        if approved and record.request.scope == TOOL:
            reason = f"{answer.by.uid} approved {record.request.covers}."
        elif answer.approved and not approved:
            reason = f"The approval of `{said.get('tool')}` was already used or has ended: it is asked again."
        return done(outcome, PERSON_ANSWER, reason)

    async def asked(self, decision: Decision, approver: Any) -> Decision:
        """File what a decision asks, ask through the host's approver, and settle with the answer.

        The wait is bounded by the request's own time; no answer by then is a ``deny``.
        An answer by somebody who may not give it is refused and is no answer.
        """
        if decision.verdict != ASK or decision.approval is None:
            raise ShieldError("only a decision that asks is asked")
        try:
            record = self.approvals.create(decision.approval)
            filed = replace(decision, approval=record.request)
            wait = max(0.0, (record.request.expires_at - self._clock()).total_seconds())
            answer = await asyncio.wait_for(approver.ask(record.request), timeout=wait)
        except asyncio.TimeoutError:
            return await self.settle(decision, None)
        except Exception as error:
            held: _Held = decision._held
            return self._recorded(
                self._unsettled(decision, held, f"nobody could be asked ({type(error).__name__}: {error})")
            )
        try:
            return await self.settle(filed, answer)
        except AnswerRefused:
            return await self.settle(filed, None)

    def completed(self, decision: Decision, result: Any = None) -> frozenset[str]:
        """A call that ran: what its result adds to what the session carries."""
        held: _Held | None = decision._held
        if held is None or not decision.goes_on:
            raise ShieldError("only a call that was allowed completes")
        return held.mediator.completed(held.outcome, result)

    def end_session(self, agent: str, session: str) -> None:
        """Gone with the session: its mediator, its pending approvals, its standing approvals."""
        self.mediators.forget(agent, session)
        self.approvals.end_session(session)

    # -- the gate ------------------------------------------------------------

    def gate(self, host: Any, approver: Any, *, origin: str = "code") -> ShieldGate:
        """The :class:`~agent_shield.host.ToolGate` of a host: every call decided, asked when it asks, or refused."""
        return ShieldGate(self, host, approver, origin=origin)


class ShieldGate:
    """A tool gate over a :class:`Shield`: what a host's executor of code or skills calls before each tool call."""

    def __init__(self, shield: Shield, host: Any, approver: Any, *, origin: str = "code") -> None:
        if origin not in ORIGINS:
            raise ShieldError(f"a call comes from one of {', '.join(ORIGINS)}, not {origin!r}")
        self.shield, self.host, self.approver, self.origin = shield, host, approver, origin

    async def before_tool_call(
        self, server: str | None, tool: str, arguments: Mapping[str, Any], run: Any = None
    ) -> Mapping[str, Any]:
        """The arguments as the call must be made; :class:`CallRefused` otherwise, whatever went wrong."""
        try:
            call = ToolCall(
                name=tool,
                server=server,
                arguments=arguments,
                definition=self.host.definition_of(server, tool),
                classes=self.host.classes_of(server, tool),
                origin=self.origin,
                call_id=str(getattr(run, "call_id", "") or ""),
            )
            principal, run_as = self.host.principal(), self.host.run_as()
            agent, session = self.host.agent(), self.host.session()
        except Exception as error:
            decision = self.shield.decide(
                principal=None,  # type: ignore[arg-type]
                run_as="",
                agent=AgentSnapshot(uid="", spec=None, tables=ActionTables()),  # type: ignore[arg-type]
                session=SessionSnapshot(uid="", documents=None),
                call=ToolCall(name=tool, server=server, origin=self.origin),
            )
            raise CallRefused(decision) from error
        decision = self.shield.decide(principal=principal, run_as=run_as, agent=agent, session=session, call=call)
        if decision.verdict == ASK:
            decision = await self.shield.asked(decision, self.approver)
        try:
            self.host.notify(decision)
        except Exception:  # noqa: S110
            # Telling whoever watches is a courtesy: the decision and its record stand without it.
            pass
        if not decision.goes_on:
            raise CallRefused(decision)
        return decision.arguments


__all__ = [
    "ADVANCE",
    "ALLOW",
    "ASK",
    "DEFERRED",
    "DENY",
    "ORIGINS",
    "PERSON_ANSWER",
    "POLICY",
    "RULES",
    "SESSIONS_HELD",
    "SHIELD",
    "STANDING",
    "SWITCH",
    "VERDICTS",
    "WHO",
    "AgentSnapshot",
    "CallRefused",
    "Decision",
    "SessionMediators",
    "SessionSnapshot",
    "Shield",
    "ShieldError",
    "ShieldGate",
    "ToolCall",
]
