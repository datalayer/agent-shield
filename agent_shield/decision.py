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

**What comes from outside is fetched before.** ``await shield.ready(…)``,
with what ``decide`` is about to be handed, asks the authorizer for each
class of the call a document sends to one, off the event loop, and holds
the answers (:class:`~agent_shield.policy.authorize.HeldAuthorizations`):
an allow for 30 seconds, so a revocation bites within 30 seconds; a refusal
for the decision that follows, and asked again at the next ``ready``.
``decide`` reads what is held and asks nobody: finding nothing held, it
refuses. A host calls the two one after the other
(:class:`ShieldGate` does).

**A session's receipts are signed here.** With ``session_keys``, ``ready``
also asks whoever holds the agent's key — once per session — to certify a
key the Shield made for that session
(:class:`~agent_shield.aarm.receipts.SessionSigner`); every receipt of the
session is then signed in memory, and verifies offline against the agent's
key. The key is replaced before it ends, signs for its own agent and
session alone, and is dropped by :meth:`Shield.end_session`.

**The arguments are taken once.** A call's arguments are copied whole as the
decision starts, and have to be plain JSON. That copy is what the Rules
read, what the documents may modify, what a person is shown and what the
approval is bound to — and :attr:`Decision.arguments` is what runs. What the
caller does to its own mapping afterwards changes nothing.

**A session's state is the Shield's.** For each session it holds the
mediator (the labels, the drift, the chain), the counters the documents'
limits read and the events their temporal policies read, from the session's
first call to :meth:`Shield.end_session`. It is never dropped to make room:
a Shield that holds as many sessions as it may refuses a new one, and so
does one that holds as many of one agent as an agent may have — the other
agents start theirs. Once a session ended, nothing that waited in it is
settled.

The order:

1. the agent's **Rules** (:mod:`agent_shield.rules`) say what the call does
   and one of four behaviours; an unknown tool is left to the person;
2. the conversation's **switches** and the **session's rules** tighten it: a
   tool a person said must ask asks, whatever was approved before;
3. **who the turn is for** narrows it: a visitor only reads and nobody is
   asked for them; nobody is asked from a channel; with nobody present, what
   acts is done only when a rule of the agent's own says so;
4. *do it if I asked* is done when an **approval given in advance** covers
   the call; *ask me first* is done when the person **approved the tool for
   this conversation** — a standing approval, found by its binding;
5. the **mediator** (:mod:`agent_shield.aarm`) puts the result beside the
   documents in force — the organization's, the teams' — and what the
   session accumulated, **once for each class the call does**: the strictest
   stands, and it writes the signed, chained receipt. Every document is
   read alone, and what the agent's own layers say is one of them: no
   document lifts what another asks or refuses. What a document asks is
   asked for that call alone, whether or not the agent's own Rules ask as
   well.

**Limits.** A document's soft limit asks until a person said yes to it, and
no longer once they did. A hard limit is read when the call is decided and
**again when it stops waiting** (:meth:`Shield.settle`), before it is
counted and with nothing awaited between the two: of two calls approved
together, the second reads what the first took. A yes never lifts a hard
limit.

**Fail closed.** Any error on the way — a rule that cannot be read, a
snapshot that is missing, a mediator that cannot sign, an audit record that
cannot be kept — is a ``deny`` with a sentence. Every decision has an audit
record (:attr:`Decision.record`), handed to the host's sink; with no record
there is no call.

``ask`` carries the :class:`~agent_shield.approvals.model.ApprovalRequest`:
bound to the call as it will run, its scope said. :meth:`Shield.asked` files it, asks
through the host's :class:`~agent_shield.host.Approver` and settles;
:meth:`Shield.settle` takes an answer the host brought itself. ``defer``
carries the mediator's deferral, resolved from outside the session and
settled by the resolution its own store keeps.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from agent_shield.aarm.context import SessionContext
from agent_shield.aarm.deferral import Deferrals, MemoryDeferrals
from agent_shield.aarm.mediator import DEFER, STEP_UP, AgentIdentity, Mediator, Outcome
from agent_shield.aarm.receipts import (
    SESSION_KEY_RENEW_SECONDS,
    SESSION_KEY_SECONDS,
    ReceiptLog,
    SessionSigner,
    Signer,
)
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
    arguments_digest,
    binding_of,
    new_request,
)
from agent_shield.approvals.model import CHANNEL as CHANNEL_KIND
from agent_shield.approvals.store import ApprovalStore, MemoryApprovals
from agent_shield.host import SessionKeys
from agent_shield.policy.authorize import (
    RELATIONS,
    Authorization,
    AuthorizeHook,
    AuthorizerUnreachable,
    EvaluationRequest,
    HeldAuthorizations,
    Subject,
)
from agent_shield.policy.cedar import call_from_request
from agent_shield.policy.decide import WORKSPACE_CLASSES, Context, LimitState, host_asked_about, request_for
from agent_shield.policy.model import Action, Policy, Rule
from agent_shield.policy.temporal import EVENTS_HELD, EventLog
from agent_shield.rules.advance import AdvanceApproval, covering
from agent_shield.rules.bridge import SHIELD_LABEL, agent_document, call_classes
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

#: How many sessions a Shield holds at once, unless it is told another number. None is dropped to make
#: room: one more is refused until a session is ended.
SESSIONS_HELD = 512

#: How many of them one agent may have, unless the Shield is told another number: an agent that starts
#: sessions without end fills its own share, never the Shield.
SESSIONS_PER_AGENT = 64

#: How deep a call's arguments may nest.
ARGUMENTS_DEPTH = 64


class ShieldError(ValueError):
    """What the Shield was handed cannot be decided from, in a sentence: the call is refused."""


class SessionEnded(ShieldError):
    """The session a decision was made in ended, or was replaced by another of its name: nothing of it is settled."""


class AlreadySettled(ShieldError):
    """The decision was settled before: a refusal holds, and a yes is for one call."""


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
    """Plain JSON. Copied whole when the call is decided: what the caller does to it afterwards changes nothing."""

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

    besides: Sequence[str] = ()
    """What the arguments of this call make the tool do more than ``classes``, which are then given: decided by
    its class even under a rule that names the tool."""

    runs_code: bool = False
    resource: str | None = None
    """What an authorizer is asked about, as ``type:id``, when it is not the tool."""

    opens: str | None = None
    """The address the call opens, when the host knows it: held to the hosts the documents list."""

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
    """The arguments as the call must run: the Shield's own copy of the call's, taken when it was decided,
    or that copy modified by a document. Empty for a refusal."""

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
class SessionState:
    """What the Shield holds of one session, from its first call to its end."""

    mediator: Mediator
    """Its context: the labels, the drift, the chain of what it did."""

    limits: LimitState = field(default_factory=LimitState)
    """What it used so far: what the documents' limits read."""

    history: EventLog = field(default_factory=EventLog)
    """What was decided and what completed: what the documents' temporal policies read."""


@dataclass
class _Held:
    """What a decision needs to be settled or completed: the session's own state and the call as decided."""

    state: SessionState
    outcome: Outcome
    context: Context
    policies: list[Policy]
    said: dict[str, Any]
    key: str
    """The call's key in the session's history."""

    arguments: dict[str, Any] = field(default_factory=dict)
    """The arguments as the call runs: the Shield's copy, modified by a document or not."""

    digest: str = ""
    """The digest of those arguments, for a decision that waits: they are the same when it is settled."""

    ruled: RuleDecision | None = None
    """What the agent's Rules said of the call."""

    call: ToolCall | None = None
    settled: bool = False

    @property
    def mediator(self) -> Mediator:
        return self.state.mediator


class SessionMediators:
    """The state of each session of a Shield, made at its first call and held until the session is ended.

    Nothing is dropped to make room: a session's labels, its drift and its
    counters are what its documents decide over. Holding as many sessions as
    it may (``held``), the Shield refuses a new one; holding as many of one
    agent as an agent may have (``per_agent``), it refuses that agent's next
    and no other agent's.
    """

    def __init__(
        self,
        *,
        signer: Callable[[], Signer] | None,
        receipts: Callable[[], ReceiptLog],
        deferrals: Callable[[], Deferrals] = MemoryDeferrals,
        telemetry_labels: Mapping[str, Any] | None = None,
        held: int = SESSIONS_HELD,
        per_agent: int = SESSIONS_PER_AGENT,
        history: int = EVENTS_HELD,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._clock = clock
        if held < 1:
            raise ShieldError("a Shield holds at least one session")
        if per_agent < 1:
            raise ShieldError("a Shield holds at least one session of an agent")
        if history < 2:
            raise ShieldError("a session's history holds at least two events: a call and its end")
        self._history = history
        self._signer = signer
        self._receipts = receipts
        self._deferrals = deferrals
        self._labels = dict(telemetry_labels or {"host": "agent-shield"})
        self._held: dict[tuple[str, str], SessionState] = {}
        self._by_agent: dict[str, int] = {}
        self._most = held
        self._most_of_one = per_agent

    def __len__(self) -> int:
        return len(self._held)

    def of_agent(self, agent: str) -> int:
        """How many sessions of one agent are held."""
        return self._by_agent.get(agent, 0)

    def get(self, agent: str, session: str) -> SessionState | None:
        """The state of a session that is held, or ``None``."""
        return self._held.get((agent, session))

    def admits(self, agent: str) -> None:
        """Raise the refusal of one more session of ``agent``, when the Shield holds its most or its most
        of that agent."""
        if self._by_agent.get(agent, 0) >= self._most_of_one:
            raise ShieldError(
                f"the Shield holds {self._most_of_one} sessions of this agent, the most one agent has: "
                "one of them is ended before another starts"
            )
        if len(self._held) >= self._most:
            raise ShieldError(f"the Shield holds {self._most} sessions, its most: one is ended before another starts")

    def state(
        self, agent: AgentIdentity, session: str, signer: Signer | None = None, *, unkeyed: str | None = None
    ) -> SessionState:
        """The session's state; made at its first call, and refused when the Shield holds its most,
        or its most of that agent.

        ``signer`` is the session's own key, when it was asked for before the call (``Shield.ready``); with
        none the Shield's one signer signs, and a Shield that has none refuses: a decision asks for no key.
        ``unkeyed`` is why the key could not be had, when it was asked for.
        """
        key = (agent.id, session)
        held = self._held.get(key)
        if held is not None:
            return held
        self.admits(agent.id)
        if signer is None:
            if self._signer is None:
                raise ShieldError(
                    "the session has no key to sign its receipts under"
                    + (f" ({unkeyed})" if unkeyed else "")
                    + ": it is asked for before the session's first call is decided (Shield.ready)"
                )
            signer = self._signer()
        return self._made(agent, session, signer)

    def _made(self, agent: AgentIdentity, session: str, signer: Signer) -> SessionState:
        key = (agent.id, session)
        mediator = Mediator(
            signer=signer,
            agent=agent,
            receipts=self._receipts(),
            session_id=session,
            deferrals=self._deferrals(),
            telemetry_labels=self._labels,
            context=SessionContext(limit=self._history),
            # The Shield's own clock dates the receipts: a session key's life is held to that date.
            **({"clock": self._clock} if self._clock is not None else {}),
        )
        mediator.carry(SHIELD_LABEL)
        held = self._held[key] = SessionState(mediator, history=EventLog(limit=self._history))
        self._by_agent[agent.id] = self._by_agent.get(agent.id, 0) + 1
        return held

    def of(self, agent: AgentIdentity, session: str) -> Mediator:
        return self.state(agent, session).mediator

    def holds(self, agent: str, session: str, state: SessionState) -> bool:
        """Whether this is the state of a session still held: not one that ended, nor one replaced since."""
        return self._held.get((agent, session)) is state

    def forget(self, agent: str, session: str) -> None:
        gone = self._held.pop((agent, session), None)
        if gone is None:
            return
        end = getattr(gone.mediator.signer, "end", None)
        if end is not None:
            # A session's own key leaves with it: nothing more is signed under it.
            end()
        left = self._by_agent.get(agent, 0) - 1
        if left > 0:
            self._by_agent[agent] = left
        else:
            self._by_agent.pop(agent, None)


def plain(value: Any, depth: int = 0) -> Any:
    """A copy of a JSON value that shares nothing that can change with the value it was made from.

    Raises
    ------
    ShieldError
        For anything that is not plain JSON — a key that is not a string, a
        number that is not finite, a set, bytes, an object — or nested too deep.
    """
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ShieldError("the call's arguments are not plain JSON (a number that is not finite)")
        return value
    if depth >= ARGUMENTS_DEPTH:
        raise ShieldError(f"the call's arguments are not plain JSON (nested deeper than {ARGUMENTS_DEPTH})")
    if isinstance(value, Mapping):
        copied: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ShieldError(f"the call's arguments are not plain JSON (a key that is a {type(key).__name__})")
            copied[key] = plain(item, depth + 1)
        return copied
    if isinstance(value, (list, tuple)):
        return [plain(item, depth + 1) for item in value]
    raise ShieldError(f"the call's arguments are not plain JSON (a {type(value).__name__})")


def _now() -> datetime:
    return datetime.now(timezone.utc)


#: What an authorizer's answer is held under: the principal (its kind and uid), the account the agent is
#: run as, the agent, the relation asked and the resource (its type and id).
_AuthorizationKey = tuple[str, str, str, str, str, str, str]


def _key(request: EvaluationRequest, run_as: str, agent: str) -> _AuthorizationKey:
    return (
        request.subject.type,
        request.subject.id,
        run_as,
        agent,
        request.relation,
        request.resource.type,
        request.resource.id,
    )


def _held_key(
    principal: Principal, run_as: str, agent: str, session: SessionSnapshot, call: ToolCall, action_class: str
) -> _AuthorizationKey:
    """The key of the answer a call's class needs, without building the request: what :func:`_key` gives
    for the request ``request_for`` makes of a tool call (a test holds the two together). A key that
    differed would find nothing held, and the class would be asked again or refused: never let through."""
    if call.resource:
        kind, _, ident = call.resource.partition(":")
    elif call.opens:
        kind, ident = "host", host_asked_about(call.opens)
    elif action_class in WORKSPACE_CLASSES:
        kind, ident = "workspace", session.workspace.strip("/") or "-"
    else:
        kind, ident = "session", session.uid or "-"
    return (principal.kind, principal.uid, run_as, agent, RELATIONS.get(action_class, action_class), kind, ident)


def _ruled(agent: AgentSnapshot, call: ToolCall, arguments: Mapping[str, Any]) -> RuleDecision:
    """What the agent's Rules say of a call."""
    return decision_for(
        agent.spec, call.ref, tables=agent.tables, arguments=arguments, classes=call.classes, besides=call.besides
    )


def _action(call: ToolCall, action_class: str, arguments: dict[str, Any]) -> Action:
    """A call as the documents and the authorizer read it."""
    return Action(
        kind="mcp" if call.server else "tool",
        action_class=action_class,
        title=f"`{call.ref}`",
        tool=f"{call.server}___{call.name}" if call.server else call.name,
        input=arguments,
        resource=call.resource,
        server=call.server or None,
        opens=call.opens,
    )


@lru_cache(maxsize=1024)
def _call_document(verdict: str, classes: tuple[str, ...], rule: str, final: bool) -> Policy:
    """A call's own document, kept: the same few are read at every call, and never changed."""
    return agent_document(verdict, classes, rule, final=final)


class Shield:
    """Decides every tool call of a host. One per process; it holds each session's state
    (:class:`SessionState`) until the session is ended, and nothing else.

    Parameters
    ----------
    signer : Callable[[], Signer], optional
        The agent's key, for the receipts (asked once per session), where
        the process holds it: a file's. This, or ``session_keys``.
    session_keys : SessionKeys, optional
        Whoever holds the agent's key, where the process does not (IAM on
        Datalayer): :meth:`ready` asks it once per session to certify a
        key made here, and the session's receipts are signed in memory
        under it — no round trip per receipt. A session that has no key
        when its call is decided is refused.
    session_key_seconds : int
        How long a session's key is asked to last (an hour); it is replaced
        five minutes before its end, at the next :meth:`ready`.
    receipts : Callable[[], ReceiptLog]
        The log the receipts are chained in.
    approvals : ApprovalStore
        Where approvals are kept; in memory unless the host gives its own.
    authorize : AuthorizeHook, optional
        The authorizer the documents send some classes to. With none, every
        class a document names under ``authorize`` is refused. It is asked
        by :meth:`ready`, on a worker thread, never by :meth:`decide`.
    authorizations : HeldAuthorizations, optional
        Where its answers are held: an allow for 30 seconds, 4,096 answers
        at most, unless the host gives its own.
    audit : Callable[[Mapping], None], optional
        The sink of every decision's record (``Host.record``). When it
        raises, the call is refused.
    deferrals : Callable[[], Deferrals]
        Where the mediator keeps what it defers.
    sessions : int
        How many sessions it holds at once. None is dropped to make room:
        a new one is refused until :meth:`end_session` ends another.
    sessions_per_agent : int
        How many of them one agent may have (64): its next is refused in a
        sentence until one of its own is ended, and no other agent is
        touched.
    """

    def __init__(
        self,
        *,
        signer: Callable[[], Signer] | None = None,
        receipts: Callable[[], ReceiptLog],
        session_keys: SessionKeys | None = None,
        session_key_seconds: int = SESSION_KEY_SECONDS,
        approvals: ApprovalStore | None = None,
        authorize: AuthorizeHook | None = None,
        authorizations: HeldAuthorizations | None = None,
        audit: Callable[[Mapping[str, Any]], None] | None = None,
        deferrals: Callable[[], Deferrals] = MemoryDeferrals,
        telemetry_labels: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] = _now,
        sessions: int = SESSIONS_HELD,
        sessions_per_agent: int = SESSIONS_PER_AGENT,
        history: int = EVENTS_HELD,
    ) -> None:
        if (signer is None) == (session_keys is None):
            raise ShieldError("a Shield signs its receipts with a signer or session keys, one of the two")
        self.approvals: ApprovalStore = approvals if approvals is not None else MemoryApprovals()
        self._session_keys = session_keys
        self._session_key_seconds = session_key_seconds
        self._keying: dict[tuple[str, str], asyncio.Future[None]] = {}
        #: Why a session has no key, for the decision that refuses it; the latest few.
        self._unkeyed: dict[tuple[str, str], str] = {}
        self.mediators = SessionMediators(
            signer=signer,
            receipts=receipts,
            deferrals=deferrals,
            telemetry_labels=telemetry_labels,
            held=sessions,
            per_agent=sessions_per_agent,
            history=history,
            clock=clock,
        )
        self._authorize = authorize
        self.authorizations = authorizations if authorizations is not None else HeldAuthorizations()
        self._asking: dict[_AuthorizationKey, asyncio.Future[None]] = {}
        self._audit = audit
        self._clock = clock

    # -- before deciding -----------------------------------------------------

    async def ready(
        self,
        *,
        principal: Principal,
        run_as: str,
        agent: AgentSnapshot,
        session: SessionSnapshot,
        call: ToolCall,
    ) -> None:
        """Fetch what the decision of this call needs from outside, and hold it: awaited before :meth:`decide`.

        With session keys, the session's key is asked for when the session
        has none, or one that ends within five minutes. The authorizer is
        asked for each class of the call a document sends to one — unless
        an unexpired allow is held for it. Both on a worker thread; calls
        that wait for the same thing wait for one question. Never raises:
        what could not be fetched is not held, and the decision refuses in
        a sentence.
        """
        try:
            keyed = self._to_key(agent, session)
            asked = self._to_ask(principal, run_as, agent, session, call)
        except Exception:
            # What cannot be read here cannot be decided either: `decide` says why.
            return
        if keyed is not None and asked:
            await asyncio.gather(self._keyed(keyed, session.uid), *(self._ask(key, request) for key, request in asked))
        elif keyed is not None:
            await self._keyed(keyed, session.uid)
        elif asked:
            await asyncio.gather(*(self._ask(key, request) for key, request in asked))

    def _to_key(self, agent: AgentSnapshot, session: SessionSnapshot) -> AgentIdentity | None:
        """The agent whose session needs a key asked for: it has none, or one about to end."""
        if self._session_keys is None:
            return None
        if not agent.uid or not session.uid or not isinstance(agent.uid, str) or not isinstance(session.uid, str):
            return None
        if self._has_key(agent.uid, session.uid):
            return None
        return AgentIdentity(id=agent.uid, role=agent.role, privileges=tuple(agent.privileges))

    def _has_key(self, agent: str, session: str) -> bool:
        """Whether the session is held with a key that does not end within the next five minutes."""
        state = self.mediators.get(agent, session)
        if state is None:
            return False
        ends_within = getattr(state.mediator.signer, "ends_within", None)
        return ends_within is None or not ends_within(SESSION_KEY_RENEW_SECONDS, self._clock())

    async def _keyed(self, agent: AgentIdentity, session: str) -> None:
        """Ask for the session's key, once for all who wait, and make the session with it — or replace the
        key of a session that goes on."""
        key = (agent.id, session)
        waiting = self._keying.get(key)
        if waiting is not None:
            await waiting
            return
        if self._has_key(*key):
            # Another call's key came between this one being needed and its turn.
            return
        waiting = self._keying[key] = asyncio.get_running_loop().create_future()
        try:
            if self.mediators.get(*key) is None:
                # No key is asked for a session the Shield would refuse: the decision says which bound.
                self.mediators.admits(agent.id)
            issue = self._session_keys.issue  # type: ignore[union-attr]
            signer = await asyncio.to_thread(
                SessionSigner, agent.id, session, issue, seconds=self._session_key_seconds, clock=self._clock
            )
            state = self.mediators.get(*key)
            if state is None:
                self.mediators.state(agent, session, signer)
            else:
                old, state.mediator.signer = state.mediator.signer, signer
                end = getattr(old, "end", None)
                if end is not None:
                    end()
            self._unkeyed.pop(key, None)
        except Exception as error:
            why = str(error) if isinstance(error, ValueError) else f"{type(error).__name__}: {error}"
            self._unkeyed.pop(key, None)
            while len(self._unkeyed) >= SESSIONS_HELD:
                del self._unkeyed[next(iter(self._unkeyed))]
            self._unkeyed[key] = why
        finally:
            del self._keying[key]
            waiting.set_result(None)

    def _to_ask(
        self, principal: Principal, run_as: str, agent: AgentSnapshot, session: SessionSnapshot, call: ToolCall
    ) -> list[tuple[_AuthorizationKey, EvaluationRequest]]:
        """What the decision would ask the authorizer and does not hold as an unexpired allow."""
        if self._authorize is None or not session.documents:
            return []
        sent = {item for policy in session.documents for item in policy.authorize}
        if not sent:
            return []
        ruled = _ruled(agent, call, call.arguments)
        classes = [item for item in call_classes(ruled.classes, runs_code=call.runs_code) if item in sent]
        if not classes:
            return []
        now = self._clock()
        held = self.authorizations
        # What is held is found by the key alone: the request is built only for what has to be asked.
        missing = [
            item
            for item in classes
            if not held.allowed(_held_key(principal, run_as, agent.uid, session, call, item), now)
        ]
        if not missing:
            return []
        context = Context(
            workspace=session.workspace, session_id=session.uid, subject=Subject(type=principal.kind, id=principal.uid)
        )
        action = _action(call, missing[0], plain(call.arguments))
        asked = []
        for item in missing:
            request = request_for(action.model_copy(update={"action_class": item}), context)
            asked.append((_key(request, run_as, agent.uid), request))
        return asked

    async def _ask(self, key: _AuthorizationKey, request: EvaluationRequest) -> None:
        """One question to the authorizer, its answer held; whoever asks the same meanwhile waits for it."""
        asking = self._asking.get(key)
        if asking is not None:
            await asking
            return
        if self.authorizations.allowed(key, self._clock()):
            # Another call's question was answered between this one being needed and its turn.
            return
        asking = self._asking[key] = asyncio.get_running_loop().create_future()
        try:
            host = self._authorize
            try:
                answer: Any = await asyncio.to_thread(host, request)  # type: ignore[arg-type]
                if not isinstance(answer, Authorization):
                    answer = Authorization(
                        verdict="deny",
                        reason="the authorizer answered nothing the Shield reads, so nothing is authorized",
                        authorizer=SHIELD_AUTHORIZER,
                    )
            except Exception as error:
                why = str(error) if isinstance(error, AuthorizerUnreachable) else f"{type(error).__name__}: {error}"
                answer = Authorization(
                    verdict="deny",
                    reason=f"the authorizer could not be asked ({why}), so nothing is authorized",
                    authorizer=SHIELD_AUTHORIZER,
                )
            self.authorizations.put(key, answer, self._clock())
        finally:
            del self._asking[key]
            asking.set_result(None)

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
            self._counted(decision)
        except Exception as error:
            decision = self._undecided(agent, session, call, said, error)
        return self._recorded(decision)

    def _counted(self, decision: Decision) -> None:
        """The decision in the session's own state: its event, and the call counted when it goes on."""
        held: _Held = decision._held
        state = held.state
        action = held.outcome.action
        state.history.decided(
            held.key,
            call_from_request(request_for(action, held.context)),
            allowed=decision.verdict != DENY,
            at=held.context.now or self._clock(),
        )
        if decision.verdict == ALLOW:
            state.limits.went_on(action, held.outcome.classes)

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
        # The call as decided: the Shield's own copy, whatever becomes of the caller's.
        arguments: dict[str, Any] = plain(call.arguments)
        now = self._clock()

        # 1. The agent's Rules.
        ruled = _ruled(agent, call, arguments)

        # 2. What the conversation switched, then the session's rules: they only tighten.
        behaviour, by, rule, reason, forced = self._in_session(session, call, ruled)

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
            approved = covering(session.advance, agent.uid, ruled, arguments, now=now)
            if approved is not None:
                verdict, by, reason = ALLOW, ADVANCE, approved.sentence
                said["approved_in_advance"] = approved.uid
        if verdict == ASK and not forced and principal.kind == PERSON and call.definition:
            standing = self.approvals.standing(
                self._binding(TOOL, principal, run_as, agent, session, call, ruled), now=now
            )
            if standing is not None:
                verdict, by, reason = ALLOW, STANDING, standing.sentence
                said["standing_approval"] = standing.id

        # 5. The mediator: the documents in force, the session's context, the receipt.
        classes = call_classes(ruled.classes, runs_code=call.runs_code)
        action = _action(call, classes[0], arguments)
        named = rule or "the agent's rules"
        policies = [*session.documents, _call_document(verdict, classes, named, final)]
        subject = Subject(type=principal.kind, id=principal.uid)
        state = self.mediators.get(agent.uid, session.uid)
        if state is None:
            state = self.mediators.state(
                AgentIdentity(id=agent.uid, role=agent.role, privileges=tuple(agent.privileges)),
                session.uid,
                unkeyed=self._unkeyed.get((agent.uid, session.uid)),
            )
        ends_within = getattr(state.mediator.signer, "ends_within", None)
        if ends_within is not None and ends_within(0, now):
            raise ShieldError(
                "the session's key ended, and signs nothing more: another is asked for before a call is "
                "decided (Shield.ready)"
            )
        context = Context(
            workspace=session.workspace,
            session_id=session.uid,
            state=state.limits,
            subject=subject,
            authorize=self._authorizer(reason if final else None, by, run_as, agent.uid),
            history=state.history,
            now=now,
        )
        mediator = state.mediator
        mediator.requester = subject
        mediator.delegation = ({"type": "account", "id": run_as, "relation": "run_as"},)
        if session.intent:
            mediator.state_intent(session.intent)
        # Every class the call does is put to every document, the agent's own layers' among them.
        outcome = mediator.evaluate(
            action,
            context,
            policies,
            annotations=call.annotations,
            classes=classes,
        )
        if outcome.receipt is None:
            raise ShieldError("the decision could not be receipted")
        # What runs, and what a person is asked about: the copy, as a document modified it.
        effective: dict[str, Any] = plain(outcome.action.input or {}) if outcome.modifications else arguments
        held = _Held(state, outcome, context, policies, said, str(said["id"]), effective, ruled=ruled, call=call)
        said.update(classes=list(ruled.classes), action_class=classes[0], because=ruled.because)

        if outcome.goes_on:
            return self._decision(ALLOW, reason, rule, by, effective, held, ruled, behaviour=DO_IT)
        if outcome.decision == STEP_UP:
            # Which layer asks is read from the documents themselves, put the same call with the agent's
            # own say left out: what a document, the session's drift or its context asks is asked for
            # this call alone, whether or not the agent's Rules ask as well.
            documents_ask = verdict != ASK
            if not documents_ask:
                alone = mediator.would(
                    action,
                    context,
                    [*session.documents, _call_document(ALLOW, classes, named, False)],
                    classes=classes,
                    drifts=outcome.drifts,
                )
                documents_ask = alone.answer != "allow"
                if documents_ask:
                    rule, reason = alone.rule or rule, alone.sentence
            else:
                rule, reason = outcome.context_rule or outcome.base.rule or rule, outcome.sentence
            if documents_ask:
                scope, by = CALL, POLICY
            else:
                scope = call.approval_scope if principal.kind == PERSON and not forced else CALL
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
                        arguments=effective,
                        classes=ruled.classes,
                        reason=reason,
                        rule=rule,
                        call_id=call.call_id,
                        wait_seconds=min(outcome.timeout_seconds or WAIT_SECONDS, MAX_WAIT_SECONDS),
                        now=now,
                    )
                except ApprovalError as error:
                    unasked = f"it cannot be asked ({error})"
            if request is None:
                # The step-up is closed as unanswered: nothing is left waiting that nobody can answer.
                held.outcome = mediator.step_up_resolved(outcome, None, by=SHIELD, context=context, policies=policies)
                return self._decision(
                    DENY, f"`{call.ref}` waits for a person, and {unasked}: it did nothing.", rule, WHO, {}, held, ruled
                )
            held.digest = request.arguments_digest
            return self._decision(ASK, reason, rule, by, effective, held, ruled, behaviour=ASK_FIRST, approval=request)
        if outcome.decision == DEFER:
            held.digest = arguments_digest(effective)
            return self._decision(DEFERRED, outcome.sentence, rule, POLICY, effective, held, ruled, behaviour=ASK_FIRST)
        if verdict != DENY:
            by, reason = POLICY, outcome.sentence
            rule = outcome.context_rule or outcome.base.rule or rule
        return self._decision(DENY, reason, rule, by, {}, held, ruled)

    @staticmethod
    def _in_session(session: SessionSnapshot, call: ToolCall, ruled: RuleDecision) -> tuple[str, str, str, str, bool]:
        """The agent's Rules on a call, tightened by the conversation's switches and the session's rules.

        The behaviour, which layer said it, its rule and its sentence, and
        whether a switch has it asked whatever was approved before.
        """
        behaviour, by, rule, reason = ruled.behaviour, RULES, ruled.rule, ruled.sentence
        forced = False
        if call.server and switched_off(session.switches, call.server, call.name):
            behaviour, by = LEAVE_TO_ME, SWITCH
            reason = f"`{call.ref}` is switched off in this conversation."
        elif call.server and must_ask(session.switches, call.server, call.name) and behaviour != LEAVE_TO_ME:
            # Whatever the agent's rule says short of a refusal, and whatever was approved before: it asks.
            behaviour, by, forced = ASK_FIRST, SWITCH, True
            reason = f"You said `{call.ref}` asks first in this conversation."
        tighter, session_rule = tightened(session.rules, ruled.classes, behaviour)
        if session_rule is not None:
            behaviour, by, rule = tighter, SESSION_RULE, session_rule
            reason = replace(ruled, behaviour=behaviour, because=SESSION_RULE, rule=session_rule).sentence
        return behaviour, by, rule, reason, forced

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

    def _authorizer(self, refusal: str | None, by: str, run_as: str, agent: str) -> AuthorizeHook:
        """The authorize hook of one call: the Shield's final refusal first, then what is held of the
        host's authorizer, and has not ended when it is read: a call that waited reads it again. It asks
        nobody: an answer that is not held is a refusal."""
        configured = self._authorize is not None
        held = self.authorizations

        def ask(request: EvaluationRequest) -> Authorization:
            if refusal is not None:
                return Authorization(verdict="deny", reason=refusal, authorizer=f"{SHIELD_AUTHORIZER}:{by}")
            if not configured:
                return Authorization(verdict="deny", reason="no authorizer is configured", authorizer=SHIELD_AUTHORIZER)
            answer = held.get(_key(request, run_as, agent), self._clock())
            if answer is None:
                return Authorization(
                    verdict="deny",
                    reason=(
                        f"no answer of the authorizer is held for {request.user} {request.relation} "
                        f"{request.object}: it is asked before the call is decided (Shield.ready) and held "
                        f"{held.ttl.total_seconds():g} seconds, so nothing is authorized"
                    ),
                    authorizer=SHIELD_AUTHORIZER,
                )
            return answer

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

    async def settle(
        self,
        decision: Decision,
        answer: Answer | Mapping[str, Any] | None,
        *,
        session: SessionSnapshot | None = None,
    ) -> Decision:
        """The decision once what it waited for came: a person's answer, a deferral's resolution, or nothing.

        For ``ask``, ``answer`` is an :class:`Answer` — or ``None`` when
        nobody answered in time, a ``deny``. The answer is put to the
        approvals store, which refuses whoever may not give it: then
        :class:`AnswerRefused` is raised and the approval still waits. An
        approval is used here, once.

        For ``defer``, ``answer`` is the resolved deferral (the mediator's
        store's row), or ``None``.

        The authorizer is asked again, on a worker thread, where its answer
        ended while the call waited.

        ``session`` is the session as the host holds it now: what its
        documents, its rules or its switches refuse by now, no answer lets
        through. Unsaid, the one the decision was made on is read.

        A decision is settled once: settled again, it is a ``deny``, whatever
        the answer, and nothing is counted or noted.

        Anything else that fails is a ``deny``.
        """
        held: _Held | None = decision._held
        if held is None or not decision.waits:
            raise ShieldError("only a decision that waits is settled")
        stopped: str | None = None
        try:
            self._waiting(held)
            if session is not None:
                stopped = self._read_again(held, session)
            if answer is not None or decision.verdict == DEFERRED:
                # A deferral's answer is in the store, said here or not.
                await self._ask_again(held)
                # The session may have ended while the authorizer was asked, or another answer settled it.
                self._waiting(held)
            settled = self._settle(decision, held, answer, stopped)
        except AnswerRefused:
            raise
        except (SessionEnded, AlreadySettled) as error:
            settled = self._unsettled(decision, held, str(error))
        except Exception as error:
            settled = self._unsettled(
                decision, held, f"its answer could not be settled ({type(error).__name__}: {error})"
            )
        return self._recorded(settled)

    def _waiting(self, held: _Held) -> None:
        """Refuse what no longer waits: settled since, or of a session that ended."""
        self._live(held)
        if held.settled:
            raise AlreadySettled("its answer was already used, and a decision is settled once")

    def _read_again(self, held: _Held, session: SessionSnapshot) -> str | None:
        """Take the session as it is now; why its rules or its switches refuse a call that waited, or ``None``."""
        if session.uid != held.said.get("session"):
            raise ShieldError("the session handed in is not the one the decision was made in")
        if session.documents is None:
            raise ShieldError("the policies in force could not be read")
        # The last is the call's own: what its agent's Rules said of it.
        held.policies = [*session.documents, held.policies[-1]]
        if held.call is None or held.ruled is None:
            return None
        behaviour, _, _, reason, _ = self._in_session(session, held.call, held.ruled)
        return reason if behaviour == LEAVE_TO_ME else None

    async def _ask_again(self, held: _Held) -> None:
        """Ask the authorizer what a call that waited needs and is no longer held: an allow lasts seconds."""
        if self._authorize is None:
            return
        sent = {item for policy in held.policies for item in policy.authorize}
        now, run_as, agent = self._clock(), str(held.said.get("run_as")), str(held.said.get("agent"))
        asked = {}
        for item in held.outcome.classes:
            if item in sent:
                request = request_for(held.outcome.action.model_copy(update={"action_class": item}), held.context)
                key = _key(request, run_as, agent)
                if not self.authorizations.allowed(key, now):
                    asked[key] = request
        await asyncio.gather(*(self._ask(key, request) for key, request in asked.items()))

    def _live(self, held: _Held) -> None:
        """Refuse what waited in a session that ended since, or that another of its name replaced."""
        if not self.mediators.holds(str(held.said.get("agent")), str(held.said.get("session")), held.state):
            raise SessionEnded("its session ended: nothing that waited in it is settled")

    def _closed(self, decision: Decision, held: _Held, goes_on: bool, outcome: Outcome) -> None:
        """What became of a decision that waited, in the session's state, once: counted, or refused."""
        if held.settled:
            return
        held.settled = True
        if goes_on:
            held.state.limits.went_on(outcome.action, outcome.classes)
            if outcome.soft_limits and decision.verdict == ASK:
                # A person's yes to the call is a yes to the soft limits the question named.
                held.state.limits.said_yes(outcome.soft_limits)
        else:
            held.state.history.refused(held.key, self._clock())

    def _unsettled(self, decision: Decision, held: _Held, why: str) -> Decision:
        """The refusal of a decision that waited and could not be settled, with its receipt."""
        refused = held.mediator.refused(held.outcome.original, why, held.policies)
        self._closed(decision, held, False, refused)
        return self._decision(
            DENY,
            f"`{held.said.get('tool')}` was not made: {why}.",
            decision.rule,
            SHIELD,
            {},
            replace(held, outcome=refused, said={**held.said, "failed": True}),
            None,
        )

    def _settle(  # noqa: C901
        self, decision: Decision, held: _Held, answer: Answer | Mapping[str, Any] | None, stopped: str | None = None
    ) -> Decision:
        mediator, context, policies = held.mediator, held.context, held.policies
        said = {**held.said, "settles": decision.record.get("id"), "id": uuid.uuid4().hex}
        classes = decision.classes
        if arguments_digest(held.arguments) != held.digest:
            raise ShieldError("its arguments changed while it waited")

        def done(outcome: Outcome, by: str, reason: str | None = None) -> Decision:
            now_held = replace(held, outcome=outcome, said=said)
            ruled = RuleDecision(decision.behaviour, str(said.get("tool")), classes, "")
            self._closed(decision, held, outcome.goes_on, outcome)
            if not outcome.goes_on:
                return self._decision(DENY, reason or outcome.sentence, decision.rule, by, {}, now_held, ruled)
            # What runs is what was decided and shown: the copy taken then, as a document modified it.
            return self._decision(
                ALLOW, reason or outcome.sentence, decision.rule, by, held.arguments, now_held, ruled, behaviour=DO_IT
            )

        if decision.verdict == DEFERRED:
            if answer is not None and not isinstance(answer, Mapping):
                raise ShieldError("a deferral is settled by its resolution")
            # The resolution is the one this session's store keeps for this deferral: what is handed in
            # only names it.
            return done(
                mediator.deferral_resolved(
                    held.outcome, answer, context=context, policies=policies, key=held.key, stopped=stopped
                ),
                POLICY,
            )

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
            held.outcome,
            approved,
            by=f"{answer.by.kind}:{answer.by.uid}",
            context=context,
            policies=policies,
            key=held.key,
            stopped=stopped,
        )
        if approved and not outcome.goes_on:
            # The yes came, and a hard limit was reached, or a document refuses it, while it was waited for.
            return done(outcome, POLICY)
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
        waiting: _Held = decision._held
        if not self.mediators.holds(str(waiting.said.get("agent")), str(waiting.said.get("session")), waiting.state):
            # Nobody is asked for a session that ended, and nothing is filed for it.
            return await self.settle(decision, None)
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

    def completed(self, decision: Decision, result: Any = None, *, ok: bool = True) -> frozenset[str]:
        """A call that ran: its end in the session's history, and what its result adds to what the session carries.

        ``ok=False`` says the call failed: the session's history keeps an
        error, which no temporal policy reads as the call having been done.

        Raises
        ------
        ShieldError
            For a decision that did not allow, and (:class:`SessionEnded`)
            for a session that ended since.
        """
        held: _Held | None = decision._held
        if held is None or not decision.goes_on:
            raise ShieldError("only a call that was allowed completes")
        self._live(held)
        held.state.history.ended(held.key, self._clock(), ok=ok, output=result)
        # What a call that failed gave back was read all the same.
        return held.mediator.completed(held.outcome, result) if ok or result is not None else frozenset()

    def end_session(self, agent: str, session: str) -> None:
        """Gone with the session: its mediator, its counters and history, its pending and standing approvals.

        A decision that still waited in it is refused when it is settled.
        """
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
        await self.shield.ready(principal=principal, run_as=run_as, agent=agent, session=session, call=call)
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
    "SESSIONS_PER_AGENT",
    "SHIELD",
    "STANDING",
    "SWITCH",
    "VERDICTS",
    "WHO",
    "AgentSnapshot",
    "AlreadySettled",
    "CallRefused",
    "Decision",
    "SessionEnded",
    "SessionMediators",
    "SessionSnapshot",
    "SessionState",
    "Shield",
    "ShieldError",
    "ShieldGate",
    "ToolCall",
    "plain",
]
