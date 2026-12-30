# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The mediator: one action in, one of AARM's five decisions out, with its receipt.

Every host puts an action to :meth:`Mediator.evaluate` before it executes —
a pydantic-ai tool call, a coding agent's permission request, a call through
the MCP gateway. The mediator:

1. asks the policy engine (``decide``) what the Rules, the limits, the
   authorizer and the dogwood set say: *do it*, *ask me first* or *leave it
   to me*;
2. reads the documents' ``aarm`` sections over what the session accumulated
   (:mod:`.context`): a context rule may deny what a Rule allowed, or let go
   on what a Rule of the same document or a looser one refused; rules that
   disagree, a dogwood set that would refuse in log-only mode, and a session
   drifted past its hard threshold **defer** the action;
3. applies the modifications that match, so that what goes on is the
   modified action;
4. writes a signed, chained receipt of the decision (:mod:`.receipts`) and
   its telemetry event — and refuses the action if either the decision or
   the receipt could not be made. Nothing goes on undecided or unrecorded.

The five decisions:

=========  ==================================================================
ALLOW      The action goes on as it was proposed.
MODIFY     It goes on, transformed: the outcome carries the action to execute.
STEP_UP    The person in the session is asked; no answer in time is a DENY.
DEFER      It is suspended for a resolver outside the session; no resolution
           in time is a DENY.
DENY       It does not execute.
=========  ==================================================================

What goes on carries a **grant**: the class and the resource the decision
was made for, bound to the action's digest. :meth:`Mediator.check_execution`
is asked at execution time and refuses anything else than the action that
was decided — a read's grant cannot write (R9).
"""

from __future__ import annotations

import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from typing import Any

from agent_shield.audit import redact
from agent_shield.policy.aarm import Aarm, ContextRule, Modify, Timeouts
from agent_shield.policy.authorize import Subject
from agent_shield.policy.decide import LOCAL_SUBJECT, Context, decide, request_for
from agent_shield.policy.model import SCOPES_STRICTEST_FIRST, Action, Decision, Policy

from .context import (
    Distance,
    SessionContext,
    action_digest,
    action_text,
    drift_of,
    labels_of,
    lexical_distance,
    result_labels,
    tool_of,
)
from .deferral import Deferrals, MemoryDeferrals, new_deferral, wait_for
from .receipts import ReceiptLog, Signer, digest, telemetry_row

ALLOW, DENY, MODIFY, STEP_UP, DEFER = "ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER"

#: How the policy engine classed an action (AARM R3), on every receipt:
#:
#: ``forbidden``      the static policy refuses it, whatever the session did;
#: ``context_deny``   the static policy lets it go on and the session's context refuses it;
#: ``context_allow``  the static policy refuses or asks and the session's context lets it go on;
#: ``context_defer``  the context is insufficient or conflicting: suspended for a resolver;
#: ``permitted``      the static policy answers and the context has nothing against it.
FORBIDDEN, CONTEXT_DENY, CONTEXT_ALLOW, CONTEXT_DEFER, PERMITTED = (
    "forbidden",
    "context_deny",
    "context_allow",
    "context_defer",
    "permitted",
)
CLASSIFICATIONS = (FORBIDDEN, CONTEXT_DENY, CONTEXT_ALLOW, CONTEXT_DEFER, PERMITTED)


def classification_of(base_verdict: str, answer: str) -> str:
    """The class of an action from what the static policy said and what was decided over the context."""
    static = _OF_VERDICT[base_verdict]
    if answer == "defer":
        return CONTEXT_DEFER
    if answer == "deny":
        return FORBIDDEN if static == "deny" else CONTEXT_DENY
    if _STRICTNESS[answer] < _STRICTNESS[static]:
        return CONTEXT_ALLOW
    return PERMITTED


#: How strict each intermediate answer is; the stricter wins where two apply.
_STRICTNESS = {"allow": 0, "step_up": 1, "defer": 2, "deny": 3}
_OF_VERDICT = {"allow": "allow", "ask": "step_up", "deny": "deny"}

#: What decides beyond any context: a context rule never lifts these.
_FINAL = ("authorizer", "dogwood", "limit", "network")

#: How long a grant holds: the time between a decision and its execution.
GRANT_SECONDS = 300

Exporter = Callable[[Mapping[str, Any]], None]


class ExecutionRefused(PermissionError):
    """What is about to execute is not what was decided."""


@dataclass(frozen=True)
class AgentIdentity:
    """The agent a receipt is bound to: its id, its role, and the privileges it holds."""

    id: str
    role: str = "agent"
    privileges: tuple[str, ...] = ()


@dataclass(frozen=True)
class Outcome:
    """What the mediator decided for one action."""

    decision: str
    sentence: str
    #: The action to execute: the proposed one, or the modified one.
    action: Action
    original: Action
    base: Decision
    receipt: dict[str, Any] | None
    labels: frozenset[str] = frozenset()
    context_rule: str | None = None
    modifications: tuple[str, ...] = ()
    drift: float | None = None
    grant: dict[str, Any] | None = None
    deferral: dict[str, Any] | None = None
    #: Seconds a step-up or a deferral waits before it is denied.
    timeout_seconds: int | None = None
    #: The first decision of an action resolved since: the step-up's or the deferral's.
    parent: str | None = None
    #: How the policy engine classed the action: one of :data:`CLASSIFICATIONS`.
    classification: str | None = None

    @property
    def goes_on(self) -> bool:
        return self.decision in (ALLOW, MODIFY)

    @property
    def waits(self) -> bool:
        return self.decision in (STEP_UP, DEFER)

    @property
    def verdict(self) -> str:
        """The decision in the policy engine's three words, for a host that asks a person itself."""
        return "allow" if self.goes_on else "ask" if self.waits else "deny"

    @property
    def id(self) -> str | None:
        return str(self.receipt["id"]) if self.receipt else None


#: The digests of the documents last seen, by what each document says: the same few are named on every receipt.
_POLICY_DIGESTS: OrderedDict[str, str] = OrderedDict()
_POLICY_DIGESTS_HELD = 256


def policy_digest(policy: Policy) -> str:
    """The digest of a document. Kept by the document's own text, so a document changed in place is hashed again."""
    said = policy.model_dump_json(exclude_none=True)
    held = _POLICY_DIGESTS.get(said)
    if held is None:
        held = _POLICY_DIGESTS[said] = digest(policy.model_dump(mode="json", exclude_none=True))
        while len(_POLICY_DIGESTS) > _POLICY_DIGESTS_HELD:
            _POLICY_DIGESTS.popitem(last=False)
    else:
        _POLICY_DIGESTS.move_to_end(said)
    return held


def policies_context(policies: Sequence[Policy]) -> dict[str, Any]:
    """The policies in force as a receipt names them: each by scope, version and hash, and one hash of all."""
    ordered = sorted(policies, key=lambda p: SCOPES_STRICTEST_FIRST.index(p.scope))
    documents = [{"scope": p.scope, "version": p.version, "hash": policy_digest(p)} for p in ordered]
    return {"documents": documents, "hash": digest(documents)}


def _matches(row: ContextRule | Modify, action: Action) -> bool:
    if row.classes and action.action_class not in row.classes:
        return False
    return not row.tools or any(fnmatchcase(tool_of(action), pattern) for pattern in row.tools)


def _sections(policies: Sequence[Policy]) -> list[tuple[Policy, Aarm]]:
    ordered = sorted(policies, key=lambda p: SCOPES_STRICTEST_FIRST.index(p.scope))
    return [(p, p.aarm) for p in ordered if p.aarm is not None]


def _redacted(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value, environment={})
    if isinstance(value, Mapping):
        return {k: _redacted(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redacted(v) for v in value]
    return value


def modified(action: Action, modifications: Sequence[Modify]) -> Action:
    """The action with every modification applied, in order."""
    command = action.command
    arguments = dict(action.input) if action.input is not None else None
    for change in modifications:
        if change.redact:
            command = _redacted(command) if command is not None else None
            arguments = _redacted(arguments) if arguments is not None else None
        if change.remove and arguments is not None:
            arguments = {k: v for k, v in arguments.items() if k not in change.remove}
        if change.set:
            arguments = {**(arguments or {}), **change.set}
    return action.model_copy(update={"command": command, "input": arguments})


@dataclass
class Mediator:
    """A session's mediator: its context, its agent's key, its receipts."""

    signer: Signer
    agent: AgentIdentity
    receipts: ReceiptLog = field(default_factory=ReceiptLog)
    session_id: str | None = None
    requester: Subject | None = None
    #: The principals between the requester and the agent, outermost first.
    delegation: tuple[Mapping[str, Any], ...] = ()
    context: SessionContext = field(default_factory=SessionContext)
    distance: Distance = lexical_distance
    deferrals: Deferrals = field(default_factory=MemoryDeferrals)
    exporters: tuple[Exporter, ...] = ()
    #: Labels every telemetry event carries (the harness, the deployment).
    telemetry_labels: Mapping[str, Any] = field(default_factory=dict)
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def __post_init__(self) -> None:
        if self.context.session_id is None:
            self.context.session_id = self.session_id
        if not self.exporters:
            from agent_shield.tracing import observe_receipt

            from .export import configured_exporters

            # OpenTelemetry always; the SIEM and SOAR destinations the environment names beside it.
            self.exporters = (observe_receipt, *configured_exporters())

    # -- the session ---------------------------------------------------------

    def state_intent(self, text: str) -> None:
        """What the session was asked, in the person's words; the first statement stays."""
        if text and text.strip() and self.context.intent is None:
            self.context.intent = text.strip()

    def carry(self, *labels: str) -> None:
        """Labels a host gives the session (``confirmed:ticket``): what a context rule may wait for."""
        self.context.carry(labels)

    def completed(self, outcome: Outcome, result: Any = None) -> frozenset[str]:
        """An action that executed: what its result adds to the session's labels."""
        found = result_labels(result)
        self.context.observe(outcome.action, result, outcome.decision, found, self.clock())
        self.context.carry(found)
        return found

    # -- deciding ------------------------------------------------------------

    def evaluate(
        self,
        action: Action,
        context: Context,
        policies: Sequence[Policy],
        *,
        annotations: Mapping[str, Any] | None = None,
        can_modify: bool = True,
    ) -> Outcome:
        """Decide one action; anything that fails on the way is a DENY.

        ``can_modify`` is the host's: False where it cannot hand a modified
        action to what executes it (a coding agent runs its own tools). An
        action a modification applies to is then denied, never run unmodified.
        """
        try:
            return self._evaluate(action, context, policies, annotations, can_modify)
        except Exception as error:
            return self.refused(action, f"the Shield could not decide it ({type(error).__name__}: {error})", policies)

    def refused(self, action: Action, why: str, policies: Sequence[Policy] = ()) -> Outcome:
        """A DENY the mediator itself gives: it could not decide, or could not record the decision."""
        sentence = f"{action.title}: leave it to me — {why}; nothing goes on undecided"
        base = Decision(verdict="deny", decided_by="default", sentence=sentence)
        receipt: dict[str, Any] | None
        try:
            receipt = self._receipt(
                DENY, sentence, action, action, base, policies, extra={"failed": True, "classification": FORBIDDEN}
            )
        except Exception:
            receipt = None
        return Outcome(
            decision=DENY,
            sentence=sentence,
            action=action,
            original=action,
            base=base,
            receipt=receipt,
            classification=FORBIDDEN,
        )

    def _evaluate(  # noqa: C901
        self,
        action: Action,
        context: Context,
        policies: Sequence[Policy],
        annotations: Mapping[str, Any] | None,
        can_modify: bool = True,
    ) -> Outcome:
        if self.requester is None and context.subject is not None:
            self.requester = context.subject
        base = decide(action, context, policies)
        sections = _sections(policies)
        labels = labels_of(action, annotations)
        answer = _OF_VERDICT[base.verdict]
        sentence = base.sentence
        context_rule: str | None = None
        reason: str | None = None

        # The context rules: the strictest document that has a match answers.
        if not (base.verdict == "deny" and base.decided_by in _FINAL):
            for policy, section in sections:
                matching = [
                    rule
                    for rule in section.context
                    if set(rule.after) <= self.context.labels and _matches(rule, action)
                ]
                if not matching:
                    continue
                said = {rule.decision for rule in matching}
                names = ", ".join(repr(rule.name) for rule in matching)
                if len(said) > 1:
                    proposed, why = "defer", f"the {policy.scope} context rules {names} disagree"
                    reason = "conflicting context"
                else:
                    proposed = matching[0].decision
                    because = f" ({matching[0].reason})" if matching[0].reason else ""
                    why = (
                        f"the {policy.scope} context rule {names} says so after {', '.join(matching[0].after)}{because}"
                    )
                stricter_document = base.scope is not None and SCOPES_STRICTEST_FIRST.index(
                    base.scope
                ) < SCOPES_STRICTEST_FIRST.index(policy.scope)
                if stricter_document and _STRICTNESS[proposed] <= _STRICTNESS[answer]:
                    # A stricter document decided: a looser one may tighten it, never lift it.
                    break
                answer, context_rule = proposed, names
                sentence = f"{action.title}: {_WORDS[proposed]} — {why}"
                if proposed == "defer" and reason is None:
                    reason = "context rule"
                break

        # A dogwood set that would refuse in log-only mode, against a Rule that allows: conflicting signals.
        if answer == "allow" and (base.temporal or "").startswith("deny (log only)"):
            answer, reason = "defer", "conflicting signals"
            sentence = (
                f"{action.title}: suspended — a Rule allows it and the dogwood set would refuse it ({base.temporal})"
            )

        # The drift from the stated intent.
        drift: float | None = None
        distance: float | None = None
        intent = next((section.intent for _, section in sections if section.intent is not None), None)
        if intent is not None and self.context.intent:
            distance = max(0.0, min(1.0, float(self.distance(self.context.intent, action_text(action)))))
            self.context.distances.append(distance)
            drift = drift_of(self.context.distances, intent.window)
            if answer in ("allow", "step_up") and drift >= intent.drift.hard:
                answer, reason = "defer", "drift from the stated intent"
                sentence = (
                    f"{action.title}: suspended — the session has drifted {drift:.2f} from what it was asked, "
                    f"at or past the {intent.drift.hard:.2f} a resolver must look at"
                )
            elif answer == "allow" and drift >= intent.drift.soft:
                answer = "step_up"
                sentence = (
                    f"{action.title}: ask me first — the session has drifted {drift:.2f} from what it was asked "
                    f"(asked from {intent.drift.soft:.2f})"
                )

        # The modifications: every document's that match, strictest first.
        proposed_action = action
        modifications: tuple[str, ...] = ()
        if answer in ("allow", "step_up"):
            changes = [change for _, section in sections for change in section.modify if _matches(change, action)]
            if changes:
                changed = modified(action, changes)
                if action_digest(changed) != action_digest(action):
                    names = tuple(change.name for change in changes)
                    said = ", ".join(repr(name) for name in names)
                    if can_modify:
                        proposed_action = changed
                        modifications = names
                        if answer == "allow":
                            sentence = f"{action.title}: do it, modified — {said}"
                    else:
                        answer = "deny"
                        sentence = (
                            f"{action.title}: leave it to me — it goes on only modified ({said}), and what "
                            "executes it here cannot be handed a modified action"
                        )

        timeouts = (
            next((section.timeouts for _, section in sections if section.timeouts is not None), None) or Timeouts()
        )
        resolvers = next((list(section.resolvers) for _, section in sections if section.resolvers), [])
        decision = {
            "allow": MODIFY if modifications else ALLOW,
            "step_up": STEP_UP,
            "defer": DEFER,
            "deny": DENY,
        }[answer]

        now = self.clock()
        classification = classification_of(base.verdict, answer)
        extra: dict[str, Any] = {"classification": classification}
        grant: dict[str, Any] | None = None
        deferral: dict[str, Any] | None = None
        timeout: int | None = None
        receipt_id = uuid.uuid4().hex
        if decision in (ALLOW, MODIFY):
            grant = self._grant(receipt_id, proposed_action, context, now)
            extra["grant"] = grant
        elif decision == STEP_UP:
            timeout = timeouts.step_up_seconds
            extra["step_up"] = {"expires_at": (now + timedelta(seconds=timeout)).isoformat(timespec="milliseconds")}
        elif decision == DEFER:
            timeout = timeouts.defer_seconds
            deferral = new_deferral(
                uuid.uuid4().hex,
                session=self.session_id,
                receipt=receipt_id,
                reason=reason or "deferred",
                title=redact(action.title, environment={}),
                tool=tool_of(action),
                action_class=action.action_class,
                action=action_digest(proposed_action),
                requester=self._requester(context),
                agent=self._agent(),
                resolvers=resolvers,
                timeout_seconds=timeout,
                now=now,
            )
            extra["deferral"] = {
                "id": deferral["id"],
                "reason": deferral["reason"],
                "resolvers": resolvers,
                "expires_at": deferral["expires_at"],
            }
        if context_rule:
            extra["context_rule"] = context_rule
        if modifications:
            extra["modifications"] = list(modifications)
        if intent is not None and self.context.intent and drift is not None and distance is not None:
            extra["intent"] = {
                "digest": digest(self.context.intent),
                "distance_permille": round(distance * 1000),
                "drift_permille": round(drift * 1000),
            }

        self.context.note(proposed_action, decision, labels, now)
        if decision in (ALLOW, MODIFY):
            self.context.carry(labels)
        receipt = self._receipt(
            decision, sentence, action, proposed_action, base, policies, extra=extra, receipt_id=receipt_id, now=now
        )
        if deferral is not None:
            self.deferrals.create(deferral)
        return Outcome(
            decision=decision,
            sentence=sentence,
            action=proposed_action,
            original=action,
            base=base,
            receipt=receipt,
            labels=labels,
            context_rule=context_rule,
            modifications=modifications,
            drift=drift,
            grant=grant,
            deferral=deferral,
            timeout_seconds=timeout,
            classification=classification,
        )

    # -- resolving -----------------------------------------------------------

    def step_up_resolved(
        self,
        outcome: Outcome,
        approved: bool | None,
        *,
        by: str | None = None,
        context: Context,
        policies: Sequence[Policy],
    ) -> Outcome:
        """A step-up answered: approved, declined, or — ``None`` — left without an answer in time (a DENY)."""
        if outcome.decision != STEP_UP:
            raise ValueError("only a step-up is answered this way")
        method = "timeout" if approved is None else "person"
        resolution = {
            "outcome": "allow" if approved else "deny",
            "by": by or ("shield" if approved is None else "person"),
            "method": method,
            "at": self.clock().isoformat(timespec="milliseconds"),
        }
        return self._resolved(outcome, resolution, context, policies, kind="step_up")

    def deferral_resolved(
        self, outcome: Outcome, deferral: Mapping[str, Any], *, context: Context, policies: Sequence[Policy]
    ) -> Outcome:
        """A deferral resolved, by a resolver or by its time running out: the final decision and its receipt."""
        if outcome.decision != DEFER or outcome.deferral is None:
            raise ValueError("only a deferral is resolved this way")
        resolution = deferral.get("resolution")
        if not resolution:
            raise ValueError(f"the deferral {deferral.get('id')} is not resolved")
        return self._resolved(outcome, dict(resolution), context, policies, kind="deferral")

    async def await_deferral(
        self, outcome: Outcome, *, context: Context, policies: Sequence[Policy], poll_seconds: float = 0.5
    ) -> Outcome:
        """Wait for a deferral's resolution; its time running out is a DENY."""
        if outcome.deferral is None:
            raise ValueError("the outcome is not a deferral")
        resolved = await wait_for(self.deferrals, str(outcome.deferral["id"]), poll_seconds=poll_seconds)
        return self.deferral_resolved(outcome, resolved, context=context, policies=policies)

    def _resolved(
        self, outcome: Outcome, resolution: dict[str, Any], context: Context, policies: Sequence[Policy], *, kind: str
    ) -> Outcome:
        goes_on = resolution["outcome"] == "allow"
        decision = (MODIFY if outcome.modifications else ALLOW) if goes_on else DENY
        who = resolution["by"]
        if resolution["method"] == "timeout":
            sentence = f"{outcome.original.title}: leave it to me — nobody answered in time"
        elif goes_on:
            sentence = f"{outcome.original.title}: do it — {who} allowed it"
        else:
            sentence = f"{outcome.original.title}: leave it to me — {who} refused it"
        now = self.clock()
        receipt_id = uuid.uuid4().hex
        extra: dict[str, Any] = {"parent": outcome.id, "resolution": resolution}
        if outcome.classification:
            extra["classification"] = outcome.classification
        if kind == "deferral" and outcome.deferral is not None:
            extra["deferral"] = {"id": outcome.deferral["id"], "reason": outcome.deferral["reason"]}
        if outcome.context_rule:
            extra["context_rule"] = outcome.context_rule
        if outcome.modifications:
            extra["modifications"] = list(outcome.modifications)
        grant = None
        if goes_on:
            grant = self._grant(receipt_id, outcome.action, context, now)
            extra["grant"] = grant
            self.context.carry(outcome.labels)
        self.context.note(outcome.action, decision, outcome.labels, now)
        try:
            receipt = self._receipt(
                decision,
                sentence,
                outcome.original,
                outcome.action,
                outcome.base,
                policies,
                extra=extra,
                receipt_id=receipt_id,
                now=now,
            )
        except Exception as error:
            return self.refused(outcome.original, f"the resolution could not be recorded ({error})", policies)
        return replace(
            outcome,
            decision=decision,
            sentence=sentence,
            receipt=receipt,
            grant=grant,
            timeout_seconds=None,
            parent=outcome.id,
        )

    # -- executing -----------------------------------------------------------

    def _grant(self, receipt_id: str, action: Action, context: Context, now: datetime) -> dict[str, Any]:
        resource = request_for(action, context).resource
        return {
            "receipt": receipt_id,
            "action": action_digest(action),
            "class": action.action_class,
            "resource": f"{resource.type}:{resource.id}",
            "expires_at": (now + timedelta(seconds=GRANT_SECONDS)).isoformat(timespec="milliseconds"),
        }

    def check_execution(self, outcome: Outcome, action: Action) -> None:
        """Refuse an execution that is not the action decided, in its class, within the grant's time."""
        grant = outcome.grant
        if not outcome.goes_on or grant is None:
            raise ExecutionRefused(f"{action.title}: it was not allowed ({outcome.decision})")
        if action.action_class != grant["class"]:
            raise ExecutionRefused(
                f"{action.title}: the grant is for a {grant['class']}, not a {action.action_class} — "
                "a decision's privilege is its own action's"
            )
        if action_digest(action) != grant["action"]:
            raise ExecutionRefused(f"{action.title}: it is not the action that was decided")
        if self.clock() >= datetime.fromisoformat(grant["expires_at"]):
            raise ExecutionRefused(f"{action.title}: the decision is too old to act on; it is decided again")

    # -- receipts ------------------------------------------------------------

    def _requester(self, context: Context | None = None) -> dict[str, Any]:
        subject = self.requester or (context.subject if context is not None else None) or LOCAL_SUBJECT
        return {"type": subject.type, "id": subject.id}

    def _agent(self) -> dict[str, Any]:
        return {
            "id": self.agent.id,
            "key_id": self.signer.key_id,
            "role": self.agent.role,
            "privileges": sorted(self.agent.privileges),
        }

    def _receipt(
        self,
        decision: str,
        sentence: str,
        original: Action,
        action: Action,
        base: Decision,
        policies: Sequence[Policy],
        *,
        extra: Mapping[str, Any] | None = None,
        receipt_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        described: dict[str, Any] = {
            "kind": original.kind,
            "class": original.action_class,
            "tool": tool_of(original),
            "title": redact(original.title, environment={}),
            "digest": action_digest(original),
        }
        if original.path:
            described["path"] = original.path
        if action is not original and action_digest(action) != described["digest"]:
            described["modified_digest"] = action_digest(action)
        decided = {
            key: value
            for key, value in (
                ("verdict", base.verdict),
                ("decided_by", base.decided_by),
                ("scope", base.scope),
                ("rule", base.rule),
                ("authorizer", base.authorizer),
                ("authorization", base.authorization),
                ("temporal", base.temporal),
            )
            if value is not None
        }
        body: dict[str, Any] = {
            "id": receipt_id or uuid.uuid4().hex,
            "ts": (now or self.clock()).isoformat(timespec="milliseconds"),
            "session": self.session_id,
            "decision": decision,
            "reason": redact(sentence, environment={}),
            "action": described,
            "base": decided,
            "requester": self._requester(),
            "delegation": [dict(step) for step in self.delegation],
            "agent": self._agent(),
            "policy": policies_context(policies),
            "context": self.context.summary(),
            **dict(extra or {}),
        }
        receipt = self.receipts.append(body, self.signer)
        row = telemetry_row(receipt, **dict(self.telemetry_labels))
        for export in self.exporters:
            try:
                export(row)
            except Exception:  # noqa: S112
                # Telemetry is a copy: the receipt is kept whether or not a collector took it.
                continue
        return receipt


_WORDS = {"allow": "do it", "step_up": "ask me first", "defer": "suspended", "deny": "leave it to me"}

__all__ = [
    "ALLOW",
    "CLASSIFICATIONS",
    "CONTEXT_ALLOW",
    "CONTEXT_DEFER",
    "CONTEXT_DENY",
    "DEFER",
    "DENY",
    "FORBIDDEN",
    "GRANT_SECONDS",
    "MODIFY",
    "PERMITTED",
    "STEP_UP",
    "AgentIdentity",
    "ExecutionRefused",
    "Exporter",
    "Mediator",
    "Outcome",
    "classification_of",
    "modified",
    "policies_context",
    "policy_digest",
]
