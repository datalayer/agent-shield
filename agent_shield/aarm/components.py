# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM's seven components, as the Shield has them: what each does, what proves it, how it is doing.

AARM names seven components a system is made of. This module says, for
each, what AARM asks of it, what the Shield does, the code that does it,
the requirements it serves and the conformance tests that exercise it —
and reads its **state** from a log of receipts, so a person sees whether
the component is at work and not only whether it exists:

==========  =======================  ==========================================
mediation   Action Mediation Layer   every action as one :class:`Action`, put
                                     to :meth:`Mediator.evaluate` before it runs
context     Context Accumulator      :class:`SessionContext`: the request, the
                                     actions and their results, hash-chained
policy      Policy Engine            the Rules, then the documents' context
                                     rules; each action classed (R3)
approval    Approval Service         STEP_UP: the person of the session is asked
deferral    Deferral Service         DEFER: suspended for a resolver elsewhere
receipts    Receipt Generator        signed, chained receipts, verified offline
telemetry   Telemetry Exporter       each receipt as an event: OpenTelemetry, a
                                     file, an HTTP collector
==========  =======================  ==========================================

``agent-shield aarm components`` prints :func:`report` for this machine; a
deployment's gateway serves the same shape for its own receipts.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .mediator import CLASSIFICATIONS, DEFER, STEP_UP
from .selftest import TESTS


@dataclass(frozen=True)
class Component:
    """One of AARM's seven components."""

    id: str
    name: str
    #: What AARM asks of it.
    asks: str
    #: What the Shield does.
    does: str
    #: The code that does it.
    implemented_by: tuple[str, ...]
    requirements: tuple[str, ...]
    #: The conformance tests that exercise it, by their title in :data:`.selftest.TESTS`.
    tests: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "asks": self.asks,
            "does": self.does,
            "implemented_by": list(self.implemented_by),
            "requirements": list(self.requirements),
        }


COMPONENTS: tuple[Component, ...] = (
    Component(
        id="mediation",
        name="Action Mediation Layer",
        asks="Intercept every tool invocation and normalize it into one schema before anything executes.",
        does=(
            "Every host turns what is about to happen into one Action (its kind, its class, its tool, its "
            "resource) and puts it to the mediator first: a pydantic-ai tool call, a coding agent's "
            "permission request, a call through the MCP gateway. What cannot be decided or recorded is "
            "refused, and what executes is checked against the grant of the decision."
        ),
        implemented_by=(
            "agent_shield.policy.model.Action",
            "agent_shield.aarm.mediator.Mediator.evaluate",
            "agent_shield.aarm.mediator.Mediator.check_execution",
        ),
        requirements=("R1", "R9"),
        tests=(
            "Submit action matching DENY policy",
            "Make AARM system unavailable, submit action",
            "Submit read operation",
        ),
    ),
    Component(
        id="context",
        name="Context Accumulator",
        asks=(
            "Keep an append-only, hash-chained log of the session: the original request, the prior actions, "
            "the data accessed and the tool outputs, so each decision is made against all of it."
        ),
        does=(
            "The session keeps what it was asked, every action put to the Shield with its decision, the "
            "digest of what each one gave back and the labels of the data touched (sensitive, external, "
            "outside), each entry carrying the hash of the one before. The policy engine reads it at every "
            "action; the drift from what was asked is measured on it."
        ),
        implemented_by=(
            "agent_shield.aarm.context.SessionContext",
            "agent_shield.aarm.context.labels_of",
            "agent_shield.aarm.context.drift_of",
        ),
        requirements=("R2", "R7"),
        tests=(
            "Execute action sequence, inspect context at step N",
            "Tamper with prior context entry (if hash-chained)",
            "Execute diverging action sequence exceeding drift threshold",
        ),
    ),
    Component(
        id="policy",
        name="Policy Engine",
        asks=(
            "Evaluate each action against static policy and against the session's intent, classing it "
            "forbidden, context-dependent deny, context-dependent allow or context-dependent defer."
        ),
        does=(
            "The Rules, the limits, the authorizer and the dogwood set answer first; the documents' context "
            "rules then read what the session accumulated and may refuse what a Rule allowed, let go on what "
            "a Rule refused, or suspend what is ambiguous. Each receipt says the class and one of the five "
            "decisions: ALLOW, DENY, MODIFY, STEP_UP, DEFER."
        ),
        implemented_by=(
            "agent_shield.policy.decide.decide",
            "agent_shield.policy.aarm.Aarm",
            "agent_shield.aarm.mediator.classification_of",
        ),
        requirements=("R3", "R4"),
        tests=(
            "Submit forbidden action",
            "Submit allowed action after sensitive data access (context-dependent deny)",
            "Submit denied action with confirming context (context-dependent allow)",
            "Submit action with ambiguous/conflicting context",
            "Trigger each of 5 decision types",
        ),
    ),
    Component(
        id="approval",
        name="Approval Service",
        asks="Handle step-up authorization for high-risk or ambiguous actions: a person in the loop.",
        does=(
            "A STEP_UP pauses the action and asks the person of the session, with the sentence that says "
            "why. An approval, a refusal and an answer that did not come in time each write a second "
            "receipt that names the first; no answer in time is a DENY."
        ),
        implemented_by=("agent_shield.aarm.mediator.Mediator.step_up_resolved",),
        requirements=("R4",),
        tests=("STEP_UP with no response within timeout",),
    ),
    Component(
        id="deferral",
        name="Deferral Service",
        asks=(
            "Suspend an action when context is insufficient or conflicting, and resolve it once enough is "
            "known to decide."
        ),
        does=(
            "A DEFER suspends the action with nothing executed and files it for a resolver outside the "
            "session: the rules that disagreed, the signals that conflicted, or a session drifted past its "
            "threshold. The resolver allows or refuses; a deferral nobody resolved in time is a DENY. The "
            "resolution's receipt keeps the identity of the first."
        ),
        implemented_by=(
            "agent_shield.aarm.deferral.Deferrals",
            "agent_shield.aarm.mediator.Mediator.deferral_resolved",
        ),
        requirements=("R1", "R4", "R5", "R6"),
        tests=(
            "Submit action matching DEFER condition",
            "DEFER with no resolution within timeout",
            "Verify deferred action receipt",
            "Defer action, then resolve",
        ),
    ),
    Component(
        id="receipts",
        name="Receipt Generator",
        asks=(
            "Produce cryptographically signed records binding action, context, decision and outcome: what "
            "reconstructs, months later, what happened."
        ),
        does=(
            "Every decision writes a receipt: the action's digest, the requester and the delegation, the "
            "agent and its key, the policy's hash, the context's head, the decision and its reason. It is "
            "signed with the agent's Ed25519 key and chained to the receipt before; anybody with the public "
            "key verifies the log offline."
        ),
        implemented_by=(
            "agent_shield.aarm.receipts.ReceiptLog",
            "agent_shield.aarm.receipts.sealed",
            "agent_shield.aarm.receipts.verify",
        ),
        requirements=("R5", "R6"),
        tests=(
            "Generate receipts for ALLOW, DENY, MODIFY, STEP_UP, DEFER",
            "Verify receipt signature offline",
            "Tamper with requester context or policy hash in receipt",
            "Submit from different principals and sessions",
        ),
    ),
    Component(
        id="telemetry",
        name="Telemetry Exporter",
        asks="Push structured events into the SIEM and SOAR pipelines already in place.",
        does=(
            "Each receipt leaves as one structured event — identifiers, digests and the decision's sentence, "
            "secrets redacted — on OpenTelemetry, and to a file or an HTTP collector where the "
            "environment names one, in the Shield's own JSON or as an OCSF, ECS or CEF event. A destination "
            "that fails loses no receipt and is counted."
        ),
        implemented_by=(
            "agent_shield.aarm.receipts.telemetry_row",
            "agent_shield.tracing.observe_receipt",
            "agent_shield.aarm.export",
        ),
        requirements=("R8",),
        tests=("Configure SIEM export",),
    ),
)

BY_ID: dict[str, Component] = {component.id: component for component in COMPONENTS}


def _count(rows: Iterable[Mapping[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = row.get(key)
        if value is not None:
            counts[str(value)] = counts.get(str(value), 0) + 1
    return counts


def _expired(receipt: Mapping[str, Any], kind: str, now: datetime) -> bool:
    expires = (receipt.get(kind) or {}).get("expires_at")
    try:
        return bool(expires) and now >= datetime.fromisoformat(str(expires))
    except ValueError:
        return False


def state_of(
    receipts: Sequence[Mapping[str, Any]],
    *,
    verified: bool | None = None,
    problems: Sequence[str] = (),
    key_id: str | None = None,
    pending_deferrals: int | None = None,
    exporters: Sequence[Mapping[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, dict[str, Any]]:
    """Each component's state, read from a log of receipts and what its host knows beside it.

    Only what the receipts say is counted: a figure the log cannot give is
    absent, never guessed.
    """
    moment = now or datetime.now(timezone.utc)
    answered = {str(row["parent"]) for row in receipts if row.get("parent")}
    step_ups = [row for row in receipts if row.get("decision") == STEP_UP]
    deferred = [row for row in receipts if row.get("decision") == DEFER]
    resolutions = [row.get("resolution") or {} for row in receipts if row.get("resolution")]

    def waiting(rows: list[Mapping[str, Any]], kind: str) -> int:
        return sum(1 for row in rows if str(row.get("id")) not in answered and not _expired(row, kind, moment))

    sessions = {str(row["session"]) for row in receipts if row.get("session")}
    last_context = next((row.get("context") for row in reversed(receipts) if row.get("context")), None) or {}
    classes = _count(receipts, "classification")
    state: dict[str, dict[str, Any]] = {
        "mediation": {
            "actions": len([row for row in receipts if not row.get("parent")]),
            "by_tool_kind": _count((row.get("action") or {} for row in receipts if not row.get("parent")), "kind"),
            "refused_undecided": sum(1 for row in receipts if row.get("failed")),
            "last_at": receipts[-1].get("ts") if receipts else None,
        },
        "context": {
            "sessions": len(sessions),
            "last_session_entries": last_context.get("entries"),
            "last_session_labels": list(last_context.get("labels") or []),
            "drift_measured": sum(1 for row in receipts if row.get("intent")),
        },
        "policy": {
            "decisions": _count(receipts, "decision"),
            "classifications": {name: classes.get(name, 0) for name in CLASSIFICATIONS},
            "by_context_rule": sum(1 for row in receipts if row.get("context_rule")),
        },
        "approval": {
            "asked": len(step_ups),
            "waiting": waiting(step_ups, "step_up"),
            "approved": sum(1 for r in resolutions if r.get("method") == "person" and r.get("outcome") == "allow"),
            "refused": sum(1 for r in resolutions if r.get("method") == "person" and r.get("outcome") == "deny"),
            "timed_out": sum(
                1
                for row in receipts
                if (row.get("resolution") or {}).get("method") == "timeout" and not row.get("deferral")
            ),
        },
        "deferral": {
            "suspended": len(deferred),
            "waiting": pending_deferrals if pending_deferrals is not None else waiting(deferred, "deferral"),
            "resolved": sum(1 for row in receipts if row.get("resolution") and row.get("deferral")),
            "by_reason": _count((row.get("deferral") or {} for row in deferred), "reason"),
        },
        "receipts": {
            "receipts": len(receipts),
            "verified": verified,
            "problems": list(problems),
            "key_id": key_id
            or next(((row.get("agent") or {}).get("key_id") for row in reversed(receipts) if row.get("agent")), None),
            "head": receipts[-1].get("hash") if receipts else None,
        },
        "telemetry": {"exporters": [dict(row) for row in exporters] if exporters is not None else None},
    }
    return state


def _tests_of(component: Component, selftest: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if selftest is None:
        return []
    by_title = {row["test"]: row for row in selftest.get("rows", [])}
    return [
        {key: by_title[title][key] for key in ("req", "level", "test", "status", "notes")}
        for title in component.tests
        if title in by_title
    ]


def report(
    selftest: Mapping[str, Any] | None = None, state: Mapping[str, Mapping[str, Any]] | None = None
) -> dict[str, Any]:
    """The seven components: what each is, whether its tests pass, and its state.

    ``status`` is ``pass`` when every test of the component passed, ``fail``
    when one did not, ``na`` when the tests were not run.
    """
    rows: list[dict[str, Any]] = []
    for component in COMPONENTS:
        tests = _tests_of(component, selftest)
        failed = [row for row in tests if row["status"] != "pass"]
        rows.append(
            {
                **component.to_json(),
                "status": "na" if not tests else "fail" if failed else "pass",
                "tests": tests,
                "state": dict((state or {}).get(component.id) or {}),
            }
        )
    return {
        "standard": "AARM",
        "version": "1.0",
        "ran_at": (selftest or {}).get("ran_at"),
        "level": (selftest or {}).get("level"),
        "passed": sum(1 for row in rows if row["status"] == "pass"),
        "components": rows,
    }


def untested() -> list[str]:
    """The conformance tests no component claims: empty, or the table above is behind the tests."""
    claimed = {title for component in COMPONENTS for title in component.tests}
    return [title for _, _, title, _, _ in TESTS if title not in claimed]


__all__ = ["BY_ID", "COMPONENTS", "Component", "report", "state_of", "untested"]
