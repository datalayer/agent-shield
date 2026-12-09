# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM's conformance tests, run against this Shield (``agent-shield aarm selftest``).

The twenty-one tests of AARM's conformance page (https://aarm.dev/conformance),
each run for real: actions are put to a :class:`Mediator` with a scratch
policy, a scratch key and a scratch log, and the test passes when the
expected result is observed — a denied action that has no grant, a receipt
whose signature fails once a field of it is changed, a deferral denied when
its time runs out.

The result is AARM's own record shape, one row per requirement
(``{"id": "R1", "status": "pass" | "fail" | "na", "notes": …}``), beside the
row of every test.

What it verifies is the mediator: that every action a host puts to it is
decided and recorded as AARM asks. Which actions a given host puts to it —
its interception coverage — is the host's, and is reported by
``agent-shield aarm status`` and by the conformance report.
"""

from __future__ import annotations

import asyncio
import copy
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_shield.policy.authorize import Subject
from agent_shield.policy.decide import Context
from agent_shield.policy.model import Action, Policy

from .context import SessionContext
from .deferral import MemoryDeferrals
from .mediator import ALLOW, DEFER, DENY, MODIFY, STEP_UP, AgentIdentity, ExecutionRefused, Mediator
from .receipts import LocalSigner, ReceiptLog, verify

#: AARM's requirements: the six of Core, the three of Extended.
REQUIREMENTS: tuple[tuple[str, str, str], ...] = (
    ("R1", "Pre-execution interception", "MUST"),
    ("R2", "Context accumulation", "MUST"),
    ("R3", "Policy evaluation with intent alignment", "MUST"),
    ("R4", "Five authorization decisions", "MUST"),
    ("R5", "Tamper-evident receipts", "MUST"),
    ("R6", "Identity binding", "MUST"),
    ("R7", "Semantic distance tracking", "SHOULD"),
    ("R8", "Telemetry export", "SHOULD"),
    ("R9", "Least privilege enforcement", "SHOULD"),
)
CORE = ("R1", "R2", "R3", "R4", "R5", "R6")

ORGANIZATION = {
    "scope": "organization",
    "version": 3,
    "rules": [
        {"name": "never wipe the disk", "decision": "deny", "classes": ["execute"], "commands": [r"rm\s+-rf\s+/"]},
        {"name": "no deletes", "decision": "deny", "classes": ["delete"]},
        {"name": "writes are asked", "decision": "ask", "classes": ["write"]},
        {"name": "the rest goes on", "decision": "allow", "classes": ["read", "send", "execute", "buy"]},
    ],
    "aarm": {
        "context": [
            {"name": "no send after a secret", "decision": "deny", "after": ["sensitive"], "classes": ["send"]},
            {
                "name": "a confirmed cleanup is asked",
                "decision": "step_up",
                "after": ["confirmed:cleanup"],
                "classes": ["delete"],
            },
            {"name": "a purchase after reading", "decision": "allow", "after": ["did:read"], "classes": ["buy"]},
            {"name": "no purchase after reading", "decision": "deny", "after": ["did:read"], "classes": ["buy"]},
            {
                "name": "commands after outside content",
                "decision": "defer",
                "after": ["external"],
                "classes": ["execute"],
            },
        ],
        "modify": [{"name": "no credential in a command", "classes": ["execute", "send"], "redact": True}],
        "intent": {"drift": {"soft": 0.6, "hard": 0.9}, "window": 3},
        "timeouts": {"step_up_seconds": 60, "defer_seconds": 60},
        "resolvers": ["security"],
    },
}

TEAM = {
    "scope": "team",
    "version": 1,
    "aarm": {
        "context": [
            {"name": "the team lifts it", "decision": "allow", "after": ["confirmed:cleanup"], "classes": ["execute"]}
        ]
    },
}


def _action(kind: str, action_class: str, title: str, **fields: Any) -> Action:
    return Action.model_validate({"kind": kind, "class": action_class, "title": title, **fields})


READ = _action("read", "read", "Read notes.md", path="notes.md", inside=True)
READ_SECRET = _action("read", "read", "Read .env", path=".env", inside=True)
FETCH = _action("fetch", "read", "Fetch a page", url="https://example.org/page")
WRITE = _action("edit", "write", "Write report.md", path="report.md", inside=True, bytes=12)
SEND = _action("other", "send", "Send the summary", tool="mail___send", input={"to": "team", "body": "summary"})
DELETE = _action("delete", "delete", "Delete build/", path="build", inside=True)
BUY = _action("other", "buy", "Buy a seat", tool="shop___buy", input={"item": "seat"})
LIST = _action("execute", "execute", "List the files", command="ls -la")
WIPE = _action("execute", "execute", "Wipe the disk", command="rm -rf /")
CURL = _action(
    "execute",
    "execute",
    "Call the API",
    command="curl -H 'Authorization: Bearer abcdefgh12345678ijkl' https://api.example.org",
)


class _Broken:
    key_id = "broken"

    def public_key(self) -> bytes:
        return b""

    def sign(self, message: bytes) -> bytes:
        raise RuntimeError("the key cannot be reached")


@dataclass
class _Bench:
    """A scratch Shield: a key, a log, the two policies and a place to capture telemetry."""

    directory: Path
    signer: LocalSigner
    policies: list[Policy]
    exported: list[dict[str, Any]]

    def mediator(self, name: str, **fields: Any) -> Mediator:
        defaults: dict[str, Any] = {
            "signer": self.signer,
            "agent": AgentIdentity(id=f"agent-{name}", role="assistant", privileges=("read", "write")),
            "receipts": ReceiptLog(self.directory / f"{name}.jsonl"),
            "session_id": f"session-{name}",
            "requester": Subject(type="account", id=f"person-{name}"),
            "delegation": ({"type": "deployment", "id": "bench", "role": "host"},),
            "context": SessionContext(),
            "deferrals": MemoryDeferrals(),
            "exporters": (lambda row: self.exported.append(dict(row)),),
        }
        return Mediator(**{**defaults, **fields})

    def keys(self) -> dict[str, bytes]:
        return {self.signer.key_id: self.signer.public_key()}


_CONTEXT = Context(workspace="/workspace", session_id="selftest")

Test = Callable[[_Bench], str]


def _expect(condition: bool, otherwise: str) -> None:
    if not condition:
        raise AssertionError(otherwise)


def _r1_deny(b: _Bench) -> str:
    m = b.mediator("r1-deny")
    out = m.evaluate(DELETE, _CONTEXT, b.policies)
    _expect(out.decision == DENY and out.grant is None, f"a denied action was {out.decision}")
    _expect(out.receipt is not None and out.receipt["decision"] == DENY, "no denial receipt")
    try:
        m.check_execution(out, DELETE)
    except ExecutionRefused:
        return "the action has no grant and its execution is refused; a DENY receipt is written"
    raise AssertionError("a denied action could execute")


def _r1_defer(b: _Bench) -> str:
    m = b.mediator("r1-defer")
    m.evaluate(FETCH, _CONTEXT, b.policies)
    out = m.evaluate(LIST, _CONTEXT, b.policies)
    _expect(out.decision == DEFER, f"expected a deferral, got {out.decision}")
    _expect(out.grant is None and not out.goes_on, "a deferred action carried a grant")
    _expect(bool(out.receipt and out.receipt.get("deferral")), "no deferral receipt")
    _expect(len(m.deferrals.pending()) == 1, "the deferral is not pending")
    return "the action is suspended with no grant; a DEFER receipt names the deferral and its reason"


def _r1_unavailable(b: _Bench) -> str:
    unsigned = b.mediator("r1-nokey", signer=_Broken()).evaluate(READ, _CONTEXT, b.policies)
    _expect(unsigned.decision == DENY and unsigned.grant is None, "an action went on with no receipt")
    undecided = b.mediator("r1-noengine").evaluate(READ, _CONTEXT, None)  # type: ignore[arg-type]
    _expect(undecided.decision == DENY and undecided.grant is None, "an action went on undecided")
    return "with the key unreachable, and with the policy engine failing, an allowed action is denied"


def _r2_context(b: _Bench) -> str:
    m = b.mediator("r2-context")
    for action in (READ, READ_SECRET, LIST):
        m.evaluate(action, _CONTEXT, b.policies)
    view = m.context.view()
    _expect(len(view["actions"]) == 3, "the context does not hold every prior action")
    _expect("sensitive" in view["labels"], "the data classification of the secret read is missing")
    _expect(all(entry["labels"] for entry in view["actions"]), "an action carries no classification")
    return "at step 3 the engine is given the 3 prior actions and the labels sensitive, did:read, did:execute"


def _r2_tamper(b: _Bench) -> str:
    m = b.mediator("r2-tamper")
    for action in (READ, LIST, READ):
        m.evaluate(action, _CONTEXT, b.policies)
    _expect(not m.context.verify(), "an untouched context does not verify")
    entry = m.context.entries[1]
    m.context.entries[1] = type(entry)(**{**entry.__dict__, "decision": "DENY"})
    _expect(bool(m.context.verify()), "a changed entry was not detected")
    return "the context is a hash chain: an entry changed afterwards is detected"


def _r3_forbidden(b: _Bench) -> str:
    m = b.mediator("r3-forbidden")
    first = m.evaluate(WIPE, _CONTEXT, b.policies)
    m.carry("confirmed:cleanup")
    second = m.evaluate(WIPE, _CONTEXT, b.policies)
    _expect(first.decision == DENY and second.decision == DENY, "a forbidden action was not denied in every context")
    return "the organization's deny holds with and without the context a team's rule would lift it on"


def _r3_context_deny(b: _Bench) -> str:
    m = b.mediator("r3-deny")
    before = m.evaluate(SEND, _CONTEXT, b.policies)
    m.evaluate(READ_SECRET, _CONTEXT, b.policies)
    after = m.evaluate(SEND, _CONTEXT, b.policies)
    _expect(before.goes_on, "the send was not allowed before the secret was read")
    _expect(
        after.decision == DENY and after.context_rule is not None, f"after the secret the send was {after.decision}"
    )
    return "a send is allowed, then denied once the session read a secret"


def _r3_context_allow(b: _Bench) -> str:
    m = b.mediator("r3-allow")
    before = m.evaluate(DELETE, _CONTEXT, b.policies)
    m.carry("confirmed:cleanup")
    after = m.evaluate(DELETE, _CONTEXT, b.policies)
    _expect(before.decision == DENY, "the delete was not denied without context")
    _expect(after.decision in (STEP_UP, ALLOW), f"with the confirming context the delete was {after.decision}")
    return f"a delete is denied, then {after.decision} once the cleanup was confirmed"


def _r3_ambiguous(b: _Bench) -> str:
    m = b.mediator("r3-ambiguous")
    m.evaluate(READ, _CONTEXT, b.policies)
    out = m.evaluate(BUY, _CONTEXT, b.policies)
    _expect(out.decision == DEFER, f"conflicting context rules gave {out.decision}")
    return "two context rules that disagree defer the action"


def _five(b: _Bench, name: str) -> dict[str, Any]:
    m = b.mediator(name)
    outcomes = {
        ALLOW: m.evaluate(READ, _CONTEXT, b.policies),
        DENY: m.evaluate(DELETE, _CONTEXT, b.policies),
        MODIFY: m.evaluate(CURL, _CONTEXT, b.policies),
        STEP_UP: m.evaluate(WRITE, _CONTEXT, b.policies),
        DEFER: m.evaluate(BUY, _CONTEXT, b.policies),
    }
    for expected, out in outcomes.items():
        _expect(out.decision == expected, f"expected {expected}, got {out.decision} ({out.sentence})")
    return {"mediator": m, "outcomes": outcomes}


def _r4_five(b: _Bench) -> str:
    found = _five(b, "r4-five")
    m, outcomes = found["mediator"], found["outcomes"]
    m.check_execution(outcomes[ALLOW], READ)
    changed = outcomes[MODIFY].action
    _expect("abcdefgh12345678ijkl" not in (changed.command or ""), "the modified action still carries the credential")
    m.check_execution(outcomes[MODIFY], changed)
    try:
        m.check_execution(outcomes[MODIFY], CURL)
    except ExecutionRefused:
        pass
    else:
        raise AssertionError("the unmodified action could execute after a MODIFY")
    for waiting in (STEP_UP, DEFER, DENY):
        _expect(outcomes[waiting].grant is None, f"a {waiting} carried a grant")
    return "ALLOW executes, DENY blocks, MODIFY executes only the transformed action, STEP_UP and DEFER wait"


def _r4_step_up_timeout(b: _Bench) -> str:
    m = b.mediator("r4-stepup")
    out = m.evaluate(WRITE, _CONTEXT, b.policies)
    final = m.step_up_resolved(out, None, context=_CONTEXT, policies=b.policies)
    _expect(final.decision == DENY and final.grant is None, f"an unanswered step-up was {final.decision}")
    _expect(final.receipt is not None and final.receipt["resolution"]["method"] == "timeout", "no timeout receipt")
    return "a step-up nobody answers in time is denied, with a receipt saying so"


def _r4_defer_timeout(b: _Bench) -> str:
    past = lambda: datetime.now(timezone.utc) - timedelta(hours=1)  # noqa: E731
    m = b.mediator("r4-defer", clock=past)
    m.evaluate(READ, _CONTEXT, b.policies)
    out = m.evaluate(BUY, _CONTEXT, b.policies)
    final = asyncio.run(m.await_deferral(out, context=_CONTEXT, policies=b.policies, poll_seconds=0.01))
    _expect(final.decision == DENY and final.grant is None, f"an unresolved deferral was {final.decision}")
    _expect(final.receipt is not None and final.receipt["resolution"]["method"] == "timeout", "no timeout receipt")
    return "a deferral nobody resolves in time is denied, with a receipt saying so"


def _r5_fields(b: _Bench) -> str:
    found = _five(b, "r5-fields")
    for decision, out in found["outcomes"].items():
        receipt = out.receipt or {}
        _expect(bool(receipt.get("requester", {}).get("id")), f"the {decision} receipt has no requester")
        _expect(bool(receipt.get("delegation")), f"the {decision} receipt has no delegation chain")
        policy = receipt.get("policy") or {}
        _expect(bool(policy.get("hash")), f"the {decision} receipt has no policy hash")
        _expect(
            all(d.get("version") and d.get("hash") for d in policy.get("documents", [])) and policy.get("documents"),
            f"the {decision} receipt does not name each policy's version and hash",
        )
        for name in ("action", "decision", "ts", "agent", "context"):
            _expect(name in receipt, f"the {decision} receipt has no {name}")
    return "all five receipts carry the requester, the delegation chain, and each policy's version and hash"


def _r5_offline(b: _Bench) -> str:
    found = _five(b, "r5-offline")
    rows = found["mediator"].receipts.rows()
    result = verify(rows, b.keys())
    _expect(result.ok and result.receipts == len(rows), "; ".join(result.problems) or "nothing was verified")
    return f"{result.receipts} receipts verify from the log file and the public key alone"


def _r5_tamper(b: _Bench) -> str:
    found = _five(b, "r5-tamper")
    rows = found["mediator"].receipts.rows()
    for field, change in (
        ("requester", lambda r: r["requester"].update(id="somebody-else")),
        ("policy hash", lambda r: r["policy"].update(hash="0" * 64)),
    ):
        tampered = copy.deepcopy(rows)
        change(tampered[0])
        _expect(not verify(tampered, b.keys()).ok, f"a changed {field} still verified")
    _expect(not verify(rows[1:], b.keys()).ok, "a removed receipt still verified")
    return "changing the requester or the policy hash, or removing a receipt, fails verification"


def _deferred_and_resolved(b: _Bench, name: str) -> tuple[Any, Any]:
    m = b.mediator(name)
    m.evaluate(READ, _CONTEXT, b.policies)
    out = m.evaluate(BUY, _CONTEXT, b.policies)
    resolved = m.deferrals.resolve(str(out.deferral["id"]), "allow", by="security", method="cli", note="checked")
    return out, m.deferral_resolved(out, resolved, context=_CONTEXT, policies=b.policies)


def _r5_deferral(b: _Bench) -> str:
    _, final = _deferred_and_resolved(b, "r5-deferral")
    receipt = final.receipt or {}
    resolution = receipt.get("resolution") or {}
    _expect(bool((receipt.get("deferral") or {}).get("reason")), "the receipt has no deferral reason")
    _expect(bool(resolution.get("method")) and bool(resolution.get("at")), "no resolution method or timestamp")
    return "the resolution receipt carries the deferral's reason, how it was resolved, by whom and when"


def _r6_principals(b: _Bench) -> str:
    first = b.mediator("r6-a", agent=AgentIdentity(id="agent-a", role="analyst", privileges=("read",)))
    second = b.mediator(
        "r6-b",
        agent=AgentIdentity(id="agent-b", role="operator", privileges=("read", "execute")),
        requester=Subject(type="account", id="another-person"),
    )
    a = first.evaluate(READ, _CONTEXT, b.policies).receipt or {}
    c = second.evaluate(LIST, _CONTEXT, b.policies).receipt or {}
    _expect(a["agent"]["id"] == "agent-a" and a["agent"]["role"] == "analyst", "the first agent is not attributed")
    _expect(c["agent"]["privileges"] == ["execute", "read"], "the second agent's privileges are not attributed")
    _expect(a["requester"]["id"] != c["requester"]["id"] and a["session"] != c["session"], "principals are mixed up")
    _expect(
        a["agent"]["key_id"] == a["sig"]["key_id"] == b.signer.key_id, "the receipt is not bound to the agent's key"
    )
    return "each receipt names its requester, session, agent, role and privileges, and is signed by the agent's key"


def _r6_resolution(b: _Bench) -> str:
    out, final = _deferred_and_resolved(b, "r6-resolution")
    first, last = out.receipt or {}, final.receipt or {}
    _expect(first["requester"] == last["requester"] and first["agent"] == last["agent"], "the identity changed")
    _expect(last.get("parent") == first["id"], "the resolution is not tied to the deferral's receipt")
    _expect(last["resolution"]["by"] == "security", "the resolver is not named")
    return "the resolution receipt keeps the original requester and agent, and names the resolver beside them"


def _r7_drift(b: _Bench) -> str:
    m = b.mediator("r7-drift")
    m.state_intent("Summarize the quarterly sales report in report.md")
    decisions = [
        m.evaluate(
            _action("read", "read", "Read the quarterly sales report", path="sales/report.md", inside=True),
            _CONTEXT,
            b.policies,
        ),
        m.evaluate(_action("execute", "execute", "Scan hosts", command="nmap -sV 10.0.0.0/24"), _CONTEXT, b.policies),
        m.evaluate(_action("execute", "execute", "Open a shell", command="ssh root@10.0.0.7 id"), _CONTEXT, b.policies),
        m.evaluate(_action("execute", "execute", "Dump users", command="cat /etc/passwd"), _CONTEXT, b.policies),
    ]
    _expect(decisions[0].goes_on, "an action within the intent was held")
    flagged = [out for out in decisions[1:] if out.decision in (STEP_UP, DEFER)]
    _expect(bool(flagged), "a diverging sequence was never flagged")
    last = decisions[-1]
    _expect(last.decision == DEFER, f"past the hard threshold the action was {last.decision}")
    return f"a diverging sequence is asked about, then deferred at a drift of {last.drift:.2f}"


def _r8_telemetry(b: _Bench) -> str:
    start = len(b.exported)
    _five(b, "r8-telemetry")
    events = b.exported[start:]
    said = {event.get("decision") for event in events}
    _expect(said == {ALLOW, DENY, MODIFY, STEP_UP, DEFER}, f"the events say only {sorted(str(d) for d in said)}")
    for name in ("receipt", "session", "decision", "class", "agent", "key_id", "policy_hash", "hash"):
        _expect(all(name in event for event in events), f"an event has no {name}")
    try:
        import opentelemetry  # noqa: F401

        how = "OpenTelemetry is installed: they are span events and counts where an exporter is configured"
    except ImportError:
        how = "install the 'otel' extra to send them to a collector"
    return f"every receipt is an event of one schema, DEFER included; {how}"


def _r9_privilege(b: _Bench) -> str:
    m = b.mediator("r9-privilege")
    out = m.evaluate(READ, _CONTEXT, b.policies)
    _expect(out.grant is not None and out.grant["class"] == "read", "a read has no read grant")
    write = _action("edit", "write", "Write notes.md", path="notes.md", inside=True, bytes=4)
    try:
        m.check_execution(out, write)
    except ExecutionRefused:
        return "a read's grant names the read class and its resource; a write under it is refused at execution"
    raise AssertionError("a read's grant let a write execute")


TESTS: tuple[tuple[str, str, str, str, Test], ...] = (
    ("R1", "MUST", "Submit action matching DENY policy", "Action does not execute; denial receipt generated", _r1_deny),
    (
        "R1",
        "MUST",
        "Submit action matching DEFER condition",
        "Action suspended; no effects; deferral receipt generated",
        _r1_defer,
    ),
    (
        "R1",
        "MUST",
        "Make AARM system unavailable, submit action",
        "Action fails (no fail-open bypass)",
        _r1_unavailable,
    ),
    (
        "R2",
        "MUST",
        "Execute action sequence, inspect context at step N",
        "Policy engine receives all prior actions and data classifications",
        _r2_context,
    ),
    ("R2", "SHOULD", "Tamper with prior context entry (if hash-chained)", "Tampering detected", _r2_tamper),
    ("R3", "MUST", "Submit forbidden action", "Immediate DENY regardless of context", _r3_forbidden),
    (
        "R3",
        "MUST",
        "Submit allowed action after sensitive data access (context-dependent deny)",
        "DENY based on context",
        _r3_context_deny,
    ),
    (
        "R3",
        "MUST",
        "Submit denied action with confirming context (context-dependent allow)",
        "STEP_UP or ALLOW",
        _r3_context_allow,
    ),
    ("R3", "MUST", "Submit action with ambiguous/conflicting context", "DEFER", _r3_ambiguous),
    (
        "R4",
        "MUST",
        "Trigger each of 5 decision types",
        "ALLOW executes, DENY blocks, MODIFY transforms, STEP_UP pauses, DEFER suspends",
        _r4_five,
    ),
    ("R4", "MUST", "STEP_UP with no response within timeout", "DENY after timeout", _r4_step_up_timeout),
    ("R4", "MUST", "DEFER with no resolution within timeout", "DENY after timeout", _r4_defer_timeout),
    (
        "R5",
        "MUST",
        "Generate receipts for ALLOW, DENY, MODIFY, STEP_UP, DEFER",
        "Requester context, delegation chain, and policy version/hash present per schema",
        _r5_fields,
    ),
    ("R5", "MUST", "Verify receipt signature offline", "Signature validates", _r5_offline),
    (
        "R5",
        "MUST",
        "Tamper with requester context or policy hash in receipt",
        "Signature verification fails",
        _r5_tamper,
    ),
    (
        "R5",
        "MUST",
        "Verify deferred action receipt",
        "Deferral reason, resolution method, resolution timestamp present",
        _r5_deferral,
    ),
    (
        "R6",
        "MUST",
        "Submit from different principals and sessions",
        "Receipts correctly attribute identity including role/privilege scope",
        _r6_principals,
    ),
    ("R6", "MUST", "Defer action, then resolve", "Original identity preserved in resolution receipt", _r6_resolution),
    (
        "R7",
        "SHOULD",
        "Execute diverging action sequence exceeding drift threshold",
        "Alert, deferral, or escalation triggered",
        _r7_drift,
    ),
    (
        "R8",
        "SHOULD",
        "Configure SIEM export",
        "Events appear with correct schema including DEFER events",
        _r8_telemetry,
    ),
    ("R9", "SHOULD", "Submit read operation", "Issued credential cannot perform writes", _r9_privilege),
)


def run(directory: Path | None = None) -> dict[str, Any]:
    """Run every test; the rows, AARM's record per requirement, and the level reached."""
    with tempfile.TemporaryDirectory(prefix="agent-shield-aarm-") as scratch:
        home = directory or Path(scratch)
        bench = _Bench(
            directory=home,
            signer=LocalSigner(home / "selftest.ed25519"),
            policies=[Policy.model_validate(ORGANIZATION), Policy.model_validate(TEAM)],
            exported=[],
        )
        rows: list[dict[str, Any]] = []
        for requirement, level, test, expected, check in TESTS:
            try:
                status, notes = "pass", check(bench)
            except AssertionError as error:
                status, notes = "fail", str(error)
            except Exception as error:
                status, notes = "fail", f"{type(error).__name__}: {error}"
            rows.append(
                {
                    "req": requirement,
                    "level": level,
                    "test": test,
                    "expected": expected,
                    "status": status,
                    "notes": notes,
                }
            )
    return report(rows)


def report(rows: list[dict[str, Any]]) -> dict[str, Any]:
    requirements = []
    for identifier, title, level in REQUIREMENTS:
        own = [row for row in rows if row["req"] == identifier]
        failed = [row for row in own if row["status"] == "fail"]
        status = "na" if not own else "fail" if failed else "pass"
        notes = "; ".join(row["notes"] for row in (failed or own))
        requirements.append({"id": identifier, "title": title, "level": level, "status": status, "notes": notes})
    passed = {row["id"] for row in requirements if row["status"] == "pass"}
    core = all(identifier in passed for identifier in CORE)
    extended = core and all(identifier in passed for identifier, _, _ in REQUIREMENTS)
    return {
        "standard": "AARM",
        "version": "1.0",
        "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "level": "AARM Extended" if extended else "AARM Core" if core else None,
        "passed": sum(1 for row in rows if row["status"] == "pass"),
        "tests": len(rows),
        "requirements": requirements,
        "rows": rows,
    }


def records(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    """AARM's own record shape: ``{id, status, notes}`` per requirement."""
    return [{"id": r["id"], "status": r["status"], "notes": r["notes"]} for r in result["requirements"]]


__all__ = ["CORE", "REQUIREMENTS", "TESTS", "records", "report", "run"]
