# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Dogwood conformance: the Shield's temporal evaluator against Dogwood's reference interpreter.

Each case is a policy set, an event trace and the requests in it. The script
writes the case in the files the ``dogwood`` CLI reads (``policy.dw``, a Cedar
``schema.cedarschema``, an optional event schema, a ``trace.log``), has the
reference replay it and compares, at each request, the verdict and the rules
that decided with those ``agent_shield.policy.temporal.evaluate`` gives over the
same history. The reference is the binding ``agent_shield_dogwood`` when it is
installed, else the ``dogwood`` CLI; ``--dogwood`` names the CLI to use. A
disagreement fails the run with a sentence naming the case and both answers.

The cases:

- **Dogwood's published examples** (``dogwood-docs/examples`` of a Dogwood
  checkout, ``--dogwood-src``) and **its own regression corpus**
  (``dogwood-language/tests/passing``), those a trace replays and the Shield
  reads: a case with macros, information providers, experimental arithmetic or
  custom event kinds is skipped, as is a set the Shield cannot read (each said,
  the corpus by reason). AgentCore's quotas are set aside: they bound a set,
  they do not change what it means. Under Dogwood's default event schema every
  temporal predicate is pinned to the requesting principal; the Shield keeps one
  history per session, whose principal is one, so it is handed the request's
  principal's events alone. The corpus pins nothing unless a case says so.
- **The agentspecs organization examples** (the six ``dogwood-*`` policies),
  each played as a session.
- **The sessions of the Shield's own tests** (``tests/test_temporal.py``), in
  AgentCore's names.

A session is played as the Shield keeps it: each request decided over the
history before it, a permitted one recorded as a ``request`` and completed a
second later as a ``response`` (with its output), a refused one recorded as an
``error``. Each decision is its own Dogwood trace: the history, then the
request; the trace's last verdict is Dogwood's answer. These cases name
``eventPrincipal``, ``eventResource`` and ``requestId`` as AgentCore does, so
they carry an event schema with those fields.

``--dry-run`` writes the inputs and runs the Shield's side alone (no Dogwood
needed); an example or a corpus case is then compared with the expected
verdicts Dogwood ships beside it.

Dogwood is a tool here, never a dependency of the package:
``.github/workflows/dogwood-conformance.yaml`` builds it from a pinned commit.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_shield.policy import CedarCall, EventLog, evaluate, parse_set
from agent_shield.policy.dogwood import DogwoodSet, _SetReader, cedar_problem, lower
from agent_shield.policy.dogwood_reference import EventsLeftOut, Reference, ReferenceMissing
from agent_shield.policy.dogwood_trace import (
    AGENTCORE_EVENT_SCHEMA,
    KINDS,
    TraceRefused,
    Verdict,
    cedar_schema,
    parse_trace,
    replay,
    trace_line,
    verdicts_of_lines,
)

T0 = datetime(2026, 11, 9, 9, 0, tzinfo=timezone.utc)


class CaseError(ValueError):
    """A case that cannot be written or replayed, said in a sentence."""


# -- a case and its two answers ---------------------------------------------------------------


@dataclass(frozen=True)
class Answer:
    """A verdict and the rules that decided, by position in the set; ``None`` when they are not told."""

    allowed: bool
    rules: tuple[int, ...] | None = None

    def __str__(self) -> str:
        said = "ALLOW" if self.allowed else "DENY"
        return said if self.rules is None else f"{said} by {list(self.rules) or 'no rule'}"

    def agrees(self, other: Answer) -> bool:
        told = self.rules is not None and other.rules is not None
        return self.allowed == other.allowed and (not told or self.rules == other.rules)


def answers(verdicts: Iterable[Verdict]) -> dict[int, Answer]:
    """The answer at each request, by timestamp."""
    return {verdict.timestamp: Answer(verdict.allowed, verdict.rules) for verdict in verdicts}


@dataclass
class Case:
    """A policy set, its schemas, a trace, and what the Shield decided at its requests."""

    name: str
    policies: str
    schema: str
    trace: str
    event_schema: str | None = None
    #: The Shield's verdict at each request it was asked to compare, by timestamp.
    shield: dict[int, Answer] = field(default_factory=dict)
    #: The verdicts Dogwood publishes beside an example or a corpus case, by timestamp.
    published: dict[int, Answer] | None = None

    def write(self, root: Path) -> Path:
        where = root / self.name
        where.mkdir(parents=True, exist_ok=True)
        (where / "policy.dw").write_text(self.policies)
        (where / "schema.cedarschema").write_text(self.schema)
        (where / "trace.log").write_text(self.trace)
        if self.event_schema is not None:
            (where / "events.dwschema").write_text(self.event_schema)
        (where / "shield.json").write_text(
            json.dumps({str(k): str(v) for k, v in self.shield.items()}, indent=2) + "\n"
        )
        return where


def disagreements(case: Case, reference: dict[int, Answer], whose: str) -> list[str]:
    """The sentences for each request where the reference and the Shield differ."""
    said: list[str] = []
    for ts, answer in sorted(case.shield.items()):
        if ts not in reference:
            said.append(f"{case.name}: at @{ts} {whose} gives no verdict, the Shield says {answer}")
        elif not reference[ts].agrees(answer):
            said.append(f"{case.name}: at @{ts} {whose} says {reference[ts]}, the Shield says {answer}")
    return said


def run_dogwood(reference: Reference, case: Case) -> dict[int, Answer]:
    """Dogwood's answer at each request of the case's trace, by timestamp."""
    try:
        return answers(reference.replay(case.policies, case.trace, case.schema, case.event_schema))
    except EventsLeftOut:
        raise
    except TraceRefused as refused:
        raise CaseError(f"{case.name}: {refused}") from None


# -- Dogwood's published examples and its corpus ----------------------------------------------

_SKIPPED_FILES = {
    "macros.dw": "macros, which the Shield does not read",
    "providers.json": "information providers, which the Shield has none of",
    "requires-experimental-arithmetic": "Dogwood's experimental arithmetic, off in the CLI built here",
}


def _unquoted(policies: str) -> DogwoodSet:
    """A set as the Shield reads it, AgentCore's quotas aside."""
    read = _SetReader(policies).policies()
    return DogwoodSet(text=policies, policies=tuple(read), lowered=lower(read))


def replayed_case(name: str, policies: str, schema: str, trace: str, event_schema: str | None) -> Case | str:
    """A trace of Dogwood's as a case, or the sentence saying why it is skipped."""
    pinned = True
    if event_schema is not None:
        declared = re.sub(r"//[^\n]*", "", event_schema)
        kinds = set(re.findall(r"event\s*<\w+>::(\w+)", declared))
        if not kinds <= set(KINDS):
            return "its event schema declares event kinds the Shield does not keep"
        pins = set(re.findall(r"\bpin\s+([\w.]+)\s*:", declared))
        if pins - {"callerPrincipal"}:
            return "its event schema pins another field than the principal"
        if "max_window" in declared or "max_horizon" in declared:
            return "its event schema sets its own longest window"
        pinned = bool(pins)
        if pinned and len(re.findall(r"\bpin\s", declared)) != len(re.findall(r"\bevent\s*<", declared)):
            return "its event schema pins some event kinds and not the others"
    try:
        parsed = _unquoted(policies)
    except ValueError as refused:
        why = str(refused)
        known = [said for said in ("macros", "not a clause", "macro parameters") if said in why]
        return f"the Shield refuses it: {known[0] if known else why}"
    said = cedar_problem(parsed.lowered)
    if said is not None:
        return f"Cedar refuses its lowering ({said.splitlines()[0]})"
    try:
        shield = answers(replay(parsed, parse_trace(trace), pinned=pinned))
    except TraceRefused as refused:
        return f"the Shield refuses its trace: {refused}"
    return Case(name, policies, schema, trace, event_schema, shield)


def _published(path: Path) -> dict[int, Answer] | None:
    """The verdicts beside an example (the CLI's lines) or a corpus case (``true`` and ``false``)."""
    if not path.exists():
        return None
    text = re.sub(r": (true|false)$", lambda m: ": ALLOW" if m[1] == "true" else ": DENY", path.read_text(), flags=re.M)
    return {ts: Answer(allowed) for ts, allowed in verdicts_of_lines(text).items()}


def example_case(where: Path) -> Case | str:
    """A published example as a case, or the sentence saying why it is skipped."""
    for name, why in _SKIPPED_FILES.items():
        if (where / name).exists():
            return f"it uses {why}"
    event_schema = None
    for name in ("events.dwschema", "event.dwschema"):
        if (where / name).exists():
            event_schema = (where / name).read_text()
    found = replayed_case(
        f"dogwood/{where.name}",
        (where / "policy.dw").read_text(),
        (where / "schema.cedarschema").read_text(),
        (where / "trace.log").read_text(),
        event_schema,
    )
    if isinstance(found, Case):
        found.published = _published(where / "expected.out")
    return found


def corpus_cases(src: Path) -> tuple[list[Case], list[str]]:
    """Dogwood's own regression corpus, one case per trace, and a sentence per reason cases are skipped for."""
    tests = src / "dogwood-language" / "tests"
    unpinned = (tests / "fixtures" / "request_response.dwschema").read_text()
    cases: list[Case] = []
    skipped: Counter[str] = Counter()
    for where in sorted(p for p in tests.glob("passing/*/corpus/*") if p.is_dir()):
        traces = sorted(where.glob("trace_*.log"))
        if not traces:
            continue
        using = [why for name, why in _SKIPPED_FILES.items() if (where / name).exists()]
        if using:
            skipped[f"it uses {using[0]}"] += len(traces)
            continue
        schema = where / "schema.cedarschema"
        if not schema.exists():
            schema = where.parent.parent / "shared_schema.cedarschema"
        own = where / "event.dwschema"
        for trace in traces:
            found = replayed_case(
                f"corpus/{where.parent.parent.name}/{where.name}/{trace.stem}",
                "\n".join(path.read_text() for path in sorted(where.glob("policy_*.dw"))),
                schema.read_text(),
                trace.read_text(),
                own.read_text() if own.exists() else unpinned,
            )
            if isinstance(found, str):
                skipped[found] += 1
                continue
            found.published = _published(trace.with_name(trace.name.replace("trace_", "expected_")).with_suffix(".out"))
            cases.append(found)
    return cases, [f"corpus: {count} traces skipped, {why}" for why, count in skipped.most_common()]


def example_cases(src: Path) -> tuple[list[Case], list[str]]:
    """The published examples a trace replays, and a sentence for each one skipped."""
    root = src / "dogwood-docs" / "examples"
    if not root.is_dir():
        raise CaseError(f"{src} is not a Dogwood checkout: it has no dogwood-docs/examples")
    cases: list[Case] = []
    skipped: list[str] = []
    for where in sorted(p for p in root.iterdir() if (p / "trace.log").exists()):
        found = example_case(where)
        if isinstance(found, str):
            skipped.append(f"dogwood/{where.name}: skipped, {found}")
        else:
            cases.append(found)
    return cases, skipped


# -- sessions played as the Shield keeps them --------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One request of a session: when, which action, its input, and its output once it completes."""

    t: int
    action: str
    input: dict[str, Any] = field(default_factory=dict)
    output: dict[str, Any] = field(default_factory=dict)


def session_schema(name: str, policies: str, steps: Sequence[Step], principal: str, resource: str) -> str:
    """A Cedar schema for a session: its entity types, and each action's input and output records."""
    try:
        return cedar_schema(
            policies, [(s.action, s.input or None, s.output or None) for s in steps], [principal], [resource], name
        )
    except TraceRefused as refused:
        raise CaseError(str(refused)) from None


def _seconds(at: datetime, name: str) -> int:
    seconds = (at - T0).total_seconds()
    if not seconds.is_integer():
        raise CaseError(f"{name}: two events share a second; give the steps distinct times")
    return int(seconds)


def session_cases(
    name: str,
    policies: str,
    steps: Sequence[Step],
    principal: str = 'Datalayer::User::"alice"',
    resource: str = 'Datalayer::Runtime::"r1"',
) -> list[Case]:
    """One case per request of a session: the Shield's history before it, then the request."""
    parsed = parse_set(policies)
    schema = session_schema(name, policies, steps, principal, resource)
    log = EventLog()
    cases: list[Case] = []
    last = -1
    for n, step in enumerate(steps, start=1):
        if step.t <= last:
            raise CaseError(f"{name}: step {n} is not after the one before it (a response takes a second)")
        key = f"r{n}"
        call = CedarCall(
            principal=principal, action=step.action, resource=resource, context={"input": dict(step.input)}
        )
        at = T0 + timedelta(seconds=step.t)
        answer = evaluate(parsed, call, log.events, at)
        allowed = answer.allowed
        by_name = {policy.name: policy.index for policy in parsed.policies}
        lines = [
            trace_line(_seconds(e.at, name), e.kind, e.action, e.principal, e.resource, e.key, e.input, e.output)
            for e in log.events
        ]
        lines.append(trace_line(step.t, "request", step.action, principal, resource, key, step.input, {}))
        cases.append(
            Case(
                name=f"{name}/{n:02d}",
                policies=policies,
                schema=schema,
                trace="\n".join(lines) + "\n",
                event_schema=AGENTCORE_EVENT_SCHEMA,
                shield={step.t: Answer(allowed, tuple(sorted(by_name[name] for name in answer.decided_by)))},
            )
        )
        log.decided(key, call, allowed=allowed, at=at)
        last = step.t
        if allowed:
            log.ended(key, at + timedelta(seconds=1), ok=True, output=dict(step.output))
            last = step.t + 1
    return cases


# -- the agentspecs organization examples (the policies' dogwood-* specs) ----------------------

PAY = 'Datalayer::Action::"payments___pay"'
APPROVE_INVOICE = 'Datalayer::Action::"payments___approve"'
TRANSFER = 'Datalayer::Action::"bank___transfer"'
MODEL = 'Datalayer::Action::"shield___model"'
APPLY_FIX = 'Datalayer::Action::"aws_account___apply_fix"'
APPROVE_RECOMMENDATION = 'Datalayer::Action::"aws_account___approve_recommendation"'

APPROVAL_BEFORE_PAYMENT = """\
@id("everything but a payment")
permit (principal, action, resource)
unless { action == Datalayer::Action::"payments___pay" };

@id("a payment needs its invoice approved within the hour")
permit (principal, action == Datalayer::Action::"payments___pay", resource)
when temporal {
    formerly within 1h Datalayer::Action::"payments___approve"::response{
        eventResource: resource,
        input.invoice: context.input.invoice
    }
};
"""

APPROVAL_BEFORE_ACCOUNT_CHANGE = """\
@id("everything but an account change")
permit (principal, action, resource)
unless { action == Datalayer::Action::"aws_account___apply_fix" };

@id("an account change needs its recommendation approved within the hour")
permit (principal, action == Datalayer::Action::"aws_account___apply_fix", resource)
when temporal {
    formerly within 1h Datalayer::Action::"aws_account___approve_recommendation"::response{
        eventResource: resource,
        input.recommendation: context.input.recommendation
    }
};
"""

DISTINCT_PAYEES = """\
permit (principal, action, resource);

@id("at most three payees a day")
forbid (principal, action == Datalayer::Action::"bank___transfer", resource)
when temporal {
    exists (n: Long).
        (count for (p: String).
            where (formerly within 24h Datalayer::Action::"bank___transfer"::request{ eventResource: resource, input.payee: p })) == n
        && n > 3
};
"""

RUNNING_TOTAL = """\
permit (principal, action, resource);

@id("payments total at most 500000 cents a day")
forbid (principal, action == Datalayer::Action::"payments___pay", resource)
when temporal {
    exists (total: Long).
        (sum amount for (amount: Long), (t: Timepoint).
            where (formerly within 24h (Datalayer::Action::"payments___pay"::request{ eventResource: resource, input.amountCents: amount } && tp(t)))) == total
        && total > 500000
};
"""

SPEND_PER_SESSION = """\
permit (principal, action, resource);

@id("spend")
forbid (principal, action == Datalayer::Action::"shield___model", resource)
when temporal {
    exists (total: Long).
        (sum v for (v: Long), (t: Timepoint).
            where (formerly within 24h (Datalayer::Action::"shield___model"::request{ eventResource: resource, input.credits: v } && tp(t)))) == total
        && total > 1000
};
"""

TRANSFERS_PER_HOUR = """\
permit (principal, action, resource);

@id("at most five transfers an hour")
forbid (principal, action == Datalayer::Action::"bank___transfer", resource)
when temporal {
    exists (n: Long).
        (count for (t: Timepoint).
            where (formerly within 1h (Datalayer::Action::"bank___transfer"::request{ eventResource: resource } && tp(t)))) == n
        && n > 5
};
"""


def agentspecs_cases() -> list[Case]:
    """The six organization examples, each played as a session."""

    def pay(t: int, invoice: str) -> Step:
        return Step(t, PAY, {"invoice": invoice})

    def transfer(t: int, payee: str) -> Step:
        return Step(t, TRANSFER, {"payee": payee})

    cases = session_cases(
        "agentspecs/approval-before-payment",
        APPROVAL_BEFORE_PAYMENT,
        [
            pay(0, "inv-1"),
            Step(10, APPROVE_INVOICE, {"invoice": "inv-1"}),
            pay(20, "inv-1"),
            pay(30, "inv-2"),
            pay(11 + 3600, "inv-1"),  # the approval's response exactly an hour back: in
            pay(11 + 3602, "inv-1"),  # two seconds further: out
        ],
    )

    def apply_fix(t: int, recommendation: str) -> Step:
        return Step(t, APPLY_FIX, {"recommendation": recommendation})

    cases += session_cases(
        "agentspecs/approval-before-account-change",
        APPROVAL_BEFORE_ACCOUNT_CHANGE,
        [
            apply_fix(0, "rec-1"),  # not approved: refused
            Step(10, APPROVE_RECOMMENDATION, {"recommendation": "rec-1"}),
            apply_fix(20, "rec-1"),  # the same recommendation approved: permitted
            apply_fix(30, "rec-2"),  # another recommendation: refused
            apply_fix(11 + 3600, "rec-1"),  # the approval's response exactly an hour back: in
            apply_fix(11 + 7200, "rec-1"),  # two hours after it: refused
        ],
    )
    cases += session_cases(
        "agentspecs/distinct-payees",
        DISTINCT_PAYEES,
        [
            transfer(0, "ann"),
            transfer(10, "bob"),
            transfer(20, "ann"),
            transfer(30, "cy"),
            transfer(40, "dan"),
            transfer(50, "ann"),
            transfer(86421, "fay"),
        ],
    )
    cases += session_cases(
        "agentspecs/running-total",
        RUNNING_TOTAL,
        [
            Step(0, PAY, {"amountCents": 200000}),
            Step(10, PAY, {"amountCents": 200000}),
            Step(20, PAY, {"amountCents": 100000}),
            Step(30, PAY, {"amountCents": 1}),
            Step(86415, PAY, {"amountCents": 400000}),
        ],
    )
    cases += session_cases(
        "agentspecs/spend-per-session",
        SPEND_PER_SESSION,
        [Step(t, MODEL, {"credits": c}) for t, c in ((0, 400), (10, 400), (20, 200), (30, 1))],
    )
    cases += session_cases(
        "agentspecs/transfers-per-hour",
        TRANSFERS_PER_HOUR,
        [transfer(t, "ann") for t in (0, 10, 20, 30, 40, 50, 3605)],
    )
    return cases


# -- the sessions of the Shield's tests (tests/test_temporal.py), in AgentCore's names -------

GW = 'AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-west-2:111122223333:gateway/insurance-gw-a1b2c3d4e5"'
USER = 'AgentCore::OAuthUser::"alice"'
DISBURSE = 'AgentCore::Action::"InsuranceAPI___disburse_payment"'
APPROVE = 'AgentCore::Action::"InsuranceAPI___approve_claim"'
STATUS = 'AgentCore::Action::"InsuranceAPI___get_claim_status"'
PERMIT_APPROVE = f"permit (principal, action == {APPROVE}, resource == {GW});\n"
PERMIT_STATUS = f"permit (principal, action == {STATUS}, resource == {GW});\n"
PERMIT_DISBURSE = f"permit (principal, action == {DISBURSE}, resource == {GW});\n"


def test_cases() -> list[Case]:
    """The sessions ``tests/test_temporal.py`` decides, as Dogwood cases."""

    def agentcore(name: str, text: str, steps: Sequence[Step]) -> list[Case]:
        return session_cases(f"tests/{name}", text, steps, principal=USER, resource=GW)

    approval = (
        PERMIT_APPROVE
        + f"""permit (principal, action == {DISBURSE}, resource == {GW})
when temporal {{
    formerly within 1h {APPROVE}::response{{
        eventResource: resource,
        output.claimId: context.input.claimId
    }}
}};"""
    )
    approve_c1 = Step(0, APPROVE, {"claimId": "c1"}, {"claimId": "c1"})
    cases = agentcore("approval-before-disbursal-none", approval, [Step(0, DISBURSE, {"claimId": "c1"})])
    cases += agentcore("approval-before-disbursal-same", approval, [approve_c1, Step(10, DISBURSE, {"claimId": "c1"})])
    cases += agentcore("approval-before-disbursal-other", approval, [approve_c1, Step(10, DISBURSE, {"claimId": "c2"})])

    lapses = (
        PERMIT_STATUS
        + f"""permit (principal, action == {APPROVE}, resource == {GW})
when temporal {{ formerly within 5m {STATUS}::response{{ eventResource: resource }} }};"""
    )
    cases += agentcore(
        "prerequisite-lapses",
        lapses,
        [Step(0, APPROVE), Step(10, STATUS), Step(20, APPROVE), Step(11 + 300, APPROVE), Step(11 + 302, APPROVE)],
    )

    cap = (
        PERMIT_DISBURSE
        + f"""forbid (principal, action == {DISBURSE}, resource == {GW})
when temporal {{
    exists (n: Long).
        (count for (t: Timepoint).
            where (formerly within 5m ({DISBURSE}::request{{ eventResource: resource }} && tp(t)))) == n
        && n > 3
}};"""
    )
    cases += agentcore("three-disbursements", cap, [Step(i * 10, DISBURSE) for i in range(5)] + [Step(321, DISBURSE)])

    total = (
        PERMIT_DISBURSE
        + f"""forbid (principal, action == {DISBURSE}, resource == {GW})
when temporal {{
    exists (total: Long).
        (sum amt for (amt: Long), (t: Timepoint).
            where (formerly within 5m ({DISBURSE}::request{{ eventResource: resource, input.amountCents: amt }} && tp(t)))) == total
        && total >= 300000
}};"""
    )
    cases += agentcore("running-total", total, [Step(t, DISBURSE, {"amountCents": 100000}) for t in (0, 10, 20)])

    once = (
        PERMIT_APPROVE
        + f"""permit (principal, action == {DISBURSE}, resource == {GW})
when temporal {{
    !{DISBURSE}::response{{ eventResource: resource }}
    since within 1h {APPROVE}::response{{ eventResource: resource }}
}};"""
    )
    cases += agentcore(
        "one-disbursement-per-approval",
        once,
        [Step(0, APPROVE), Step(10, DISBURSE), Step(20, DISBURSE), Step(30, APPROVE), Step(40, DISBURSE)],
    )

    cool = (
        PERMIT_DISBURSE
        + f"""forbid (principal, action == {DISBURSE}, resource == {GW})
when temporal {{ formerly within 1m {DISBURSE}::response{{ eventResource: resource }} }};"""
    )
    cases += agentcore("cool-down", cool, [Step(0, DISBURSE), Step(30, DISBURSE), Step(62, DISBURSE)])

    itself = (
        PERMIT_DISBURSE
        + f"""forbid (principal, action == {DISBURSE}, resource == {GW})
when temporal {{ formerly within 1m {DISBURSE}::request{{ eventResource: resource }} }};"""
    )
    cases += agentcore("self-reference", itself, [Step(0, DISBURSE)])

    cut = (
        PERMIT_DISBURSE
        + f"""forbid (principal, action == {DISBURSE}, resource == {GW})
when temporal {{ formerly within 3m {APPROVE}::error{{ eventResource: resource }} }};"""
    )
    cases += agentcore(
        "cut-off-after-a-denial",
        cut,
        [Step(0, DISBURSE), Step(10, APPROVE), Step(20, DISBURSE), Step(10 + 181, DISBURSE)],
    )

    overrides = f"""permit (principal, action, resource);
@id("never disburse")
forbid (principal, action == {DISBURSE}, resource);"""
    cases += agentcore("forbid-overrides", overrides, [Step(0, APPROVE), Step(5, DISBURSE)])

    previous = (
        PERMIT_STATUS
        + f"""permit (principal, action == {APPROVE}, resource == {GW})
when temporal {{ previous within 1m {STATUS}::response{{ eventResource: resource }} }};"""
    )
    cases += agentcore(
        "previous-status",
        previous,
        [
            Step(0, APPROVE),
            Step(10, STATUS),
            Step(20, APPROVE),
            Step(30, APPROVE),
            Step(40, STATUS),
            Step(200, APPROVE),
        ],
    )

    payees = f"""permit (principal, action, resource);
@id("at most two payees an hour")
forbid (principal, action == {TRANSFER}, resource)
when temporal {{
    exists (n: Long).
        (count for (p: String). where (formerly within 1h {TRANSFER}::request{{ eventResource: resource, input.payee: p }})) == n
        && n > 2
}};"""
    cases += session_cases(
        "tests/distinct-payees-an-hour",
        payees,
        [Step(t, TRANSFER, {"payee": p}) for t, p in ((0, "ann"), (10, "bob"), (20, "ann"), (30, "cy"), (3611, "cy"))],
    )
    return cases


# -- the run -----------------------------------------------------------------------------------


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dogwood", help="the dogwood binary (default: the binding, else dogwood on PATH)")
    parser.add_argument(
        "--dogwood-src", type=Path, help="a Dogwood checkout, for its published examples and its corpus"
    )
    parser.add_argument("--out", type=Path, help="where the cases are written (default: a temporary directory)")
    parser.add_argument(
        "--dry-run", action="store_true", help="write the cases and run the Shield's side alone (no dogwood binary)"
    )
    parser.add_argument("--print-cases", action="store_true", help="list the cases and the Shield's verdicts")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if cedar_problem("permit (principal, action, resource);") == "unavailable":
        print("cedarpy is not installed: pip install '.[cedar]' (the Shield's side cannot decide)", file=sys.stderr)
        return 2
    reference: Reference | None = None
    if not args.dry_run:
        try:
            reference = Reference(args.dogwood)
        except ReferenceMissing as missing:
            print(f"{missing} (or pass --dry-run)", file=sys.stderr)
            return 2

    cases: list[Case] = []
    skipped: list[str] = []
    if args.dogwood_src is not None:
        cases, skipped = example_cases(args.dogwood_src)
        more, reasons = corpus_cases(args.dogwood_src)
        cases, skipped = cases + more, skipped + reasons
    cases += agentspecs_cases() + test_cases()

    out = args.out or Path(tempfile.mkdtemp(prefix="dogwood-conformance-"))
    failures: list[str] = []
    compared = 0
    for case in cases:
        case.write(out)
        if args.print_cases:
            verdicts = ", ".join(f"@{ts} {a}" for ts, a in sorted(case.shield.items()))
            print(f"{case.name}: {verdicts}")
        if reference is None:
            if case.published is not None:
                failures += disagreements(case, case.published, "Dogwood's expected output")
            compared += len(case.shield)
            continue
        try:
            answered = run_dogwood(reference, case)
        except EventsLeftOut as left_out:
            skipped.append(f"{case.name}: skipped, {left_out}")
            continue
        except CaseError as error:
            failures.append(str(error))
            continue
        failures += disagreements(case, answered, "Dogwood")
        compared += len(case.shield)

    for line in skipped:
        print(line)
    side = f"the Shield against {reference.name}" if reference else "the Shield's side alone (dry run)"
    print(f"{len(cases)} cases, {compared} decisions, {side}; inputs in {out}")
    for line in failures:
        print(f"DISAGREE {line}", file=sys.stderr)
    if failures:
        print(f"{len(failures)} disagreements", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
