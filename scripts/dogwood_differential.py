# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The Shield's evaluator against Dogwood's, over generated sets and traces, and how long each takes.

``tests/fixtures/dogwood_cases.py`` writes a policy set and a trace per seed;
both engines decide it, in this process, and each request where the verdicts or
the deciding rules differ is said with its seed. Needs the binding
(``agent_shield_dogwood``) and ``cedarpy``::

    python scripts/dogwood_differential.py --cases 3000
    python scripts/dogwood_differential.py --show 41      # one case, both answers
    python scripts/dogwood_differential.py --speed        # the time of each over longer traces
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_shield.policy.dogwood import DogwoodSet, _SetReader, cedar_problem, lower
from agent_shield.policy.dogwood_reference import Reference, binding
from agent_shield.policy.dogwood_trace import TraceRefused, Verdict, parse_trace, replay
from tests.fixtures.dogwood_cases import SCHEMA, Generated, case


def shield(made: Generated) -> list[Verdict]:
    """The Shield's verdicts, AgentCore's quotas aside."""
    read = _SetReader(made.policies).policies()
    parsed = DogwoodSet(text=made.policies, policies=tuple(read), lowered=lower(read))
    return replay(parsed, parse_trace(made.trace), pinned=made.pinned)


def differences(made: Generated, reference: Reference) -> list[str]:
    """Where the two answers differ, in sentences; a set only one of the two reads is a difference."""
    try:
        ours = shield(made)
    except ValueError as refused:
        return [f"seed {made.seed}: the Shield refuses what Dogwood reads: {refused}"]
    try:
        theirs = reference.replay(made.policies, made.trace, SCHEMA, made.event_schema)
    except TraceRefused as refused:
        return [f"seed {made.seed}: {refused}"]
    said = []
    for mine, other in zip(ours, theirs, strict=True):
        if (mine.allowed, mine.rules, bool(mine.errors)) != (other.allowed, other.rules, bool(other.errors)):
            said.append(f"seed {made.seed}: Dogwood {' '.join(other.lines())} | the Shield {' '.join(mine.lines())}")
    return said


def accepted(made: Generated, reference: Reference) -> bool:
    """Whether Dogwood's validator takes the set: what the language gives a meaning to."""
    found = reference.check(made.policies, SCHEMA, made.event_schema)
    return not any(one.severity == "error" for one in found)


def speed(reference: Reference) -> None:
    """The time of a whole replay of one trace, by its length, the best of five."""
    policies = """permit (principal, action, resource);
forbid (principal, action == Ns::Action::"pay", resource)
when temporal {
    exists (n: Long). (count for (t: Timepoint). where (formerly within 1h (Ns::Action::"pay"::request{} && tp(t)))) == n && n > 5
};
forbid (principal, action == Ns::Action::"pay", resource)
unless temporal { formerly within 1h Ns::Action::"read"::response{ input.who: context.input.who } };"""
    for events in (10, 100, 1000):
        lines: list[str] = []
        seed = 0
        while len(lines) < events:
            lines += case(seed).trace.splitlines()
            seed += 1
        trace = "".join(f"@{n} {line.split(' ', 1)[1]}\n" for n, line in enumerate(lines[:events]))
        made = Generated(0, policies, trace, pinned=True)
        took = []
        for decide in (lambda m=made: shield(m), lambda m=made: reference.replay(m.policies, m.trace, SCHEMA, None)):
            best = float("inf")
            for _ in range(5):
                started = time.perf_counter()
                verdicts = decide()
                best = min(best, time.perf_counter() - started)
            took.append(f"{best * 1000:.1f} ms ({best / max(len(verdicts), 1) * 1e6:.0f} us a decision)")
        print(f"{events} events: the Shield {took[0]}, Dogwood {took[1]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cases", type=int, default=1000)
    parser.add_argument("--first", type=int, default=0, help="the first seed")
    parser.add_argument("--show", type=int, help="print one seed's set, trace and answers")
    parser.add_argument("--speed", action="store_true", help="time both engines")
    args = parser.parse_args()
    if binding() is None or cedar_problem("permit (principal, action, resource);") == "unavailable":
        print("the binding (agent_shield_dogwood) and cedarpy are both needed", file=sys.stderr)
        return 2
    reference = Reference()
    if args.speed:
        speed(reference)
        return 0
    if args.show is not None:
        made = case(args.show)
        print(made.policies, made.trace, f"pinned: {made.pinned}", sep="\n\n")
        for one in reference.check(made.policies, SCHEMA, made.event_schema):
            print(f"{one.severity}: {one.sentence()}")
        print(*(differences(made, reference) or ["the two agree"]), sep="\n")
        return 0
    valid = decisions = allowed = 0
    failures: list[str] = []
    for seed in range(args.first, args.first + args.cases):
        made = case(seed)
        if not accepted(made, reference):
            continue
        valid += 1
        failures += differences(made, reference)
        answered = reference.replay(made.policies, made.trace, SCHEMA, made.event_schema)
        decisions += len(answered)
        allowed += sum(verdict.allowed for verdict in answered)
    for failure in failures[:40]:
        print(f"DISAGREE {failure}", file=sys.stderr)
    print(
        f"{valid} of {args.cases} sets hold for Dogwood's validator; {decisions} decisions ({allowed} allowed), "
        f"{len(failures)} differ from {reference.name}"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
