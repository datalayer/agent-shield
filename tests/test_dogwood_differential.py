# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The Shield's evaluator against Dogwood's reference, over generated sets and traces.

Skipped without the binding (``datalayer-agent-shield-dogwood``): nothing in the
package needs it. ``scripts/dogwood_differential.py`` runs the same cases by the
thousand.
"""

from __future__ import annotations

import pytest

from agent_shield.policy.dogwood import DogwoodSet, _SetReader, lower
from agent_shield.policy.dogwood_reference import Reference
from agent_shield.policy.dogwood_trace import parse_trace, replay
from tests.fixtures.dogwood_cases import SCHEMA, case

pytest.importorskip("cedarpy")
pytest.importorskip("agent_shield_dogwood")

#: Seeds a run, in batches: one failing batch names its seeds.
BATCHES, BATCH = 10, 40


@pytest.mark.parametrize("batch", range(BATCHES))
def test_both_engines_decide_alike(batch: int):
    reference = Reference()
    compared, differ = 0, []
    for seed in range(batch * BATCH, (batch + 1) * BATCH):
        made = case(seed)
        found = reference.check(made.policies, SCHEMA, made.event_schema)
        if any(one.severity == "error" for one in found):
            continue  # Dogwood gives the set no meaning: there is nothing to compare
        read = _SetReader(made.policies).policies()
        parsed = DogwoodSet(text=made.policies, policies=tuple(read), lowered=lower(read))
        ours = replay(parsed, parse_trace(made.trace), pinned=made.pinned)
        theirs = reference.replay(made.policies, made.trace, SCHEMA, made.event_schema)
        compared += len(theirs)
        if [(v.timestamp, v.time_point, v.allowed, v.rules) for v in ours] != [
            (v.timestamp, v.time_point, v.allowed, v.rules) for v in theirs
        ]:
            differ.append(seed)
    assert differ == [], f"python scripts/dogwood_differential.py --show {differ[0]}"
    assert compared > BATCH  # the validator takes most of what is generated


def test_a_seed_gives_the_same_case():
    assert case(7) == case(7) and case(7) != case(8)
