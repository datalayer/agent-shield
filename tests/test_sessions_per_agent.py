# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Sessions, bounded per agent: one agent cannot fill a Shield and leave the others with no session."""

from __future__ import annotations

from dataclasses import replace

import pytest

from agent_shield.aarm import LocalSigner, ReceiptLog
from agent_shield.decision import SESSIONS_HELD, SESSIONS_PER_AGENT, AgentSnapshot, Shield, ShieldError

from .fixtures.shield_fixture import CASES
from .test_decision import AGENT, SESSION, call, decide

SESSIONS = CASES["sessions"]


def a_shield(tmp_path, **bounds) -> Shield:
    signer = LocalSigner(tmp_path / "key")
    log = ReceiptLog(tmp_path / "receipts.jsonl", persist=False)
    return Shield(signer=lambda: signer, receipts=lambda: log, **bounds)


def start(shield: Shield, agent: str, session: str):
    return decide(
        shield, call("search_messages", {}), agent=replace(AGENT, uid=agent), session=replace(SESSION, uid=session)
    )


def test_the_defaults_are_the_ones_the_fixture_says() -> None:
    assert (
        {"held": SESSIONS_HELD, "per_agent": SESSIONS_PER_AGENT}
        == SESSIONS["defaults"]
        == {
            "held": 512,
            "per_agent": 64,
        }
    )


@pytest.mark.parametrize(
    "case", SESSIONS["cases"], ids=lambda case: f"{case['held']} held, {case['per_agent']} an agent"
)
def test_the_shared_cases(tmp_path, case: dict) -> None:
    shield = a_shield(tmp_path, sessions=case["held"], sessions_per_agent=case["per_agent"])
    for index, (agent, session) in enumerate(case["starts"]):
        decided = start(shield, agent, session)
        words = case["refused"].get(str(index))
        if words is None:
            assert decided.verdict == "allow", decided.reason
        else:
            assert decided.verdict == "deny" and decided.by == "shield" and words in decided.reason
    for agent, session in case["ended"]:
        shield.end_session(agent, session)
    for (agent, session), goes_on in case["then"]:
        assert start(shield, agent, session).goes_on is goes_on


def test_the_65th_session_of_an_agent_is_refused_in_a_sentence_and_the_others_go_on(tmp_path) -> None:
    shield = a_shield(tmp_path)
    for n in range(64):
        assert start(shield, "agent-1", f"agent-1:s-{n}").verdict == "allow"
    refused = start(shield, "agent-1", "agent-1:s-64")
    assert refused.verdict == "deny" and refused.by == "shield"
    assert "holds 64 sessions of this agent, the most one agent has" in refused.reason
    assert refused.receipt is None and refused.record["failed"] is True
    # No session of its own lost anything, and another agent starts its own.
    assert len(shield.mediators) == 64
    assert start(shield, "agent-1", "agent-1:s-0").receipt["context"]["actions"] == 2
    assert start(shield, "agent-2", "agent-2:s-0").verdict == "allow"
    assert shield.mediators.of_agent("agent-1") == 64 and shield.mediators.of_agent("agent-2") == 1
    # One ended, one more starts: the count is the live sessions', not the sessions ever started.
    shield.end_session("agent-1", "agent-1:s-3")
    shield.end_session("agent-1", "agent-1:s-3")
    assert shield.mediators.of_agent("agent-1") == 63
    assert start(shield, "agent-1", "agent-1:s-64").verdict == "allow"
    assert start(shield, "agent-1", "agent-1:s-65").verdict == "deny"


def test_an_agent_that_ended_all_its_sessions_holds_nothing(tmp_path) -> None:
    shield = a_shield(tmp_path, sessions_per_agent=1)
    for n in range(200):
        assert start(shield, f"agent-{n}", "s").verdict == "allow"
        shield.end_session(f"agent-{n}", "s")
    assert len(shield.mediators) == 0 and shield.mediators.of_agent("agent-7") == 0
    assert not shield.mediators._by_agent


def test_a_bound_is_at_least_one_and_no_wider_than_the_shield(tmp_path) -> None:
    with pytest.raises(ShieldError, match="at least one session of an agent"):
        a_shield(tmp_path, sessions_per_agent=0)
    # A bound wider than the Shield's own is the Shield's: the global one still refuses.
    wide = a_shield(tmp_path, sessions=2, sessions_per_agent=10)
    assert start(wide, "a", "1").goes_on and start(wide, "a", "2").goes_on
    assert "holds 2 sessions, its most" in start(wide, "a", "3").reason
    assert isinstance(AgentSnapshot, type)
