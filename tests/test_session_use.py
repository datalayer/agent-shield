# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a session did is counted for as long as it lasts, whoever holds it."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from time import perf_counter

import pytest

from agent_shield.guardrails import session_use
from agent_shield.guardrails.session_use import SessionUse, SessionUses, counted_by
from agent_shield.policy import (
    Action,
    Context,
    Dogwood,
    Limits,
    Policy,
    Rule,
    Threshold,
    call_from_request,
    decide,
    request_for,
)

READS = Action(kind="tool", title="Search", tool="mail___search", **{"class": "read"})
NOW = datetime(2027, 1, 1, 9, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=2)
_ACTION = 'Datalayer::Action::"mail___search"'
ONCE_AN_HOUR = Policy(
    scope="team",
    rules=[Rule(name="all", decision="allow")],
    dogwood=Dogwood(
        policies=f"""
@id("all") permit (principal, action, resource);
@id("searched once an hour") forbid (principal, action == {_ACTION}, resource)
when temporal {{ formerly within 1h {_ACTION}::response{{ eventResource: resource }} }};
"""
    ),
)


def calls(soft: int, hard: int) -> Policy:
    return Policy(
        scope="organization",
        rules=[Rule(name="all", decision="allow")],
        limits=Limits(tool_calls=Threshold(soft=soft, hard=hard)),
    )


def made(use: SessionUse, policy: Policy, minute: int = 0) -> str:
    """A call of the session, decided on what it did so far, and ended when it went on."""
    at = NOW + timedelta(minutes=minute)
    context = Context(workspace="/w", session_id="s", state=use.limits, history=use.history, now=at)
    decision = decide(READS, context, [policy])
    key = f"c{len(use.history.events)}"
    use.history.decided(key, call_from_request(request_for(READS, context)), allowed=decision.verdict == "allow", at=at)
    if decision.verdict == "allow":
        use.limits.went_on(READS)
        use.history.ended(key, at, ok=True)
    return decision.sentence if decision.verdict == "deny" else decision.verdict


def test_a_session_come_back_to_after_many_others_is_still_held(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_use, "SESSIONS_HELD", 2)
    uses = SessionUses()
    assert made(uses.of("first"), ONCE_AN_HOUR) == "allow"
    assert "searched once an hour" in made(uses.of("first"), ONCE_AN_HOUR, 1)
    for number in range(5):
        assert made(uses.of(f"other-{number}"), calls(9, 9)) == "allow"
    assert len(uses) == 6 and "first" in uses
    # Its events were let go: the rule in time that reads back to them refuses, and says why.
    assert "history" in made(uses.of("first"), ONCE_AN_HOUR, 2)
    # Its counters were not.
    assert "hard limit of 1" in made(uses.of("first"), calls(1, 1), 2)


def test_an_agent_made_again_goes_on_from_what_the_session_did() -> None:
    uses = SessionUses()
    assert made(uses.of("s", "a"), calls(1, 1)) == "allow"
    assert "hard limit" in made(uses.of("s", "a"), calls(1, 1))
    # Another agent of the session, and another session of the agent, have their own.
    assert made(uses.of("s", "b"), calls(1, 1)) == made(uses.of("t", "a"), calls(1, 1)) == "allow"


def test_a_paused_session_carries_what_it_used_and_a_forgotten_one_leaves_nothing() -> None:
    uses = SessionUses()
    use = uses.of("s", "helper-of-ana")
    use.limits.tool_calls, use.limits.spend, use.limits.terminals_open = 7, 3, 2
    use.limits.soft_asked.add(("team:5:9", "tool_calls"))
    use.labels.add("sensitive")
    use.model.spent(40, usd=None, model="mystery-1")
    use.history.lost = NOW
    uses.of("s", "other").limits.tool_calls = 2
    uses.of("s", "idle")
    carried = uses.carried("s", "helper-of-ana")
    assert set(carried) == {"", "other"} and "terminals_open" not in carried[""]
    uses.forget("s")
    assert "s" not in uses and len(uses) == 0 and uses.carried("s", "helper-of-ana") == {}
    elsewhere = SessionUses()
    elsewhere.restore("s", "named-otherwise", carried)
    again = elsewhere.of("s", "named-otherwise")
    assert (again.limits.tool_calls, again.limits.spend, again.limits.model_tokens) == (7, 3, 40)
    assert again.limits.soft_asked == {("team:5:9", "tool_calls")} and again.labels == {"sensitive"}
    assert again.model.unpriced == "mystery-1" and again.model.last_tokens == 40
    assert again.model.limits is again.limits and again.history.lost == NOW
    assert elsewhere.of("s", "other").limits.tool_calls == 2
    elsewhere.clear()
    assert len(elsewhere) == 0


def test_every_agent_of_a_session_is_carried_under_a_key_of_its_own() -> None:
    uses, used = SessionUses(), {"": 9, "a": 1, "b": 2, "/": 3, "/b": 4, "//": 5}
    for name, calls_made in used.items():
        uses.of("s", name).limits.tool_calls = calls_made
    for own in used:
        carried = counted_by(uses.carried("s", own))
        assert len(carried) == len(used) and carried[""]["tool_calls"] == used[own]
        elsewhere = SessionUses()
        elsewhere.restore("s", own, carried)
        assert {name: elsewhere.of("s", name).limits.tool_calls for name in used} == used


def test_two_agents_that_are_one_where_a_session_is_resumed_are_counted_together() -> None:
    uses = SessionUses()
    uses.of("s", "a").limits.tool_calls, uses.of("s", "b").limits.tool_calls = 9, 1
    carried = uses.carried("s", "a")
    elsewhere = SessionUses()
    for _ in range(2):
        elsewhere.restore("s", "b", carried)
        assert elsewhere.of("s", "b").limits.tool_calls == 10


def test_what_is_carried_never_lowers_what_is_known_here() -> None:
    uses = SessionUses()
    uses.of("s", "a").limits.tool_calls = 9
    uses.restore("s", "a", {"": {"tool_calls": 4, "bytes_written": 6}})
    limits = uses.of("s", "a").limits
    assert (limits.tool_calls, limits.bytes_written) == (9, 6)


def test_no_import_brings_a_yes() -> None:
    written = {
        "": {
            "tool_calls": 7,
            "spend": 3,
            "model_tokens": -5,
            "bytes_written": True,
            "last_tokens": "40",
            "asked": [["team:5:9", "tool_calls"]],
            "labels": ["confirmed:ticket", "sensitive", "did:send", "tool:mail___send", 7, "mine"],
            "claimed": ["external", "confirmed:other"],
            "usd_pending": 0.4,
            "unpriced": "x",
            "until": NOW.isoformat(),
        },
        "other": {"asked": [["team:5:9", "tool_calls"]], "until": "2027-01-01T09:00:00"},
        "broken": "nothing",
    }
    found = counted_by(written, at=LATER)
    # No yes to a limit, and no label that could stand for one.
    did = ["did:send", "external", "sensitive", "tool:mail___send"]
    unknown = {"until": LATER.isoformat(), "incomplete": True}
    assert found == {
        "": {"tool_calls": 7, "spend": 3, "claimed": did, "usd_pending": 0.4, **unknown},
        "other": unknown,
        "broken": unknown,
    }
    uses = SessionUses()
    uses.restore("s", "a", found)
    use = uses.of("s", "a")
    assert use.limits.tool_calls == 7 and use.history.lost == LATER
    assert use.limits.soft_asked == set() and use.labels == set()
    # What it says it did is carried on as said, through a pause and another import.
    assert use.claimed == set(did)
    # Its dollars make whole credits: 3, and the 40 of 0.4.
    assert use.limits.spend == 43 and use.model.usd_pending == 0.0
    use.labels.add("sensitive")
    paused = uses.carried("s", "a")
    assert paused[""]["claimed"] == [label for label in did if label != "sensitive"]
    assert counted_by(paused)[""]["claimed"] == did


@pytest.mark.parametrize("pending", [float("nan"), float("inf"), -1, True, "0.4", None])
def test_an_amount_that_is_none_is_not_taken(pending: object) -> None:
    assert set(counted_by({"": {"usd_pending": pending}})[""]) == {"until", "incomplete"}


@pytest.mark.parametrize(
    "said", [None, [1], {}, {"": {"tool_calls": 7}}, {"": {"until": "no moment"}}, {"": {"until": NOW.isoformat()}}]
)
def test_the_history_of_an_import_is_incomplete_up_to_it_whatever_the_file_says(said: object) -> None:
    uses = SessionUses()
    # An event held here at the very moment the file names proves nothing of the others.
    assert made(uses.of("held"), ONCE_AN_HOUR) == "allow"
    for session in ("held", "fresh"):
        uses.restore(session, "", counted_by(said, at=LATER))
        use = uses.of(session)
        assert use.history.lost == LATER and not use.history.holds_since(NOW)
        # The rule reads back an hour: to before the import, then no more.
        assert made(use, ONCE_AN_HOUR, 121) != "allow"
        assert made(use, ONCE_AN_HOUR, 181) == "allow"
    # Unsaid, the moment is now.
    before = datetime.now(timezone.utc)
    assert before <= datetime.fromisoformat(counted_by(said)[""]["until"]) <= datetime.now(timezone.utc)


def test_an_event_held_at_the_very_moment_of_an_import_does_not_make_it_whole() -> None:
    uses = SessionUses()
    made(uses.of("s"), ONCE_AN_HOUR)
    own, at = uses.carried("s", ""), uses.of("s").until()
    # Resumed beside what it did, a session of its own is whole; an import never is.
    uses.restore("s", "", own)
    assert uses.of("s").history.lost is None
    uses.restore("s", "", counted_by(own, at=at))
    assert uses.of("s").history.lost == at and not uses.of("s").history.holds_since(at)


def test_finding_a_session_costs_the_same_however_many_are_kept() -> None:
    def cost(count: int) -> float:
        uses = SessionUses()
        for number in range(count):
            uses.of(f"s{number}", "a")
        best = 1.0
        for _ in range(20):
            started = perf_counter()
            for number in range(200):
                uses.of(f"s{count - 1 - number}", "a")
            best = min(best, perf_counter() - started)
        return best / 200

    few, many = cost(300), cost(20_000)
    assert many < max(few * 5, 20e-6)


@pytest.mark.parametrize("said", [10**400, 1e308, float("inf"), float("nan"), -1, True, "1", None])
def test_dollars_a_file_says_that_are_no_amount_are_not_counted(said):
    assert "usd_pending" not in counted_by({"a": {"tool_calls": 1, "usd_pending": said}})["a"]
    assert counted_by({"a": {"usd_pending": 0.004}})["a"]["usd_pending"] == 0.004


def test_sessions_nothing_tells_the_end_of_are_forgotten_the_longest_unused_first():
    uses = SessionUses(held=2)
    first = uses.of("a")
    uses.of("b")
    assert uses.of("a") is first
    uses.of("c")
    assert "b" not in uses and "a" in uses and "c" in uses and len(uses) == 2


def test_what_an_older_pause_did_is_missing_even_after_newer_events() -> None:
    use = SessionUse()
    assert made(use, calls(50, 90), minute=10) == "allow"
    held = len(use.history.events)
    use.take({"until": (NOW + timedelta(minutes=5)).isoformat()})
    assert len(use.history.events) == held and use.history.lost == NOW + timedelta(minutes=5)
    # The search of five past nine is not here: within its hour, another is refused.
    fresh = SessionUse()
    fresh.history.lost = NOW + timedelta(minutes=5)
    for each in (use, fresh):
        assert "leave it to me" in made(each, ONCE_AN_HOUR, minute=20)
    # Its own pause, taken again while its events are held, loses nothing.
    own = SessionUse()
    made(own, calls(50, 90))
    own.take(own.as_value())
    assert own.history.lost is None and own.history.events


def test_an_event_that_leaves_later_does_not_move_what_is_missing_back() -> None:
    use = SessionUse()
    use.history.limit = 2
    made(use, calls(50, 90), minute=10)
    use.history.lost = NOW + timedelta(minutes=30)
    made(use, calls(50, 90), minute=40)
    assert use.history.lost == NOW + timedelta(minutes=30)


def test_dollars_of_two_agents_that_are_one_are_added_and_make_whole_credits() -> None:
    uses = SessionUses()
    carried = {"": {"usd_pending": 0.006}, "other": {"spend": 2, "usd_pending": 0.006}}
    for _ in range(2):  # Taken twice, it is counted once.
        uses.restore("s", "other", carried)
        use = uses.of("s", "other")
        assert use.limits.spend == 3 and use.model.usd_pending == pytest.approx(0.002)
    use.take({"spend": 2, "usd_pending": 0.009})
    assert use.limits.spend == 3 and use.model.usd_pending == pytest.approx(0.002)


@pytest.mark.parametrize("credits", (2**53 + 1, 10**400))
def test_credits_a_session_carried_stay_whole_however_many(credits: int) -> None:
    uses = SessionUses()
    uses.restore("s", "a", counted_by({"": {"spend": credits, "usd_pending": 0.014}}))
    use = uses.of("s", "a")
    assert use.limits.spend == credits + 1 and use.model.usd_pending == pytest.approx(0.004)


def test_a_session_resumed_where_the_clock_is_behind_keeps_what_is_missing() -> None:
    use = SessionUse()
    use.history.lost = NOW + timedelta(minutes=30)
    made(use, calls(50, 90), minute=10)
    assert use.until() == NOW + timedelta(minutes=30)
    use.take({"until": (NOW + timedelta(minutes=20)).isoformat()})
    assert use.history.events and use.history.lost == NOW + timedelta(minutes=30)
    assert SessionUse().until() is None
    use.let_events_go()
    assert use.history.lost == NOW + timedelta(minutes=30)
