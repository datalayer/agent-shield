# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Do it if I asked: what a person approved in advance covers, and what it does not."""

from __future__ import annotations

from datetime import datetime, timezone

from agent_shield.rules import RuleDecision
from agent_shield.rules.advance import AdvanceApproval, covering, covers, reaches, recipients_of, stands

NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


def approval(**changes) -> AdvanceApproval:
    data = {
        "uid": "a1",
        "agent": "desk",
        "action": "send",
        "to": [],
        "words": "send replies to my team",
        "until": "2030-02-01T00:00:00Z",
    }
    data.update(changes)
    return AdvanceApproval.of(data)


def decided(*classes: str) -> RuleDecision:
    return RuleDecision("if_asked", "mail.send_message", tuple(classes), "rule_on_class", "Send")


def test_an_approval_covers_its_action_and_reading_only() -> None:
    assert covers(approval(), decided("send"), {}, now=NOW)
    assert covers(approval(), decided("read", "send"), {}, now=NOW)
    # An approval to send never covers a tool that sends and deletes, nor another action.
    assert not covers(approval(), decided("send", "delete"), {}, now=NOW)
    assert not covers(approval(), decided("write"), {}, now=NOW)
    assert not covers(approval(), decided(), {}, now=NOW)


def test_an_approval_that_ended_or_has_no_end_does_not_stand() -> None:
    assert stands(approval(), NOW)
    assert not stands(approval(until="2029-12-31T23:59:59Z"), NOW)
    assert not stands(approval(until=""), NOW)
    assert not stands(approval(until="next Friday"), NOW)
    assert stands(approval(until="2030-02-01T00:00:00"), NOW)
    assert not covers(approval(until=""), decided("send"), {}, now=NOW)


def test_named_recipients_are_all_among_those_approved() -> None:
    team = approval(to=["@example.com", "bo@elsewhere.org", "#support"])
    assert covers(team, decided("send"), {"to": "Ana <ana@example.com>, bo@elsewhere.org"}, now=NOW)
    assert covers(team, decided("send"), {"channel": "#support"}, now=NOW)
    assert covers(team, decided("send"), {"attendees": [{"email": "cy@example.com"}]}, now=NOW)
    assert not covers(team, decided("send"), {"to": ["ana@example.com"], "cc": "dee@elsewhere.org"}, now=NOW)
    # To my team is not to anyone: a call naming nobody is not covered.
    assert not covers(team, decided("send"), {"body": "hello"}, now=NOW)
    assert recipients_of({"To": "A <a@x.io>; b@x.io", "body": "c@x.io"}) == ["a@x.io", "b@x.io"]
    assert reaches("ana@example.com", "@example.com") and not reaches("ana@example.org", "@example.com")
    assert reaches("support", "#support") and not reaches("ana@example.com", "bo@example.com")


def test_only_the_agents_own_approval_covers_its_call() -> None:
    held = [approval(agent="other"), approval(uid="a2")]
    found = covering(held, "desk", decided("send"), {}, now=NOW)
    assert found is not None and found.uid == "a2"
    assert "send replies to my team" in found.sentence and "2030-02-01" in found.sentence
    assert covering(held, "third", decided("send"), {}, now=NOW) is None
    assert covering(held, "", decided("send"), {}, now=NOW) is None
    assert covering([], "desk", decided("send"), {}, now=NOW) is None
