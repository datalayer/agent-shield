# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An agent's Rules: four behaviours, the most restricted wins, an unknown tool is left to the person."""

from __future__ import annotations

import subprocess
import sys
import time

import pytest

from agent_shield.rules import (
    BEHAVIOURS,
    DEFAULT_BEHAVIOURS,
    ActionTables,
    PlainConnection,
    PlainSpec,
    RuleError,
    behaviour_for,
    classes_of,
    condition_holds,
    decision_for,
    forwards_outside,
    gives,
    is_comparable,
    is_pattern,
    is_read_only,
    matches,
    rule_on_tool,
    signs_of,
    split_ref,
    strictest,
    tool_behaviours,
    tool_escalations,
)
from agent_shield.vocabulary import ACTION_CLASSES

from .fixtures.rules_fixture import CASES, SPECS, TABLES, Cond, Conn, rule, spec


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: f"{c['spec']}:{c['tool']}")
def test_the_shared_cases(case: dict) -> None:
    decision = decision_for(
        SPECS[case["spec"]],
        case["tool"],
        tables=TABLES,
        arguments=case.get("arguments"),
        classes=case.get("given_classes"),
        besides=case.get("besides", []),
    )
    assert (decision.behaviour, decision.because, decision.rule, list(decision.classes)) == (
        case["behaviour"],
        case["because"],
        case["rule"],
        case["classes"],
    )
    assert decision.sentence.endswith(".")


def test_the_behaviour_is_the_decisions_with_what_a_call_does_besides() -> None:
    options = {"tables": TABLES, "classes": ["read"]}
    connected = PlainSpec(mcp_servers=[PlainConnection("search")])
    for besides in ([], ["publish"]):
        decided = decision_for(connected, "search.web_search", besides=besides, **options)
        assert behaviour_for(connected, "search.web_search", besides=besides, **options) == decided.behaviour
    assert decided.behaviour == "ask_first"


@pytest.mark.parametrize("case", CASES["tool_behaviours"], ids=lambda c: f"{c['spec']}:{c['tool']}")
def test_a_tool_classed_by_a_pattern_is_reported_by_the_strictest_rule_on_its_class(case: dict) -> None:
    assert tool_behaviours(SPECS[case["spec"]], tables=TABLES)[case["tool"]] == case["behaviour"]


def test_the_strictest_rule_on_a_class_is_the_one_read() -> None:
    first = spec(rules=[rule(["send"], "leave_to_me"), rule(["send"], "do_it")])
    assert behaviour_for(first, "mail.send_message", tables=TABLES) == "leave_to_me"
    other = spec(rules=[rule(["send"], "do_it"), rule(["send"], "leave_to_me")])
    assert behaviour_for(other, "mail.send_message", tables=TABLES) == "leave_to_me"


def test_the_strictest_rule_that_names_a_tool_is_the_one_read() -> None:
    send = "mail.send_message"
    named = spec(rules=[rule([send], "do_it"), rule(["mail:0.0.1.send_message"], "ask_first")])
    assert behaviour_for(named, send, tables=TABLES) == "ask_first"
    assert rule_on_tool(named, send) == ("ask_first", named.rules[1].action)
    # A rule that names the tool still speaks in place of the rule on its class, a stricter one too.
    both = spec(rules=[rule([send], "do_it"), rule(["send"], "leave_to_me")])
    assert behaviour_for(both, send, tables=TABLES) == "do_it"


def test_a_tool_nobody_classed_is_not_given_nor_called_on_a_connection_that_only_reads() -> None:
    reader = spec(mcp_servers=[Conn("mail", "read")], rules=[rule(["mail.a_tool_added_tomorrow"], "do_it")])
    assert not gives(reader, "mail.a_tool_added_tomorrow", tables=TABLES)
    decision = decision_for(reader, "mail.a_tool_added_tomorrow", tables=TABLES, arguments={})
    assert (decision.behaviour, decision.because, decision.classes) == ("leave_to_me", "read_only", ())
    assert decision.sentence == "Nobody has said what `mail.a_tool_added_tomorrow` does, and the connection only reads."
    # The same rule on a connection that writes is the person's own say.
    writer = spec(rules=[rule(["mail.a_tool_added_tomorrow"], "do_it")])
    assert behaviour_for(writer, "mail.a_tool_added_tomorrow", tables=TABLES) == "do_it"


def test_the_vocabulary_is_one_list_of_seven() -> None:
    assert ACTION_CLASSES == ("read", "write", "send", "buy", "delete", "publish", "execute")
    assert set(DEFAULT_BEHAVIOURS) == set(ACTION_CLASSES)


def test_reading_needs_no_rule_and_what_acts_waits_for_a_person() -> None:
    assert DEFAULT_BEHAVIOURS["read"] == "do_it"
    assert all(DEFAULT_BEHAVIOURS[item] == "ask_first" for item in ACTION_CLASSES if item != "read")


@pytest.mark.parametrize("action", ACTION_CLASSES)
@pytest.mark.parametrize("behaviour", BEHAVIOURS)
def test_a_rule_on_a_class_decides_every_tool_of_that_class(action: str, behaviour: str) -> None:
    ruled = spec(rules=[rule([action], behaviour)])
    assert behaviour_for(ruled, "mail.some_tool", tables=TABLES, classes=[action]) == behaviour


def test_a_tool_of_several_classes_takes_the_most_restricted() -> None:
    assert strictest(["do_it", "ask_first", "if_asked"]) == "ask_first"
    ruled = spec(rules=[rule(["write"], "do_it"), rule(["send"], "leave_to_me")])
    assert behaviour_for(ruled, "mail.manage_filter", tables=TABLES) == "leave_to_me"
    assert behaviour_for(ruled, "mail.draft_message", tables=TABLES) == "do_it"


def test_a_rule_that_names_a_tool_wins_over_the_rule_on_its_class() -> None:
    ruled = spec(rules=[rule(["write"], "ask_first"), rule(["mail:0.0.1.label_message"], "do_it")])
    assert behaviour_for(ruled, "mail.label_message", tables=TABLES, arguments={"remove": ["INBOX"]}) == "do_it"
    assert behaviour_for(ruled, "mail.draft_message", tables=TABLES) == "ask_first"


def test_what_a_tool_does_can_depend_on_what_it_is_asked() -> None:
    label = "mail.label_message"
    assert classes_of(label, {"remove_label_ids": ["INBOX"]}, tables=TABLES) == ["write"]
    assert classes_of(label, {"add_label_ids": ["STARRED", "trash"]}, tables=TABLES) == ["write", "delete"]
    assert classes_of(label, tables=TABLES) == ["write", "delete"]
    ruled = spec(rules=[rule([label], "do_it")])
    # Labelling is done; trashing is a deletion no rule lets through.
    assert behaviour_for(ruled, label, tables=TABLES, arguments={"add_label_ids": ["STARRED"]}) == "do_it"
    assert behaviour_for(ruled, label, tables=TABLES, arguments={"add_label_ids": ["TRASH"]}) == "ask_first"
    # Nobody said what it is asked: the worst it can do.
    assert behaviour_for(ruled, label, tables=TABLES) == "ask_first"
    forbidden = spec(rules=[rule([label], "do_it"), rule(["delete"], "leave_to_me")])
    assert behaviour_for(forbidden, label, tables=TABLES, arguments={"add_label_ids": ["TRASH"]}) == "leave_to_me"


def test_a_tool_nobody_classed_is_left_to_the_person_unless_a_rule_names_it() -> None:
    tool = "mail.a_tool_added_tomorrow"
    assert behaviour_for(spec(), tool, tables=TABLES) == "leave_to_me"
    assert behaviour_for(spec(rules=[rule([tool], "ask_first")]), tool, tables=TABLES) == "ask_first"
    assert classes_of("unchecked.anything", tables=TABLES) == []
    assert classes_of("no-such-server.anything", tables=TABLES) == []
    assert not is_read_only([]) and is_read_only(["read"]) and not is_read_only(["read", "write"])


def test_with_no_tables_nothing_is_classed_and_everything_is_left_to_the_person() -> None:
    empty = ActionTables()
    assert behaviour_for(spec(), "mail.search_messages", tables=empty) == "leave_to_me"
    assert behaviour_for(spec(), "current-time", tables=empty) == "leave_to_me"


def test_classes_are_read_by_reference() -> None:
    assert classes_of("search.web_search", tables=TABLES) == ["read"]
    assert classes_of("search.anything_else", tables=TABLES) == ["read"]
    assert classes_of("mail:0.0.1.send_message", tables=TABLES) == ["send"]
    assert classes_of("send-mail:0.0.1", tables=TABLES) == ["send"]
    assert split_ref("send-mail") == (None, "send-mail")
    assert split_ref("mail:1.2.send_message") == ("mail", "send_message")
    # The server ends at the first dot: a tool is named as its server names it.
    for ref, read in {
        "mail:1.2": (None, "mail"),
        "mail:1.2.3.get_a": ("mail", "get_a"),
        "mail:1..get_a": ("mail", ".get_a"),
        "mail:.get_a": (None, "mail"),
        "mail:٣.get_a": ("mail", "get_a"),
        "mail.9lives": ("mail", "9lives"),
        "mail.-x": ("mail", "-x"),
        "mail.get_a.b": ("mail", "get_a.b"),
        "mail.files/read": ("mail", "files/read"),
        ".get_a": (None, ".get_a"),
        "mail.": (None, "mail."),
        "mail.get_a\n": ("mail", "get_a\n"),
        "mail:1.2.3x": ("mail", "3x"),
        "mail:1x.y": (None, "mail"),
    }.items():
        assert split_ref(ref) == read


def test_what_a_host_or_an_agent_writes_is_read_in_one_pass() -> None:
    started = time.perf_counter()
    assert split_ref("mail:" + "1." * 100_000 + "1") == (None, "mail")
    assert split_ref("mail:" + "1." * 100_000 + "x") == ("mail", "x")
    said = {"forward_message_id": "m", "from": "ana@example.com"}
    for to in (" " * 200_000 + ")", "a" * 200_000, '"' * 200_001, "a <" * 60_000, "a@example.com," * 15_000 + "("):
        assert forwards_outside("mail", "send_message", {**said, "to": to}, tables=TABLES)
    assert time.perf_counter() - started < 3
    assert signs_of("mail.send_message", tables=TABLES) == "body"
    assert signs_of("mail.search_messages", tables=TABLES) == ""
    assert signs_of("current-time", tables=TABLES) == ""


def test_a_pattern_means_the_same_in_every_language() -> None:
    for name, pattern, expected in CASES["patterns"]:
        assert matches(name, pattern) is expected, (name, pattern)
    assert is_pattern("generate_*") and is_pattern("get_?")
    assert not is_pattern("a[1]") and not is_pattern("plain_name")


def test_an_argument_is_compared_as_what_it_is() -> None:
    condition = Cond(argument="mode", equals=["Delete", 3, True])
    assert condition_holds(condition, {"mode": "delete"})
    assert condition_holds(condition, {"mode": 3})
    assert condition_holds(condition, {"mode": True})
    # True is not 1, and a list is not a word.
    assert not condition_holds(condition, {"mode": 1})
    assert not condition_holds(condition, {"mode": ["delete"]})
    assert not condition_holds(condition, {"other": "delete"})
    # A number no reader holds exactly equals nothing: not even itself.
    safe = 2**53 - 1
    exact = Cond(argument="amount", equals=[safe])
    assert condition_holds(exact, {"amount": safe})
    assert not condition_holds(exact, {"amount": safe + 1})
    assert not is_comparable(safe + 2) and not is_comparable(1e20)
    assert not is_comparable(float("inf")) and not is_comparable(float("nan"))
    assert is_comparable(2.5) and is_comparable(-3) and is_comparable("word")
    assert not is_comparable(None) and not is_comparable(["x"])
    among = Cond(argument="ids", includes=["TRASH"])
    assert condition_holds(among, {"ids": ["INBOX", "trash"]})
    assert condition_holds(among, {"ids": "TRASH"})
    assert not condition_holds(among, {"ids": ["INBOX"]})


def test_a_forward_outside_the_organization_publishes() -> None:
    inside = {"forward_message_id": "m", "from": "ana@example.com", "to": "bo@example.com"}
    outside = {**inside, "cc": ["Cy <cy@elsewhere.org>"]}
    assert not forwards_outside("mail", "send_message", inside, tables=TABLES)
    assert forwards_outside("mail", "send_message", outside, tables=TABLES)
    # A forward that does not say its mailbox is outside; a reply is not a forward.
    assert forwards_outside("mail", "send_message", {"forward_message_id": "m", "to": "bo@example.com"}, tables=TABLES)
    assert not forwards_outside("mail", "send_message", {"to": "cy@elsewhere.org"}, tables=TABLES)
    assert not forwards_outside("mail", "draft_message", outside, tables=TABLES)
    assert classes_of("mail.send_message", outside, tables=TABLES) == ["send", "publish"]


def test_a_connection_gives_what_its_level_carries() -> None:
    reader = spec(mcp_servers=[Conn("mail", "read")])
    assert gives(reader, "mail.search_messages", tables=TABLES)
    assert not gives(reader, "mail.send_message", tables=TABLES)
    # A tool nobody classed is taken to write.
    assert not gives(reader, "mail.a_tool_added_tomorrow", tables=TABLES)
    assert gives(spec(), "mail.a_tool_added_tomorrow", tables=TABLES)
    assert not gives(spec(), "search.web_search", tables=TABLES)
    scoped = spec(mcp_servers=[Conn("mail", "write", ["*message*"])])
    assert gives(scoped, "mail.send_message", tables=TABLES) and not gives(scoped, "mail.search_files", tables=TABLES)
    with pytest.raises(ValueError, match="not a tool of a server"):
        gives(spec(), "current-time", tables=TABLES)


def test_every_tool_of_a_connection_is_reported_with_its_escalations() -> None:
    triage = SPECS["triage"]
    decided = tool_behaviours(triage, tables=TABLES)
    assert decided["mail.send_message"] == "ask_first"
    assert decided["mail.label_message"] == "do_it"
    assert decided["mail.get_*"] == "do_it"
    assert decided["mail.run_script"] == "leave_to_me"
    for tool, behaviour in decided.items():
        if not is_pattern(tool):
            assert decision_for(triage, tool, tables=TABLES, arguments={}).behaviour == behaviour
    escalations = tool_escalations(triage, tables=TABLES)
    assert escalations["mail.label_message"] == [
        {"argument": "add_label_ids", "includes": ["TRASH", "SPAM"], "classes": ["delete"], "behaviour": "leave_to_me"}
    ]
    reader = spec(mcp_servers=[Conn("mail", "read")])
    assert tool_behaviours(reader, tables=TABLES)["mail.get_*"] == "do_it"
    assert tool_behaviours(reader, tables=TABLES)["mail.send_message"] == "leave_to_me"


def test_a_decision_says_why_in_a_sentence() -> None:
    blocked = decision_for(SPECS["reader"], "mail.send_message", tables=TABLES)
    assert "only reads" in blocked.sentence
    apart = decision_for(SPECS["plain"], "search.web_search", tables=TABLES)
    assert "not connected" in apart.sentence
    ruled = decision_for(SPECS["triage"], "mail.send_message", tables=TABLES, arguments={})
    assert ruled.sentence == "Your rule “Send a message”: ask you first."


def test_a_rule_that_cannot_be_read_decides_nothing() -> None:
    broken = spec(rules=[rule(["send"], "do_whatever")])
    with pytest.raises(RuleError, match="do_whatever"):
        decision_for(broken, "mail.search_messages", tables=TABLES)
    with pytest.raises(RuleError, match="teleport"):
        decision_for(spec(), "mail.some_tool", tables=TABLES, classes=["teleport"])


def test_the_engine_imports_no_policy_document() -> None:
    code = (
        "import sys, agent_shield.rules\n"
        "heavy = [m for m in ('agent_shield.policy', 'agent_shield.aarm', 'pydantic', 'cryptography', 'yaml') "
        "if m in sys.modules]\n"
        "print(heavy)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


def test_what_says_which_rule_is_read_is_the_packages_own() -> None:
    from agent_shield import rules

    assert rules.ruling_rules([]) == {}
