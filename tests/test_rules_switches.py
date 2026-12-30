# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A conversation's switches: only what is offered, nothing half-switched, and they only tighten a decision."""

from __future__ import annotations

import pytest

from agent_shield.rules.switches import (
    ConversationSwitches,
    Offered,
    SwitchRefused,
    enabled_tools,
    must_ask,
    skill_off,
    switched_off,
)

from .fixtures.rules_fixture import CASES

OFFERED = Offered(
    servers={"mail": frozenset({"search", "send"}), "files": frozenset({"read"})}, skills=frozenset({"pdf"})
)


def test_a_tool_is_switched_off_and_on_for_one_conversation() -> None:
    switches = ConversationSwitches()
    assert not switched_off(switches, "mail", "send") and not switched_off(None, "mail", "send")
    switches.switch({"kind": "tool", "server": "mail:0.1", "tool": "send", "enabled": False}, OFFERED)
    assert switched_off(switches, "mail", "send") and not switched_off(switches, "mail", "search")
    assert not switched_off(switches, "files", "read")
    assert enabled_tools(switches, {"mail": ["search", "send"], "files": ["read"]}) == {
        "mail": ["search"],
        "files": ["read"],
    }
    switches.switch({"kind": "server", "server": "mail", "enabled": False}, OFFERED)
    assert switched_off(switches, "mail", "search")
    assert enabled_tools(switches, {"mail": ["search", "send"]}) == {}
    switches.switch({"kind": "server", "server": "mail", "enabled": True}, OFFERED)
    assert not switched_off(switches, "mail", "send")
    assert enabled_tools(None, {"mail": ["search"]}) == {"mail": ["search"]}


@pytest.mark.parametrize("case", CASES["switches"], ids=lambda c: f"{c['given']} {c['mcp_tools']}")
def test_switches_never_give_a_tool_or_a_server_the_agent_was_not_given(case: dict) -> None:
    switches = ConversationSwitches(mcp_tools={server: set(tools) for server, tools in case["mcp_tools"].items()})
    assert enabled_tools(switches, case["given"]) == case["enabled"]


def test_a_tool_a_person_said_must_ask_asks() -> None:
    switches = ConversationSwitches()
    assert not must_ask(switches, "mail", "search") and not must_ask(None, "mail", "search")
    switches.switch({"kind": "tool_approval", "server": "mail", "tool": "search", "approved": False}, OFFERED)
    assert must_ask(switches, "mail", "search")
    switches.switch({"kind": "tool_approval", "server": "mail", "tool": "search", "approved": True}, OFFERED)
    assert not must_ask(switches, "mail", "search")
    assert switches.as_dict()["mcp_approved"] == {"mail": ["search"]}
    # A tool switched off is no longer approved.
    switches.switch({"kind": "tool", "server": "mail", "tool": "search", "enabled": False}, OFFERED)
    assert switches.as_dict()["mcp_approved"] == {"mail": []}


def test_skills_are_switched_one_or_several() -> None:
    switches = ConversationSwitches()
    assert not skill_off(switches, "pdf")
    switches.switch({"kind": "skill", "skill": "pdf:1", "enabled": False}, OFFERED)
    assert skill_off(switches, "pdf") and not skill_off(None, "pdf")
    switches.switch({"kind": "skills", "skills": ["pdf"], "enabled": True}, OFFERED)
    assert not skill_off(switches, "pdf")
    switches.switch({"kind": "skill_approval", "skill": "pdf", "approved": True}, OFFERED)
    assert switches.as_dict()["skills_approved"] == {"pdf": True}


@pytest.mark.parametrize(
    ("said", "sentence"),
    [
        ({"kind": "nothing"}, "A switch is one of"),
        ({"kind": "codemode"}, "Codemode is the agent's"),
        ({"kind": "server", "server": "calendar", "enabled": True}, "calendar is not running here"),
        ({"kind": "tool", "server": "mail", "tool": "delete", "enabled": True}, "mail has no tool delete"),
        ({"kind": "tool", "server": "mail", "tool": "send", "enabled": "yes"}, "says enabled, true or false"),
        ({"kind": "tool", "server": "mail", "enabled": True}, "names its tool"),
        ({"kind": "skill", "skill": "docx", "enabled": True}, "docx is not a skill offered here"),
        ({"kind": "skills", "skills": [], "enabled": True}, "names its skills"),
        ({"kind": "skills", "skills": ["pdf", "docx"], "enabled": False}, "docx is not a skill"),
    ],
)
def test_what_is_not_offered_is_refused_and_nothing_changes(said: dict, sentence: str) -> None:
    switches = ConversationSwitches()
    with pytest.raises(SwitchRefused, match=sentence) as refused:
        switches.switch(said, OFFERED)
    assert refused.value.status == 422
    assert switches == ConversationSwitches()
