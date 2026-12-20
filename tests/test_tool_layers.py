# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Per tool, per person: what each layer says, and the strictest word winning."""

from __future__ import annotations

import pytest

from agent_shield.policy import (
    DEFAULT_LAYER,
    LEVEL_AGENT,
    LEVELS_STRICTEST_FIRST,
    TOOL_LEVELS,
    edited_rules,
    is_destructive,
    layer_says,
    layer_tools,
    tool_layers,
    tool_verdict,
)


class TestTheLayers:
    def test_an_organization_call_reads_the_organization_its_team_then_the_person(self) -> None:
        assert tool_layers("leo", organization_uid="org", team_uid="team") == [
            ("organization", "org"),
            ("team", "team"),
            ("personal", "leo"),
        ]

    def test_a_personal_call_reads_the_person_only_and_a_team_needs_its_organization(self) -> None:
        assert tool_layers("leo") == [("personal", "leo")]
        assert tool_layers("leo", team_uid="team") == [("personal", "leo")]

    def test_an_agents_own_layer_comes_last_after_the_entity_it_runs_for(self) -> None:
        assert tool_layers("sarah", organization_uid="org", team_uid="team", agent_uid="agent-1") == [
            ("organization", "org"),
            ("team", "team"),
            ("personal", "sarah"),
            ("agent", "agent-1"),
        ]
        assert tool_layers("sarah", agent_uid="agent-1") == [("personal", "sarah"), ("agent", "agent-1")]
        assert tool_layers("sarah", agent_uid="") == [("personal", "sarah")]

    def test_the_levels_name_the_agent_and_narrow_down_to_it(self) -> None:
        assert set(TOOL_LEVELS) == set(LEVELS_STRICTEST_FIRST) == {"organization", "team", "personal", LEVEL_AGENT}
        assert LEVELS_STRICTEST_FIRST[-1] == LEVEL_AGENT == "agent"

    def test_an_agents_layer_only_narrows(self) -> None:
        layers = tool_layers("sarah", organization_uid="org", agent_uid="agent-1")
        rules = {
            "organization": {"toolDenylist": ["post"]},
            "personal": {},
            "agent": {"approvalPolicy": {"post": "allow", "draft": "ask"}},
        }
        said = tool_verdict("post", [(n, u, rules[n]) for n, u in layers])
        assert (said.decision, said.layer) == ("deny", "organization")
        drafted = tool_verdict("draft", [(n, u, rules[n]) for n, u in layers])
        assert (drafted.decision, drafted.layer, drafted.subject) == ("ask", "agent", "agent-1")


class TestWhatOneLayerSays:
    def test_the_denylist_denies(self) -> None:
        said = layer_says("x", {"toolDenylist": ["x"]}, layer="team", subject="t")
        assert (said.decision, said.rule, said.subject) == ("deny", "toolDenylist", "t")

    def test_a_tool_left_out_of_a_non_empty_allowlist_is_denied(self) -> None:
        said = layer_says("y", {"toolAllowlist": ["x"]}, layer="team")
        assert said.decision == "deny" and said.rule == "toolAllowlist"
        assert layer_says("x", {"toolAllowlist": ["x"]}, layer="team") is None
        # An empty (or blank) allowlist is no allowlist.
        assert layer_says("y", {"toolAllowlist": [" "]}, layer="team") is None

    def test_approval_policy_asks_or_allows(self) -> None:
        assert layer_says("x", {"approvalPolicy": {"x": "ask"}}, layer="team").decision == "ask"
        assert layer_says("x", {"approvalPolicy": {"x": "allow"}}, layer="team").decision == "allow"

    def test_the_destructive_sentinel_asks_of_destructive_tools_and_a_tool_of_the_same_layer_lifts_it(self) -> None:
        rules = {"approvalPolicy": {"destructiveHint": "ask"}}
        assert layer_says("x", rules, layer="organization", destructive=True).rule == "approvalPolicy.destructiveHint"
        assert layer_says("x", rules, layer="organization") is None
        lifted = {"approvalPolicy": {"destructiveHint": "ask", "x": "allow"}}
        assert layer_says("x", lifted, layer="organization", destructive=True).decision == "allow"

    def test_the_denylist_wins_over_the_layers_own_allow(self) -> None:
        rules = {"toolDenylist": ["x"], "approvalPolicy": {"x": "allow"}}
        assert layer_says("x", rules, layer="team").decision == "deny"

    @pytest.mark.parametrize("mode", ["deny", "never", None, ""])
    def test_an_approval_mode_nobody_wrote_is_refused_not_read_as_allow(self, mode) -> None:
        with pytest.raises(ValueError, match="expected one of ask, allow"):
            layer_says("x", {"approvalPolicy": {"x": mode}}, layer="team")

    def test_destructive_by_its_hint_or_by_a_list(self) -> None:
        assert is_destructive("x", {"destructiveHint": True})
        assert is_destructive("x", {}, ["x"])
        assert not is_destructive("x", {"destructiveHint": False}, ["y"])


class TestTheVerdict:
    def test_the_strictest_word_wins_credited_to_the_first_that_said_it(self) -> None:
        layers = [
            ("organization", "org", {"approvalPolicy": {"x": "ask"}}),
            ("team", "team", {"approvalPolicy": {"x": "ask"}}),
            ("personal", "leo", {"approvalPolicy": {"x": "allow"}}),
        ]
        said = tool_verdict("x", layers)
        assert (said.decision, said.layer, said.subject) == ("ask", "organization", "org")
        assert said.reason == "organization: approvalPolicy"

    def test_a_lower_allow_does_not_lift_a_sentinel_above(self) -> None:
        layers = [
            ("organization", "org", {"approvalPolicy": {"destructiveHint": "ask"}}),
            ("personal", "leo", {"approvalPolicy": {"x": "allow"}}),
        ]
        assert tool_verdict("x", layers, destructive=True).decision == "ask"

    def test_no_layer_naming_the_tool_falls_to_the_default(self) -> None:
        said = tool_verdict("x", [("organization", "org", {}), ("personal", "leo", {})])
        assert (said.decision, said.layer, said.rule, said.subject) == ("allow", DEFAULT_LAYER, "default", "")
        assert tool_verdict("x", [], default="ask").decision == "ask"
        assert said.to_json() == {
            "decision": "allow",
            "layer": "platform",
            "rule": "default",
            "subject": None,
            "detail": "no layer names 'x': the default allows it",
        }


class TestEditingOneTool:
    def test_each_decision_moves_the_tool_and_keeps_the_rest(self) -> None:
        rules = {"toolDenylist": ["x", "y"], "approvalPolicy": {"z": "ask"}, "maxCallsPerMinute": 10}
        asked = edited_rules(rules, "x", "ask")
        assert asked == {"toolDenylist": ["y"], "approvalPolicy": {"z": "ask", "x": "ask"}, "maxCallsPerMinute": 10}
        denied = edited_rules(asked, "z", "deny")
        assert denied == {"toolDenylist": ["y", "z"], "approvalPolicy": {"x": "ask"}, "maxCallsPerMinute": 10}
        cleared = edited_rules(edited_rules(denied, "y", "inherit"), "z", "inherit")
        assert cleared == {"approvalPolicy": {"x": "ask"}, "maxCallsPerMinute": 10}
        assert edited_rules(cleared, "x", "inherit") == {"maxCallsPerMinute": 10}
        assert rules == {"toolDenylist": ["x", "y"], "approvalPolicy": {"z": "ask"}, "maxCallsPerMinute": 10}

    def test_a_tool_allowed_or_asked_about_joins_the_allowlist(self) -> None:
        assert edited_rules({"toolAllowlist": ["a"]}, "b", "ask")["toolAllowlist"] == ["a", "b"]
        assert edited_rules({"toolAllowlist": ["a"]}, "b", "deny")["toolAllowlist"] == ["a"]

    def test_an_unknown_decision_is_refused(self) -> None:
        with pytest.raises(ValueError, match="a decision is one of"):
            edited_rules({}, "x", "maybe")

    def test_a_layers_words_by_tool_without_the_sentinel(self) -> None:
        rules = {"approvalPolicy": {"destructiveHint": "ask", "b": "allow", "a": "ask"}, "toolDenylist": ["c"]}
        assert layer_tools(rules) == [
            {"tool": "a", "decision": "ask", "rule": "approvalPolicy"},
            {"tool": "b", "decision": "allow", "rule": "approvalPolicy"},
            {"tool": "c", "decision": "deny", "rule": "toolDenylist"},
        ]
