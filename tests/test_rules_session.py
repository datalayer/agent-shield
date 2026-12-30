# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Rules a person adds to a running session: in force at once, gone with it, and only tightening."""

from __future__ import annotations

import pytest

from agent_shield.policy import Policy, Rule
from agent_shield.rules.bridge import rules_policy
from agent_shield.rules.session import (
    IMPLICIT_DEFAULT,
    SessionRuleRefused,
    SessionRules,
    agent_widening,
    rule_from,
    tightened,
)

from .fixtures.rules_fixture import SPECS, rule, spec

AGENT = rules_policy(SPECS["triage"])


def test_the_implicit_default_reads_and_asks_for_the_rest() -> None:
    assert IMPLICIT_DEFAULT["read"] == "allow"
    assert {v for k, v in IMPLICIT_DEFAULT.items() if k != "read"} == {"ask"}
    assert set(IMPLICIT_DEFAULT) == {"read", "write", "send", "buy", "delete", "publish", "execute"}


def test_a_rule_is_read_from_a_mapping_or_refused_naming_the_field() -> None:
    assert rule_from({"name": "no sending", "decision": "deny", "classes": ["send"]}).decision == "deny"
    with pytest.raises(SessionRuleRefused, match="mapping"):
        rule_from(["deny"])
    with pytest.raises(SessionRuleRefused, match="decision"):
        rule_from({"name": "x", "decision": "perhaps"})
    with pytest.raises(SessionRuleRefused, match="classes"):
        rule_from({"name": "x", "decision": "deny", "classes": ["teleport"]})


def test_a_rule_tightens_and_is_gone_with_the_session() -> None:
    rules = SessionRules()
    rules.add("s1", Rule(name="no sending", decision="deny", classes=["send"]), agent=AGENT, above=[])
    rules.add("s1", Rule(name="reading asks", decision="ask", classes=["read"]), agent=AGENT, above=[])
    assert [r.name for r in rules.of("s1")] == ["no sending", "reading asks"]
    assert rules.of("s2") == ()
    assert tightened(rules.of("s1"), ["send"], "ask_first") == ("leave_to_me", "no sending")
    assert tightened(rules.of("s1"), ["read"], "do_it") == ("ask_first", "reading asks")
    assert tightened(rules.of("s1"), ["write"], "do_it") == ("do_it", None)
    assert tightened(rules.of("s2"), ["send"], "ask_first") == ("ask_first", None)
    assert rules.as_values("s1")[0] == {
        "name": "no sending",
        "decision": "deny",
        "classes": ["send"],
        "kinds": [],
        "where": "any",
        "paths": [],
        "commands": [],
    }
    # Replaced by name.
    rules.add("s1", Rule(name="no sending", decision="ask", classes=["send"]), agent=AGENT, above=[])
    assert len(rules.of("s1")) == 2
    rules.remove("s1", "reading asks")
    with pytest.raises(SessionRuleRefused, match="no rule named"):
        rules.remove("s1", "reading asks")
    rules.forget("s1")
    assert rules.of("s1") == ()


def test_a_rule_naming_no_class_names_every_class_and_never_loosens() -> None:
    everything = [Rule(name="hands off", decision="deny")]
    assert tightened(everything, ["read"], "do_it") == ("leave_to_me", "hands off")
    allowing = [Rule(name="go on", decision="allow", classes=["read"])]
    assert tightened(allowing, ["read"], "ask_first") == ("ask_first", None)
    # A rule on a coding agent's paths or commands names nothing a tool call carries.
    on_paths = [Rule(name="src", decision="deny", classes=["write"], paths=["src/*"])]
    assert tightened(on_paths, ["write"], "do_it") == ("do_it", None)


def test_a_rule_that_loosens_the_agents_rules_is_refused_when_added() -> None:
    rules = SessionRules()
    with pytest.raises(SessionRuleRefused, match="agent's rule 'Send a message' says ask me first"):
        rules.add("s", Rule(name="send away", decision="allow", classes=["send"]), agent=AGENT, above=[])
    with pytest.raises(SessionRuleRefused, match="Delete anything"):
        rules.add("s", Rule(name="delete asks", decision="ask", classes=["delete"]), agent=AGENT, above=[])
    assert rules.of("s") == ()


def test_the_agents_implicit_default_is_part_of_the_ceiling() -> None:
    rules = SessionRules()
    with pytest.raises(SessionRuleRefused, match="its default holds: ask me first"):
        rules.add("s", Rule(name="write away", decision="allow", classes=["write"]), agent=AGENT, above=[])
    with pytest.raises(SessionRuleRefused, match="on buy"):
        rules.add("s", Rule(name="anything goes", decision="allow"), agent=None, above=[])
    # Reading is done by default: saying so loosens nothing.
    rules.add("s", Rule(name="read on", decision="allow", classes=["read"]), agent=None, above=[])
    assert agent_widening(Rule(name="ask", decision="ask", classes=["write"]), None) == []
    explicit = rules_policy(spec(rules=[rule(["write"], "do_it")]))
    assert agent_widening(Rule(name="w", decision="allow", classes=["write"]), explicit) == []


def test_a_rule_that_loosens_the_organizations_policy_is_refused() -> None:
    organization = Policy(scope="organization", rules=[Rule(name="no reads", decision="deny", classes=["read"])])
    rules = SessionRules()
    with pytest.raises(SessionRuleRefused, match="organization's policy"):
        rules.add("s", Rule(name="read on", decision="allow", classes=["read"]), agent=None, above=[organization])
    with pytest.raises(SessionRuleRefused, match="none was named"):
        rules.add("", Rule(name="x", decision="deny"), agent=None, above=[])
