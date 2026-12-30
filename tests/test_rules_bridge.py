# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An agent's Rules read into the policy document: the classes as a team policy, one call as a session document."""

from __future__ import annotations

import pytest

from agent_shield.aarm import ALLOW, DENY, STEP_UP, AgentIdentity, LocalSigner, Mediator, ReceiptLog
from agent_shield.policy import Action, Authorization, Context, Policy, Rule, decide
from agent_shield.rules import RuleError
from agent_shield.rules.bridge import (
    BEHAVIOUR_VERDICT,
    SHIELD_LABEL,
    VERDICT_BEHAVIOUR,
    agent_document,
    rules_policy,
    shield_class,
)

from .fixtures.rules_fixture import SPECS, rule, spec

CTX = Context(workspace="/w", session_id="s")


def act(action_class: str, **fields) -> Action:
    return Action.model_validate({"kind": "tool", "class": action_class, "title": "`t`", **fields})


def mediator(tmp_path) -> Mediator:
    m = Mediator(
        signer=LocalSigner(tmp_path / "key"),
        agent=AgentIdentity(id="agent-1"),
        receipts=ReceiptLog(tmp_path / "receipts.jsonl", persist=False),
        session_id="s",
    )
    m.carry(SHIELD_LABEL)
    return m


def test_the_two_tables_agree() -> None:
    assert BEHAVIOUR_VERDICT == {"do_it": "allow", "if_asked": "ask", "ask_first": "ask", "leave_to_me": "deny"}
    assert VERDICT_BEHAVIOUR == {"allow": "do_it", "ask": "ask_first", "deny": "leave_to_me"}


def test_rules_on_classes_become_one_team_policy_in_their_order() -> None:
    policy = rules_policy(SPECS["triage"], lent=["mail"])
    assert policy is not None and policy.scope == "team" and policy.mcp.allow == ["mail"]
    by_name = {r.name: r for r in policy.rules}
    assert by_name["Send a message"].decision == "ask" and by_name["Send a message"].classes == ["send"]
    assert by_name["Delete anything"].decision == "deny"
    # Do it if I asked is read as ask me first: nothing here says the person asked.
    assert by_name["Share a file"].decision == "ask" and "ask me first" in (by_name["Share a file"].reason or "")
    assert by_name["Run a script"].classes == ["execute"] and by_name["Run a script"].decision == "deny"
    # A rule that names a tool is not a rule on a class.
    assert "Label and archive a message" not in by_name
    assert decide(act("publish"), CTX, [policy]).verdict == "ask"
    assert decide(act("delete"), CTX, [policy]).verdict == "deny"


def test_no_rule_on_a_class_and_nothing_lent_is_no_policy() -> None:
    assert rules_policy(spec()) is None
    assert rules_policy(None) is None
    assert rules_policy(spec(rules=[rule(["mail.send_message"], "do_it")])) is None
    lent = rules_policy(None, lent=["mail"])
    assert lent is not None and lent.rules == [] and lent.mcp.allow == ["mail"]


def test_the_first_rule_on_a_class_is_the_one_read() -> None:
    policy = rules_policy(spec(rules=[rule(["send"], "leave_to_me"), rule(["send", "buy"], "do_it")]))
    assert policy is not None
    assert [(r.classes, r.decision) for r in policy.rules] == [(["send"], "deny"), (["buy"], "allow")]


def test_a_rule_on_reading_decides_a_command_that_only_reads() -> None:
    policy = rules_policy(spec(rules=[rule(["read"], "do_it"), rule(["write"], "leave_to_me")]))
    assert policy is not None

    def command(line: str) -> str:
        return decide(act("execute", command=line), CTX, [policy]).verdict

    assert command("ls -la src") == "allow"
    assert command("git status") == "allow"
    assert command("cat ../secrets") == "deny"
    assert command("ls; rm -rf .") == "deny"
    assert command("find . -delete") == "deny"
    assert command("rm file") == "deny"
    # Named before its command is known: the refusal waits for the command.
    assert decide(act("execute"), CTX, [policy]).verdict == "ask"


def test_a_rule_that_cannot_be_read_is_refused() -> None:
    with pytest.raises(RuleError, match="sometimes"):
        rules_policy(spec(rules=[rule(["send"], "sometimes")]))
    with pytest.raises(RuleError, match="maybe"):
        agent_document("maybe", "send", "r")


def test_a_call_is_decided_as_its_strictest_class() -> None:
    assert shield_class(["read"]) == "read"
    assert shield_class(["read", "write", "send"]) == "send"
    assert shield_class(["publish"]) == "publish"
    assert shield_class(["write", "publish"]) == "publish"
    assert shield_class(["send", "delete"]) == "delete"
    assert shield_class(["read", "buy", "execute"]) == "buy"
    # No class: a write, as an unknown kind is classed. Code is execute whatever it says it does.
    assert shield_class([]) == "write"
    assert shield_class(["read"], runs_code=True) == "execute"


def test_a_calls_document_decides_that_call(tmp_path) -> None:
    m = mediator(tmp_path)
    assert m.evaluate(act("send"), CTX, [agent_document("allow", "send", "Send")]).decision == ALLOW
    assert m.evaluate(act("send"), CTX, [agent_document("ask", "send", "Send")]).decision == STEP_UP
    assert m.evaluate(act("send"), CTX, [agent_document("deny", "send", "Send")]).decision == DENY


def test_ask_me_first_is_not_lifted_by_a_document_that_allows_the_class(tmp_path) -> None:
    allows = Policy(scope="organization", rules=[Rule(name="sending", decision="allow", classes=["send"])])
    m = mediator(tmp_path)
    assert m.evaluate(act("send"), CTX, [allows, agent_document("ask", "send", "Send")]).decision == STEP_UP
    # And a stricter document decides before the agent's do it.
    refuses = Policy(scope="organization", rules=[Rule(name="no sending", decision="deny", classes=["send"])])
    assert m.evaluate(act("send"), CTX, [refuses, agent_document("allow", "send", "Send")]).decision == DENY


def test_a_final_refusal_is_the_authorizers_and_no_document_lifts_it(tmp_path) -> None:
    allows = Policy(scope="organization", rules=[Rule(name="sending", decision="allow", classes=["send"])])
    document = agent_document("deny", "send", "Send", final=True)
    assert document.authorize == ["send"] and document.aarm is None
    m = mediator(tmp_path)
    # No authorizer: denied.
    assert m.evaluate(act("send"), CTX, [allows, document]).decision == DENY
    refusing = Context(
        workspace="/w",
        session_id="s",
        authorize=lambda request: Authorization(verdict="deny", reason="left to the person", authorizer="agent-rules"),
    )
    outcome = m.evaluate(act("send"), refusing, [allows, document])
    assert outcome.decision == DENY and "left to the person" in outcome.sentence
