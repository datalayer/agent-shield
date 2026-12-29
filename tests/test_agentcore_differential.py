# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The statements compiled for AgentCore Policy decide as the Shield does, where both can decide.

A Gateway sees a call as ``AgentCore::OAuthUser`` calling
``AgentCore::Action::"<target>___<tool>"`` on ``AgentCore::Gateway::"<arn>"``,
the tool's arguments in ``context.input``. The Shield sees the same call as
``Datalayer::User`` calling ``Datalayer::Action::"<target>___<tool>"`` on its
runtime. Over generated sets of per-call statements (permit and forbid, on a
tool or on every tool, conditioned on the call's input), each call of a grid
is decided twice — the document as the Shield decides it (``cedar_decide``),
and the compiled statements as AgentCore's engine would, in Cedar — and the
two decisions must be the same. Temporal statements are compared against
Dogwood's reference in ``test_dogwood_differential.py``; what a Gateway
cannot see at all is refused by the compiler (``test_agentcore_compile.py``).
"""

from __future__ import annotations

import json
import random

import pytest

from agent_shield.policy import parse_policy
from agent_shield.policy.agentcore import compile_for_agentcore
from agent_shield.policy.cedar import CedarCall, cedar_decide

cedarpy = pytest.importorskip("cedarpy")

GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/payments-gw-abcde12345"
TOOLS = ("payments___pay", "payments___refund", "crm___read")
AMOUNTS = (None, 0, 50, 100, 999, 1000, 5000)
THRESHOLDS = (0, 100, 1000)
OPERATORS = ("<", "<=", ">", ">=", "==")

#: Sets per batch, and batches: one failing batch names its seeds.
BATCHES, BATCH = 8, 25


def _condition(rng: random.Random) -> str:
    shape = rng.randrange(4)
    if shape == 0:
        return ""
    if shape == 1:
        return " when { context.input has amount }"
    operator, threshold = rng.choice(OPERATORS), rng.choice(THRESHOLDS)
    guard = f"context.input has amount && context.input.amount {operator} {threshold}"
    return f" when {{ {guard} }}" if shape == 2 else f" unless {{ {guard} }}"


def _statement(rng: random.Random, effect: str, index: int) -> str:
    action = "action" if rng.random() < 0.3 else f'action == Datalayer::Action::"{rng.choice(TOOLS)}"'
    return f'@id("p{index}")\n{effect} (principal, {action}, resource){_condition(rng)};'


def _set(seed: int) -> str:
    """A set of per-call statements, at least one of them a permit (a set that permits nothing is refused)."""
    rng = random.Random(seed)
    effects = ["permit", *(rng.choice(("permit", "forbid")) for _ in range(rng.randrange(0, 4)))]
    rng.shuffle(effects)
    return "\n\n".join(_statement(rng, effect, index) for index, effect in enumerate(effects))


def _input(amount: int | None) -> dict:
    return {} if amount is None else {"amount": amount, "to": "bob"}


def _shield(policies: str, tool: str, amount: int | None) -> bool:
    call = CedarCall(
        principal='Datalayer::User::"alice"',
        action=f'Datalayer::Action::"{tool}"',
        resource='Datalayer::Runtime::"local"',
        context={"input": _input(amount)},
    )
    answer = cedar_decide(policies, call)
    assert not answer.errors, answer.errors
    return answer.allowed


def _agentcore(statements: str, tool: str, amount: int | None) -> bool:
    request = {
        "principal": 'AgentCore::OAuthUser::"alice"',
        "action": f'AgentCore::Action::"{tool}"',
        "resource": f"AgentCore::Gateway::{json.dumps(GATEWAY)}",
        "context": {"input": _input(amount)},
    }
    entities = [{"uid": {"type": "AgentCore::OAuthUser", "id": "alice"}, "attrs": {}, "parents": []}]
    result = cedarpy.is_authorized(request, statements, entities)
    assert not result.diagnostics.errors, result.diagnostics.errors
    return result.decision == cedarpy.Decision.Allow


@pytest.mark.parametrize("batch", range(BATCHES))
def test_compiled_statements_decide_as_the_shield(batch: int) -> None:
    differ: list[str] = []
    for seed in range(batch * BATCH, (batch + 1) * BATCH):
        policies = _set(seed)
        document = parse_policy({"scope": "organization", "dogwood": {"policies": policies}}, "differential")
        compiled = compile_for_agentcore(document, [GATEWAY])
        assert all(not statement.temporal for statement in compiled.statements)
        statements = "\n\n".join(statement.statement for statement in compiled.statements)
        for tool in TOOLS:
            for amount in AMOUNTS:
                shield, agentcore = _shield(policies, tool, amount), _agentcore(statements, tool, amount)
                if shield != agentcore:
                    differ.append(f"seed {seed}, {tool}, amount {amount}: shield {shield}, agentcore {agentcore}")
    assert differ == [], "\n".join(differ[:10])


def test_a_call_on_another_gateway_is_not_decided_by_this_gateway_s_statements() -> None:
    """An unconstrained resource is scoped to the Gateway: another Gateway's call is denied by default."""
    document = parse_policy(
        {"scope": "organization", "dogwood": {"policies": "permit (principal, action, resource);"}}, "differential"
    )
    (statement,) = compile_for_agentcore(document, [GATEWAY]).statements
    request = {
        "principal": 'AgentCore::OAuthUser::"alice"',
        "action": 'AgentCore::Action::"payments___pay"',
        "resource": 'AgentCore::Gateway::"arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/other-0123456789"',
        "context": {"input": {}},
    }
    result = cedarpy.is_authorized(request, statement.statement, [])
    assert result.decision == cedarpy.Decision.Deny
