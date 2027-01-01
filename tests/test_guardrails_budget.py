# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A session's model budget: what its model requests spent, and whether the next one may go on."""

from __future__ import annotations

import time

import pytest

from agent_shield.guardrails.budget import CREDITS_PER_USD, RUNS_REMEMBERED, BudgetState
from agent_shield.policy import LimitState, Policy


def policy(scope: str = "organization", **limits) -> Policy:
    return Policy.model_validate({"scope": scope, "limits": limits})


TOKENS = policy(model_tokens={"soft": 1000, "hard": 2000})
SPEND = policy("team", spend={"soft": 50, "hard": 100})


def test_within_every_limit_a_request_goes_on_and_what_it_spent_is_counted() -> None:
    state = BudgetState()
    assert state.decide([TOKENS, SPEND]).verdict == "allow"
    assert state.spent(300, usd=0.123) == 12
    assert (state.limits.model_tokens, state.limits.spend) == (300, 12)
    assert (state.last_tokens, state.last_credits) == (300, 12)
    # What is under one credit is kept for the next request, never lost.
    assert state.usd_pending == pytest.approx(0.003)
    assert state.spent(100, usd=0.007) == 1 and state.limits.spend == 13
    assert state.usd_pending == pytest.approx(0.0, abs=1e-9)
    assert state.totals() == {"model_tokens": 400, "spend": 13} and CREDITS_PER_USD == 100


def test_the_last_request_is_what_the_next_is_expected_to_cost() -> None:
    state = BudgetState()
    state.spent(600, usd=0.0)
    # 600 spent and 600 expected: past the soft limit of 1,000, asked once.
    asked = state.decide([TOKENS], session="s-1")
    assert asked.verdict == "ask" and asked.rule == "model_tokens" and asked.scope == "organization"
    assert "1000" in asked.sentence
    # Asked is not a yes: the next is asked about too, until somebody says it.
    assert state.decide([TOKENS]).verdict == "ask"
    state.said_yes(asked)
    assert state.decide([TOKENS]).verdict == "allow"
    state.spent(600, usd=0.0)
    # 1,200 spent and 600 expected: at 1,800, still under the hard limit.
    assert state.decide([TOKENS]).verdict == "allow"
    state.spent(900, usd=0.0)
    refused = state.decide([TOKENS])
    assert refused.verdict == "deny" and refused.decided_by == "limit" and "hard limit of 2000" in refused.sentence


def test_a_model_nobody_priced_cannot_be_held_to_a_spend_limit() -> None:
    state = BudgetState()
    assert state.spent(500, usd=None, model="mystery-1") == 0
    assert state.unpriced == "mystery-1" and state.limits.model_tokens == 500 and state.limits.spend == 0
    # Without a spend limit the tokens are still held; with one, the request is refused in a sentence.
    assert state.decide([TOKENS]).verdict == "allow"
    refused = state.decide([TOKENS, SPEND])
    assert refused.verdict == "deny" and refused.decided_by == "limit" and refused.rule == "spend"
    assert refused.scope == "team"
    assert (
        "the price of mystery-1 is unknown, so the spend limit cannot be held, in the team policy" in refused.sentence
    )
    # A price that is not a number is no price.
    other = BudgetState()
    other.spent(10, usd=float("nan"))
    assert other.unpriced == "the model" and other.decide([SPEND]).verdict == "deny"
    negative = BudgetState()
    negative.spent(10, usd=-1.0, model="m")
    assert negative.unpriced == "m"


def test_a_run_that_ended_before_its_response_was_whole_is_counted_once() -> None:
    state = BudgetState()
    state.spent(400, usd=0.04, run="r-1")
    # The run itself counted 1,000 tokens: the 600 no whole response was counted for are counted now.
    assert state.reconcile("r-1", 1000) == 600
    assert state.limits.model_tokens == 1000 and state.limits.spend == 4
    assert (state.last_tokens, state.last_credits) == (600, 0)
    # Told twice, counted once; a run that counted less than the session did adds nothing.
    assert state.reconcile("r-1", 1000) == 0 and state.reconcile("r-1", 900) == 0
    assert state.limits.model_tokens == 1000
    # A run with no id is reconciled against nothing it counted.
    assert state.reconcile("", 50) == 50 and state.limits.model_tokens == 1050


def test_the_runs_remembered_are_bounded() -> None:
    state = BudgetState()
    for n in range(RUNS_REMEMBERED + 100):
        state.spent(1, usd=0.0, run=f"r-{n}")
    assert len(state.counted_in_run) == RUNS_REMEMBERED
    assert "r-0" not in state.counted_in_run and f"r-{RUNS_REMEMBERED + 99}" in state.counted_in_run


def test_the_budget_counts_in_the_session_s_own_limits() -> None:
    limits = LimitState(model_tokens=1900)
    state = BudgetState(limits=limits)
    state.spent(60, usd=0.0)
    assert limits.model_tokens == 1960
    assert state.decide([TOKENS]).verdict == "deny"
    with pytest.raises(ValueError, match="tokens are counted, never taken back"):
        state.spent(-5, usd=0.0)


def test_deciding_a_model_request_costs_little() -> None:
    state = BudgetState()
    state.spent(10, usd=0.001)
    policies = [TOKENS, SPEND]
    started = time.perf_counter()
    for _ in range(500):
        state.decide(policies)
    each = (time.perf_counter() - started) / 500
    # About 5 µs on a laptop; the bound is loose for a slow machine.
    assert each < 0.0005, f"{each * 1e6:.0f} µs to decide a model request"
