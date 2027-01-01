# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A session's model budget: what its model requests spent, and whether the next one may go on.

The limits are the policy documents' — ``limits.model_tokens`` (the budget,
in tokens) and ``limits.spend`` (credits, 100 a USD) — and
:func:`agent_shield.policy.decide_budget` decides each request against
them, every document read alone and the strictest answer standing. A
:class:`BudgetState` is what a host keeps per session around it:

- **before a model request**, :meth:`BudgetState.decide`: what the last
  request cost is taken as what this one will. Within every limit it goes
  on; past a soft threshold the person is asked until they said yes
  (:meth:`said_yes` says they did); past a hard one it is refused in a
  sentence that says what would let it go on;
- **after the response**, :meth:`BudgetState.spent`: its tokens, and its
  price in USD when the host knows one. A model whose price is unknown
  cannot be held to a spend limit, and the next request under one is
  refused rather than spent unmeasured;
- **when a run ends**, :meth:`BudgetState.reconcile`: a run that ended
  before a response was whole — a stream left early, a cancelled turn — has
  what the run itself counted added, once, so what a session spent never
  stays below what its runs are known to have spent.

Nothing here asks a model, a price list or a network: the host gives the
tokens and the price, and the decision reads what is held in memory.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field

from agent_shield.policy.decide import Context, LimitState, decide_budget
from agent_shield.policy.model import SCOPES_STRICTEST_FIRST, Decision, Policy

#: One credit is one hundredth of a USD.
CREDITS_PER_USD = 100

#: What a model request is called in the approvals it raises.
MODEL_REQUEST = "model_request"

#: How many runs a session remembers the count of, for the reconciliation.
RUNS_REMEMBERED = 256


@dataclass
class BudgetState:
    """What one session's model requests spent, and what the last one cost."""

    limits: LimitState = field(default_factory=LimitState)
    """The session's counters: a host that decides tool calls with the same session gives its own."""
    last_tokens: int = 0
    last_credits: int = 0
    #: USD not yet counted as a whole credit.
    usd_pending: float = 0.0
    #: The model whose price is unknown, when one was met; "" otherwise.
    unpriced: str = ""
    #: What each run of the session counted so far, by run id, the latest ``RUNS_REMEMBERED``.
    counted_in_run: dict[str, int] = field(default_factory=dict)

    # -- before a model request ----------------------------------------------------------

    def decide(self, policies: Sequence[Policy], *, session: str | None = None) -> Decision:
        """Whether the next model request may go on: allow, ask (a soft threshold no yes was given to) or deny."""
        if self.unpriced:
            held = [policy for policy in policies if policy.limits.spend is not None]
            if held:
                strictest = min(held, key=lambda policy: SCOPES_STRICTEST_FIRST.index(policy.scope))
                return Decision(
                    verdict="deny",
                    decided_by="limit",
                    scope=strictest.scope,
                    rule="spend",
                    sentence=(
                        f"a model request: refused — the price of {self.unpriced} is unknown, so the spend "
                        f"limit cannot be held, in the {strictest.scope} policy; a priced model, or a policy "
                        "without a spend limit, would let it go on"
                    ),
                )
        context = Context(workspace="", session_id=session or None, state=self.limits)
        return decide_budget(context, policies, tokens=self.last_tokens, cost=self.last_credits)

    def said_yes(self, decision: Decision) -> None:
        """The person said yes to a decision that asked: the soft thresholds it names are not asked about again.

        Never called when they were only asked: a request refused, or that
        nobody answered, leaves them to be asked about.
        """
        self.limits.said_yes(decision.soft_limits)

    # -- after a response -----------------------------------------------------------------

    def spent(self, tokens: int, *, usd: float | None, model: str = "", run: str = "") -> int:
        """Count a response: its tokens, and its price. Returns the whole credits counted now.

        Parameters
        ----------
        tokens : int
            Input and output tokens of the response.
        usd : float or None
            Its price. ``None``, or what is no price (negative, not a
            number), says the model is unpriced: its tokens are counted
            and the session is marked, so a spend limit refuses the next
            request.
        model : str
            The model's name, for the sentence when it is unpriced.
        run : str
            The run the response belongs to, for :meth:`reconcile`.
        """
        if tokens < 0:
            raise ValueError("tokens are counted, never taken back")
        whole = 0
        if usd is None or not math.isfinite(usd) or usd < 0:
            self.unpriced = model or "the model"
        else:
            self.usd_pending += usd
            # A hair above, so that a sum of prices that is a whole credit counts as one.
            whole = int(self.usd_pending * CREDITS_PER_USD + 1e-9)
            if whole:
                self.usd_pending = max(0.0, self.usd_pending - whole / CREDITS_PER_USD)
        self._count(tokens, whole, run)
        return whole

    def _count(self, tokens: int, cost: int, run: str) -> None:
        self.limits.spent(tokens=tokens, cost=cost)
        self.last_tokens = tokens
        self.last_credits = cost
        if run:
            self._remember(run, self.counted_in_run.pop(run, 0) + tokens)

    def _remember(self, run: str, tokens: int) -> None:
        runs = self.counted_in_run
        runs.pop(run, None)
        runs[run] = tokens
        while len(runs) > RUNS_REMEMBERED:
            del runs[next(iter(runs))]

    # -- when a run ends ------------------------------------------------------------------

    def reconcile(self, run: str, known_tokens: int) -> int:
        """Count what a run spent that no whole response was counted for. Returns the tokens added.

        A run whose end is told twice is reconciled once. A partial
        response has no price to read: only tokens are added.
        """
        counted = self.counted_in_run.get(run, 0) if run else 0
        missing = known_tokens - counted
        if missing <= 0:
            return 0
        if run:
            self._remember(run, known_tokens)
        self._count(missing, 0, "")
        return missing

    def totals(self) -> dict[str, int]:
        """What the session spent so far: tokens and credits."""
        return {"model_tokens": self.limits.model_tokens, "spend": self.limits.spend}


__all__ = ["CREDITS_PER_USD", "MODEL_REQUEST", "RUNS_REMEMBERED", "BudgetState"]
