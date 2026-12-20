# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What an organization lets its members' agents buy.

An organization's owners write one rule, ``purchasing``: a budget per
period, the suppliers its agents may buy from, or both.

    {
      "budget": {"amount": 30000, "currency": "EUR", "period": "month", "counted": "person"},
      "suppliers": {"allowed": "listed", "domains": ["supplies.example"]},
      "within_budget": "ask",
      "over_budget": "ask_owner"
    }

- ``budget.amount`` is in the currency's minor units; ``period`` is a UTC
  calendar day, week (from Monday) or month (:func:`period_bounds`);
  ``counted`` says whose spending is summed: each ``person``'s own, or the
  whole ``organization``'s (:func:`subject_of`).
- ``suppliers`` is ``{"allowed": "any"}`` or ``{"allowed": "listed",
  "domains": [...]}``: one domain is one supplier, several a list. Left out,
  it is ``any`` (:func:`supplier_refusal`).
- ``within_budget``: ``ask`` (the person approves the exact purchase) or
  ``allow`` (bought without asking, because the owners said so).
  ``over_budget``: ``refuse``, or ``ask_owner`` (an owner of the
  organization approves going over). Both need a budget.

:func:`purchasing_rule` validates a rule as it is stored, so a page cannot
save one nobody reads. A person in several organizations is held to each
one's rule on its own: every supplier list, every budget.

A budget is counted in a **ledger** per organization, subject, period and
currency: a mapping of purchase key to entry, ``held`` while the purchase
waits for its approval, ``bought`` once made. :func:`ledger_reserved` holds a
purchase's amount when it fits (once per key), :func:`ledger_settled` counts
it as bought or releases its hold, :func:`ledger_totals` sums the ledger; a
held entry older than :data:`HOLD_SECONDS` no longer counts.

:func:`decide_purchase` decides one purchase from the rules, its amount,
currency and merchant, and whether it fits each budget: refused for a
supplier not listed, a currency not the budget's or a budget it would go over;
asked of the owners when over a budget that says so; else asked of the
person, or allowed when every organization says ``allow``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

#: The rule's name, as its messages say it.
PURCHASING_RULE = "purchasing"
PERIODS: tuple[str, ...] = ("day", "week", "month")
#: Whose spending a budget sums.
COUNTED: tuple[str, ...] = ("person", "organization")
WITHIN_BUDGET: tuple[str, ...] = ("ask", "allow")
OVER_BUDGET: tuple[str, ...] = ("refuse", "ask_owner")
ALLOWED_SUPPLIERS: tuple[str, ...] = ("any", "listed")
DEFAULT_WITHIN_BUDGET = "ask"
DEFAULT_OVER_BUDGET = "refuse"
#: How long a purchase waiting for its approval holds its amount in a budget.
HOLD_SECONDS = 24 * 3600
#: The states of a ledger entry.
HELD = "held"
BOUGHT = "bought"

#: What :func:`decide_purchase` comes to.
PurchaseOutcome = Literal[
    "supplier_not_approved", "not_the_budget_currency", "over_the_budget", "ask_owner", "ask_person", "allow"
]
#: The outcomes that refuse the purchase: nothing is asked or bought.
PURCHASE_REFUSALS: tuple[str, ...] = ("supplier_not_approved", "not_the_budget_currency", "over_the_budget")

#: The currencies whose minor unit is not two digits (ISO 4217). `src/purchasing.ts` holds the same.
MINOR_DIGITS: dict[str, int] = {
    **dict.fromkeys(
        "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF".split(),
        0,
    ),
    **dict.fromkeys("BHD IQD JOD KWD LYD OMR TND".split(), 3),
    **dict.fromkeys("CLF UYW".split(), 4),
}
#: The largest amount a page can hold exactly.
_MAX_AMOUNT = 2**53 - 1

_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_KEYS = ("budget", "suppliers", "within_budget", "over_budget")
_BUDGET_KEYS = ("amount", "currency", "period", "counted")


class PurchasingRefused(ValueError):
    """A ``purchasing`` rule that cannot be stored, said in a sentence."""


def _known(value: Any, where: str, keys: tuple[str, ...]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PurchasingRefused(f"'{where}' must be an object")
    unknown = sorted(str(key) for key in value if key not in keys)
    if unknown:
        raise PurchasingRefused(f"'{where}' has no {', '.join(unknown)}; expected some of {', '.join(keys)}")
    return value


def _one_of(value: Any, where: str, allowed: tuple[str, ...]) -> str:
    if value not in allowed:
        raise PurchasingRefused(f"'{where}' must be one of {', '.join(allowed)}, not {value!r}")
    return str(value)


def _budget(value: Any) -> dict[str, Any]:
    budget = _known(value, f"{PURCHASING_RULE}.budget", _BUDGET_KEYS)
    missing = [key for key in _BUDGET_KEYS if key not in budget]
    if missing:
        raise PurchasingRefused(f"'{PURCHASING_RULE}.budget' needs {', '.join(missing)}")
    amount = budget["amount"]
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 1:
        raise PurchasingRefused(
            f"'{PURCHASING_RULE}.budget.amount' must be a whole number of minor units, at least 1 (30000 is 300.00)"
        )
    currency = budget["currency"]
    if not isinstance(currency, str) or not _CURRENCY.fullmatch(currency):
        raise PurchasingRefused(f"'{PURCHASING_RULE}.budget.currency' must be three capital letters such as EUR")
    return {
        "amount": amount,
        "currency": currency,
        "period": _one_of(budget["period"], f"{PURCHASING_RULE}.budget.period", PERIODS),
        "counted": _one_of(budget["counted"], f"{PURCHASING_RULE}.budget.counted", COUNTED),
    }


def _suppliers(value: Any) -> dict[str, Any]:
    suppliers = _known(value, f"{PURCHASING_RULE}.suppliers", ("allowed", "domains"))
    allowed = _one_of(suppliers.get("allowed"), f"{PURCHASING_RULE}.suppliers.allowed", ALLOWED_SUPPLIERS)
    if allowed == "any":
        if "domains" in suppliers:
            raise PurchasingRefused(
                f"'{PURCHASING_RULE}.suppliers' allows any supplier and names none: leave out 'domains'"
            )
        return {"allowed": "any"}
    domains = suppliers.get("domains")
    if not isinstance(domains, (list, tuple)) or not all(isinstance(item, str) for item in domains):
        raise PurchasingRefused(f"'{PURCHASING_RULE}.suppliers.domains' must be a list of domains")
    cleaned = list(dict.fromkeys(item.strip().lower() for item in domains))
    if not cleaned:
        raise PurchasingRefused(f"'{PURCHASING_RULE}.suppliers' lists its suppliers: name at least one domain")
    wrong = [item for item in cleaned if not _DOMAIN.fullmatch(item)]
    if wrong:
        raise PurchasingRefused(
            f"'{PURCHASING_RULE}.suppliers.domains' names {wrong[0]!r}, which is not a domain such as example.com"
        )
    return {"allowed": "listed", "domains": cleaned}


def purchasing_rule(value: Any) -> dict[str, Any]:
    """The rule as it is stored, its defaults filled in, or :class:`PurchasingRefused` naming what is wrong."""
    rule_in = _known(value, PURCHASING_RULE, _KEYS)
    if "budget" not in rule_in and "suppliers" not in rule_in:
        raise PurchasingRefused(f"'{PURCHASING_RULE}' names a budget, suppliers, or both")
    rule: dict[str, Any] = {}
    if "budget" in rule_in:
        rule["budget"] = _budget(rule_in["budget"])
    if "suppliers" in rule_in:
        rule["suppliers"] = _suppliers(rule_in["suppliers"])
    for key, allowed, default in (
        ("within_budget", WITHIN_BUDGET, DEFAULT_WITHIN_BUDGET),
        ("over_budget", OVER_BUDGET, DEFAULT_OVER_BUDGET),
    ):
        if key in rule_in:
            if "budget" not in rule:
                raise PurchasingRefused(
                    f"'{PURCHASING_RULE}.{key}' says what happens against a budget: set 'budget' too"
                )
            rule[key] = _one_of(rule_in[key], f"{PURCHASING_RULE}.{key}", allowed)
        elif "budget" in rule:
            rule[key] = default
    return rule


def minor_digits(currency: str) -> int:
    """How many digits the currency's minor unit has (ISO 4217): 2 for EUR, 0 for JPY, 3 for KWD."""
    return MINOR_DIGITS.get(currency, 2)


def parse_amount(text: str, currency: str) -> int | None:
    """An amount typed in major units, in minor units; ``None`` when it is not a positive amount.

    More digits than the currency has are refused, never rounded: ``15.5`` is no amount in JPY.
    """
    typed = re.sub(r"\s", "", text).replace(",", ".", 1)
    digits = minor_digits(currency)
    if not re.fullmatch(r"[0-9]+" + (rf"(\.[0-9]{{1,{digits}}})?" if digits else ""), typed):
        return None
    whole, _, fraction = typed.partition(".")
    minor = int(whole + fraction.ljust(digits, "0"))
    return minor if 0 < minor <= _MAX_AMOUNT else None


def _host(domain: str) -> str:
    return str(domain or "").strip().lower().removeprefix("https://").split("/", 1)[0]


def supplier_refusal(rule: Mapping[str, Any] | None, domain: str) -> str:
    """Why this rule does not let an agent buy from ``domain``, in one sentence; ``""`` when it may.

    A listed supplier is its exact domain: a subdomain of it is another supplier.
    """
    suppliers = (rule or {}).get("suppliers") or {"allowed": "any"}
    if suppliers.get("allowed") == "any":
        return ""
    host = _host(domain)
    if host in (suppliers.get("domains") or ()):
        return ""
    return f"{host} is not one of the suppliers your organization lets its agents buy from."


def period_bounds(period: str, now: datetime) -> tuple[datetime, datetime]:
    """The UTC calendar period ``now`` falls in: its first instant, and the first of the next."""
    if period not in PERIODS:
        raise ValueError(f"unknown period: {period!r}")
    now = now.astimezone(timezone.utc)
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "day":
        return day, day + timedelta(days=1)
    if period == "week":
        start = day - timedelta(days=day.weekday())
        return start, start + timedelta(days=7)
    start = day.replace(day=1)
    following = (
        start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)
    )
    return start, following


def subject_of(rule: Mapping[str, Any], organization_uid: str, person_uid: str) -> str:
    """Whose spending this purchase is summed with: the person's, or the organization's."""
    return person_uid if rule["budget"]["counted"] == "person" else organization_uid


# --- the ledger of one budget over one period -------------------------------


def _amount(amount: Any) -> int:
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise ValueError(f"a purchase's amount is a whole number of minor units, at least 0, not {amount!r}")
    return amount


def _live(entry: Mapping[str, Any], now: float) -> bool:
    return entry.get("state") == BOUGHT or float(entry.get("at") or 0) + HOLD_SECONDS > now


def ledger_totals(entries: Mapping[str, Mapping[str, Any]], now: float) -> tuple[int, int]:
    """What was bought, and what waiting purchases hold, in minor units."""
    spent = sum(int(entry["amount"]) for entry in entries.values() if entry.get("state") == BOUGHT)
    held = sum(int(entry["amount"]) for entry in entries.values() if entry.get("state") == HELD and _live(entry, now))
    return spent, held


def ledger_reserved(
    entries: Mapping[str, Mapping[str, Any]],
    key: str,
    amount: int,
    *,
    budget: int,
    now: float,
    over_budget_allowed: bool = False,
) -> tuple[bool, dict[str, dict[str, Any]]]:
    """Hold ``amount`` for the purchase ``key``: whether it fits, and the entries after.

    Idempotent: a purchase already held or bought is not held again. A held
    entry past :data:`HOLD_SECONDS` is dropped. ``over_budget_allowed`` holds
    it whatever the budget says (an owner approved going over).
    """
    amount = _amount(amount)
    live = {name: dict(entry) for name, entry in entries.items() if _live(entry, now)}
    if key in live:
        return True, live
    spent, held = ledger_totals(live, now)
    if not over_budget_allowed and spent + held + amount > budget:
        return False, live
    live[key] = {"amount": amount, "state": HELD, "at": float(now)}
    return True, live


def ledger_settled(
    entries: Mapping[str, Mapping[str, Any]], key: str, amount: int, *, bought: bool, now: float
) -> dict[str, dict[str, Any]]:
    """The entries once the purchase ``key`` was made (counted as bought) or not (its hold released).

    A purchase made after its hold lapsed is counted all the same: it was
    bought. Counted twice, it is still one purchase.
    """
    amount = _amount(amount)
    live = {name: dict(entry) for name, entry in entries.items() if _live(entry, now)}
    if bought:
        live[key] = {"amount": amount, "state": BOUGHT, "at": float(now)}
    elif live.get(key, {}).get("state") == HELD:
        del live[key]
    return live


# --- one purchase, decided ----------------------------------------------------


@dataclass(frozen=True)
class PurchasingPolicy:
    """One organization's ``purchasing`` rule, as a purchase is held to it."""

    organization: str
    #: Who is asked when a purchase goes over a budget that says ``ask_owner``.
    owners: tuple[str, ...]
    #: The rule as :func:`purchasing_rule` gives it.
    rule: Mapping[str, Any]


@dataclass(frozen=True)
class PurchaseDecision:
    """What one purchase comes to, and whose rule said so."""

    outcome: PurchaseOutcome
    sentence: str
    #: The organization whose rule refused it, or the first one over its budget.
    organization: str = ""
    #: The organizations over their budget.
    over: tuple[str, ...] = ()
    #: Who decides going over (``ask_owner``).
    owners: tuple[str, ...] = ()
    #: The organizations whose rule let it be bought without asking (``allow``).
    allowed_by: tuple[str, ...] = ()

    @property
    def refused(self) -> bool:
        return self.outcome in PURCHASE_REFUSALS


def purchase_refusal(policies: Sequence[PurchasingPolicy], *, currency: str, merchant: str) -> PurchaseDecision | None:
    """The refusal that needs no budget counted: a supplier not listed, a currency not the budget's.

    ``None`` when every rule lets the purchase be counted against its budget.
    """
    for policy in policies:
        refusal = supplier_refusal(policy.rule, merchant)
        if refusal:
            return PurchaseDecision("supplier_not_approved", refusal, organization=policy.organization)
    for policy in policies:
        budget = policy.rule.get("budget")
        if budget and budget["currency"] != currency:
            return PurchaseDecision(
                "not_the_budget_currency",
                f"Your organization's purchasing budget is in {budget['currency']}; this purchase is in {currency}.",
                organization=policy.organization,
            )
    return None


def decide_purchase(
    policies: Sequence[PurchasingPolicy],
    *,
    amount: int,
    currency: str,
    merchant: str,
    fits: Mapping[str, bool],
    owner_approved: bool = False,
) -> PurchaseDecision:
    """Decide one purchase against the rules of the buyer's organizations.

    ``fits`` says, for each organization with a budget, whether the purchase's
    hold fit its ledger (:func:`ledger_reserved`); an organization with a
    budget missing from it raises :class:`ValueError`. ``owner_approved``: an
    owner already approved going over.

    In order: a supplier any rule does not list, then a currency not a
    budget's, are refused; over a budget, refused when its rule says
    ``refuse`` or its organization has no owner to ask, else asked of the
    owners; within every budget (or once an owner approved), allowed when
    every rule says ``allow`` and asked of the person otherwise.
    """
    _amount(amount)
    refused = purchase_refusal(policies, currency=currency, merchant=merchant)
    if refused is not None:
        return refused
    budgeted = [policy for policy in policies if policy.rule.get("budget")]
    missing = [policy.organization for policy in budgeted if policy.organization not in fits]
    if missing:
        raise ValueError(f"the budget of {', '.join(missing)} was not counted for this purchase")
    over = [policy for policy in budgeted if not fits[policy.organization]]
    if over and not owner_approved:
        refusing = [policy for policy in over if policy.rule["over_budget"] == "refuse"]
        # Each budget is its own organization's: another one's owners cannot answer for it.
        ownerless = [policy for policy in over if not policy.owners]
        orgs = tuple(policy.organization for policy in over)
        if refusing or ownerless:
            return PurchaseDecision(
                "over_the_budget",
                "This purchase is over your organization's purchasing budget for the period"
                + ("" if refusing else ", and it has no owner to ask")
                + ".",
                organization=(refusing or ownerless)[0].organization,
                over=orgs,
            )
        return PurchaseDecision(
            "ask_owner",
            "This purchase is over the organization's purchasing budget for the period: "
            "an owner decides whether the agent buys it.",
            organization=over[0].organization,
            over=orgs,
            owners=tuple(sorted({owner for policy in over for owner in policy.owners})),
        )
    if policies and all(policy.rule.get("within_budget") == "allow" for policy in policies):
        return PurchaseDecision(
            "allow",
            "Within the purchasing budget, and the organization lets its agents buy without asking.",
            allowed_by=tuple(policy.organization for policy in policies),
        )
    return PurchaseDecision("ask_person", "The person approves this exact purchase.")


__all__ = [
    "ALLOWED_SUPPLIERS",
    "BOUGHT",
    "COUNTED",
    "DEFAULT_OVER_BUDGET",
    "DEFAULT_WITHIN_BUDGET",
    "HELD",
    "HOLD_SECONDS",
    "MINOR_DIGITS",
    "OVER_BUDGET",
    "PERIODS",
    "PURCHASE_REFUSALS",
    "PURCHASING_RULE",
    "WITHIN_BUDGET",
    "PurchaseDecision",
    "PurchaseOutcome",
    "PurchasingPolicy",
    "PurchasingRefused",
    "decide_purchase",
    "ledger_reserved",
    "ledger_settled",
    "ledger_totals",
    "minor_digits",
    "parse_amount",
    "period_bounds",
    "purchase_refusal",
    "purchasing_rule",
    "subject_of",
    "supplier_refusal",
]
