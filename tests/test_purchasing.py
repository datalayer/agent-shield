# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The ``purchasing`` rule: a budget per period, the suppliers, or both; its ledger; one purchase decided."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agent_shield.policy import (
    BOUGHT,
    HELD,
    HOLD_SECONDS,
    PurchasingPolicy,
    PurchasingRefused,
    decide_purchase,
    ledger_reserved,
    ledger_settled,
    ledger_totals,
    parse_amount,
    period_bounds,
    purchase_refusal,
    purchasing_rule,
    subject_of,
    supplier_refusal,
)

BUDGET = {"amount": 30000, "currency": "EUR", "period": "month", "counted": "person"}


class TestTheRuleAsStored:
    def test_a_budget_and_suppliers_with_the_defaults(self) -> None:
        rule = purchasing_rule({"budget": BUDGET, "suppliers": {"allowed": "listed", "domains": ["Supplies.Example"]}})
        assert rule == {
            "budget": BUDGET,
            "suppliers": {"allowed": "listed", "domains": ["supplies.example"]},
            "within_budget": "ask",
            "over_budget": "refuse",
        }

    def test_a_budget_only_rule(self) -> None:
        rule = purchasing_rule({"budget": BUDGET, "within_budget": "allow", "over_budget": "ask_owner"})
        assert rule == {"budget": BUDGET, "within_budget": "allow", "over_budget": "ask_owner"}
        assert supplier_refusal(rule, "anything.example") == ""

    def test_a_suppliers_only_rule_says_nothing_of_a_budget(self) -> None:
        rule = purchasing_rule({"suppliers": {"allowed": "listed", "domains": ["a.example"]}})
        assert rule == {"suppliers": {"allowed": "listed", "domains": ["a.example"]}}
        with pytest.raises(PurchasingRefused, match="set 'budget' too"):
            purchasing_rule({"suppliers": {"allowed": "any"}, "within_budget": "allow"})
        with pytest.raises(PurchasingRefused, match="set 'budget' too"):
            purchasing_rule({"suppliers": {"allowed": "any"}, "over_budget": "refuse"})

    def test_any_one_or_several_suppliers(self) -> None:
        anyone = purchasing_rule({"suppliers": {"allowed": "any"}})
        assert supplier_refusal(anyone, "whoever.example") == ""
        assert supplier_refusal(None, "whoever.example") == ""
        one = purchasing_rule({"suppliers": {"allowed": "listed", "domains": ["a.example"]}})
        assert supplier_refusal(one, "a.example") == ""
        assert "b.example is not one of the suppliers" in supplier_refusal(one, "https://b.example/x")
        # A subdomain of a listed supplier is another supplier.
        assert supplier_refusal(one, "shop.a.example")
        several = purchasing_rule(
            {"suppliers": {"allowed": "listed", "domains": ["a.example", "b.example", "a.example"]}}
        )
        assert several["suppliers"]["domains"] == ["a.example", "b.example"]
        assert supplier_refusal(several, "B.example") == ""
        assert supplier_refusal(several, "c.example")

    @pytest.mark.parametrize(
        ("value", "said"),
        [
            ({}, "a budget, suppliers, or both"),
            ([], "must be an object"),
            ({"budget": BUDGET, "limit": 3}, "has no limit"),
            ({"budget": {**BUDGET, "amount": 0}}, "at least 1"),
            ({"budget": {**BUDGET, "amount": 12.5}}, "whole number"),
            ({"budget": {**BUDGET, "amount": True}}, "whole number"),
            ({"budget": {**BUDGET, "currency": "eur"}}, "three capital letters"),
            ({"budget": {**BUDGET, "period": "year"}}, "day, week, month"),
            ({"budget": {**BUDGET, "counted": "team"}}, "person, organization"),
            ({"budget": {"amount": 1, "currency": "EUR"}}, "needs period, counted"),
            ({"budget": {**BUDGET, "extra": 1}}, "has no extra"),
            ({"budget": BUDGET, "within_budget": "maybe"}, "ask, allow"),
            ({"budget": BUDGET, "over_budget": "allow"}, "refuse, ask_owner"),
            ({"suppliers": {"allowed": "listed"}}, "list of domains"),
            ({"suppliers": {"allowed": "listed", "domains": []}}, "at least one domain"),
            ({"suppliers": {"allowed": "listed", "domains": ["not a domain"]}}, "not a domain"),
            ({"suppliers": {"allowed": "any", "domains": ["a.example"]}}, "leave out 'domains'"),
            ({"suppliers": {"allowed": "some"}}, "any, listed"),
            ({"suppliers": ["a.example"]}, "must be an object"),
        ],
    )
    def test_a_wrong_rule_is_refused_in_a_sentence(self, value, said) -> None:
        with pytest.raises(PurchasingRefused, match=said):
            purchasing_rule(value)


class TestPeriods:
    def test_utc_calendar_periods_the_week_from_monday(self) -> None:
        at = datetime(2026, 12, 19, 15, 30, tzinfo=timezone.utc)  # a Saturday
        utc = timezone.utc
        assert period_bounds("day", at) == (datetime(2026, 12, 19, tzinfo=utc), datetime(2026, 12, 20, tzinfo=utc))
        assert period_bounds("week", at) == (datetime(2026, 12, 14, tzinfo=utc), datetime(2026, 12, 21, tzinfo=utc))
        assert period_bounds("month", at) == (datetime(2026, 12, 1, tzinfo=utc), datetime(2027, 1, 1, tzinfo=utc))
        with pytest.raises(ValueError):
            period_bounds("year", at)

    def test_whose_spending_is_summed(self) -> None:
        assert subject_of({"budget": BUDGET}, "org-1", "u-1") == "u-1"
        assert subject_of({"budget": {**BUDGET, "counted": "organization"}}, "org-1", "u-1") == "org-1"


class TestTheLedger:
    def test_a_hold_is_taken_once_and_refused_over_the_budget(self) -> None:
        ok, entries = ledger_reserved({}, "p1", 2000, budget=3000, now=100.0)
        assert ok and entries["p1"]["state"] == HELD
        again, entries = ledger_reserved(entries, "p1", 2000, budget=3000, now=101.0)
        assert again and ledger_totals(entries, 101.0) == (0, 2000)
        over, entries = ledger_reserved(entries, "p2", 1500, budget=3000, now=102.0)
        assert not over and "p2" not in entries
        forced, entries = ledger_reserved(entries, "p2", 1500, budget=3000, now=103.0, over_budget_allowed=True)
        assert forced and ledger_totals(entries, 103.0) == (0, 3500)

    def test_a_decline_releases_a_purchase_counts_and_a_lapsed_hold_drops(self) -> None:
        _, entries = ledger_reserved({}, "p1", 1000, budget=3000, now=0.0)
        _, entries = ledger_reserved(entries, "p2", 1000, budget=3000, now=0.0)
        entries = ledger_settled(entries, "p1", 1000, bought=False, now=1.0)
        assert "p1" not in entries
        entries = ledger_settled(entries, "p2", 1000, bought=True, now=2.0)
        assert entries["p2"]["state"] == BOUGHT and ledger_totals(entries, 2.0) == (1000, 0)
        # Counted twice, a purchase is still one.
        assert ledger_totals(ledger_settled(entries, "p2", 1000, bought=True, now=2.5), 2.5) == (1000, 0)
        # A bought purchase is never released by a later decline of the same key.
        assert ledger_settled(entries, "p2", 1000, bought=False, now=3.0)["p2"]["state"] == BOUGHT
        _, entries = ledger_reserved(entries, "p3", 2000, budget=3000, now=10.0)
        assert ledger_totals(entries, 10.0 + HOLD_SECONDS) == (1000, 0)
        ok, _ = ledger_reserved(entries, "p4", 2000, budget=3000, now=10.0 + HOLD_SECONDS)
        assert ok

    @pytest.mark.parametrize("key", ["toString", "constructor", "__proto__", "hasOwnProperty"])
    def test_any_key_is_held_and_counted_as_another(self, key: str) -> None:
        ok, entries = ledger_reserved({}, key, 100, budget=1, now=0.0)
        assert not ok and list(entries) == []
        ok, entries = ledger_reserved({}, key, 100, budget=100, now=0.0)
        assert ok and ledger_totals(entries, 0.0) == (0, 100)
        assert ledger_settled(entries, key, 100, bought=False, now=1.0) == {}
        bought = ledger_settled(entries, key, 100, bought=True, now=1.0)
        assert list(bought) == [key] and ledger_totals(bought, 1.0) == (100, 0)
        assert not ledger_reserved(bought, "p2", 1, budget=100, now=2.0)[0]

    @pytest.mark.parametrize("amount", [-500, 12.5, True, "100"])
    def test_an_amount_that_is_not_a_whole_non_negative_number_is_refused(self, amount) -> None:
        # A negative hold would make room in the budget for every other purchase.
        _, entries = ledger_reserved({}, "p1", 3000, budget=3000, now=0.0)
        with pytest.raises(ValueError, match="whole number of minor units"):
            ledger_reserved(entries, "p2", amount, budget=3000, now=0.0)
        with pytest.raises(ValueError, match="whole number of minor units"):
            ledger_settled(entries, "p2", amount, bought=True, now=0.0)


def _policy(organization: str = "org-1", owners: tuple[str, ...] = ("sarah",), **rule) -> PurchasingPolicy:
    return PurchasingPolicy(organization=organization, owners=owners, rule=purchasing_rule(rule))


class TestOnePurchaseDecided:
    def test_no_rule_asks_the_person(self) -> None:
        decision = decide_purchase([], amount=1000, currency="EUR", merchant="a.example", fits={})
        assert decision.outcome == "ask_person" and not decision.refused

    def test_a_supplier_not_listed_is_refused_before_any_budget(self) -> None:
        policy = _policy(budget=BUDGET, suppliers={"allowed": "listed", "domains": ["a.example"]})
        assert purchase_refusal([policy], currency="EUR", merchant="b.example").outcome == "supplier_not_approved"
        decision = decide_purchase([policy], amount=1, currency="EUR", merchant="b.example", fits={"org-1": True})
        assert decision.outcome == "supplier_not_approved" and decision.refused and decision.organization == "org-1"

    def test_a_purchase_in_another_currency_than_the_budget_is_refused(self) -> None:
        decision = decide_purchase(
            [_policy(budget=BUDGET)], amount=1, currency="USD", merchant="a.example", fits={"org-1": True}
        )
        assert decision.outcome == "not_the_budget_currency"
        assert decision.sentence == "Your organization's purchasing budget is in EUR; this purchase is in USD."

    def test_a_budget_not_counted_raises(self) -> None:
        with pytest.raises(ValueError, match="org-1 was not counted"):
            decide_purchase([_policy(budget=BUDGET)], amount=1, currency="EUR", merchant="a.example", fits={})

    def test_within_the_budget_asked_or_allowed(self) -> None:
        asking = _policy(budget=BUDGET)
        allowing = _policy("org-2", budget=BUDGET, within_budget="allow")
        fits = {"org-1": True, "org-2": True}
        assert decide_purchase([asking], amount=1, currency="EUR", merchant="a.example", fits=fits).outcome == (
            "ask_person"
        )
        allowed = decide_purchase([allowing], amount=1, currency="EUR", merchant="a.example", fits=fits)
        assert allowed.outcome == "allow" and allowed.allowed_by == ("org-2",)
        # Two organizations: asked unless both allow.
        both = decide_purchase([asking, allowing], amount=1, currency="EUR", merchant="a.example", fits=fits)
        assert both.outcome == "ask_person"

    def test_a_suppliers_only_rule_does_not_buy_without_asking(self) -> None:
        policy = _policy(suppliers={"allowed": "listed", "domains": ["a.example"]})
        decision = decide_purchase([policy], amount=1, currency="EUR", merchant="a.example", fits={})
        assert decision.outcome == "ask_person"

    def test_over_the_budget_refused_or_asked_of_the_owners(self) -> None:
        refusing = _policy(budget=BUDGET)
        asking_owner = _policy("org-2", owners=("sarah", "omar"), budget=BUDGET, over_budget="ask_owner")
        refused = decide_purchase([refusing], amount=1, currency="EUR", merchant="a.example", fits={"org-1": False})
        assert refused.outcome == "over_the_budget" and refused.over == ("org-1",)
        owner = decide_purchase([asking_owner], amount=1, currency="EUR", merchant="a.example", fits={"org-2": False})
        assert owner.outcome == "ask_owner" and owner.owners == ("omar", "sarah")
        # One organization refusing is a refusal, whatever the other says.
        both = decide_purchase(
            [asking_owner, refusing],
            amount=1,
            currency="EUR",
            merchant="a.example",
            fits={"org-1": False, "org-2": False},
        )
        assert both.outcome == "over_the_budget" and both.organization == "org-1"

    def test_over_a_budget_with_no_owner_to_ask_is_refused(self) -> None:
        orphan = _policy(owners=(), budget=BUDGET, over_budget="ask_owner")
        decision = decide_purchase([orphan], amount=1, currency="EUR", merchant="a.example", fits={"org-1": False})
        assert decision.outcome == "over_the_budget" and "no owner to ask" in decision.sentence

    def test_an_ownerless_budget_is_refused_whatever_owners_another_one_has(self) -> None:
        orphan = _policy("org-1", owners=(), budget=BUDGET, over_budget="ask_owner")
        owned = _policy("org-2", owners=("sarah",), budget=BUDGET, over_budget="ask_owner")
        for policies in ([orphan, owned], [owned, orphan]):
            decision = decide_purchase(
                policies,
                amount=1,
                currency="EUR",
                merchant="a.example",
                fits={"org-1": False, "org-2": False},
            )
            assert decision.outcome == "over_the_budget" and "no owner to ask" in decision.sentence
            assert decision.organization == "org-1" and not decision.owners
        # Within its budget, an organization with no owner has nothing to ask one.
        asked = decide_purchase(
            [orphan, owned],
            amount=1,
            currency="EUR",
            merchant="a.example",
            fits={"org-1": True, "org-2": False},
        )
        assert asked.outcome == "ask_owner" and asked.owners == ("sarah",)

    def test_once_an_owner_approved_going_over_the_person_is_asked_or_it_is_allowed(self) -> None:
        asking = _policy(budget=BUDGET, over_budget="ask_owner")
        allowing = _policy(budget=BUDGET, over_budget="ask_owner", within_budget="allow")
        over = {"org-1": False}
        assert (
            decide_purchase(
                [asking], amount=1, currency="EUR", merchant="a.example", fits=over, owner_approved=True
            ).outcome
            == "ask_person"
        )
        assert (
            decide_purchase(
                [allowing], amount=1, currency="EUR", merchant="a.example", fits=over, owner_approved=True
            ).outcome
            == "allow"
        )

    def test_a_negative_amount_is_refused(self) -> None:
        with pytest.raises(ValueError):
            decide_purchase([], amount=-1, currency="EUR", merchant="a.example", fits={})


#: The cases of `src/__tests__/purchasingForm.test.ts`.
AMOUNTS = [
    ("300", "EUR", 30000),
    ("12,50", "EUR", 1250),
    (" 1 200.5 ", "EUR", 120050),
    ("12.505", "EUR", None),
    ("0", "EUR", None),
    ("-1", "EUR", None),
    ("1e3", "EUR", None),
    ("abc", "EUR", None),
    ("\u0663", "EUR", None),
    ("90071992547409.92", "EUR", None),
    ("300", "JPY", 300),
    ("15.5", "JPY", None),
    ("1.234", "KWD", 1234),
    ("1.2345", "KWD", None),
    ("7", "ISK", 7),
    ("0.1234", "CLF", 1234),
    ("12.5", "HUF", 1250),
    ("3", "XYZ", 300),
]


@pytest.mark.parametrize(("typed", "currency", "minor"), AMOUNTS)
def test_an_amount_is_read_in_its_currencys_minor_units(typed: str, currency: str, minor: int | None) -> None:
    assert parse_amount(typed, currency) == minor
