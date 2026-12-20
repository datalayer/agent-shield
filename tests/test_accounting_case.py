# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The accounting case, end to end through the public API.

One always-on Accounting Agent serves a small business. Sarah owns the
organization; Leo is in its team *Collaborators*. The agent reaches the
books through three tools: reading an invoice, drafting a journal entry,
posting one. Who may call which is said per person, per tool, at the
organization's, the team's and the person's layer; what the agent may buy is
the organization's purchasing rule.
"""

from __future__ import annotations

from datetime import datetime, timezone

from agent_shield.policy import (
    PurchasingPolicy,
    decide_purchase,
    edited_rules,
    ledger_reserved,
    ledger_settled,
    ledger_totals,
    period_bounds,
    purchasing_rule,
    subject_of,
    tool_layers,
    tool_verdict,
)

ORG, TEAM, SARAH, LEO = "org-books", "team-collaborators", "sarah", "leo"
READ = "odoo_accounting_get_invoice"
DRAFT = "odoo_accounting_create_draft_journal_entry"
POST = "odoo_accounting_post_journal_entry"


class Books:
    """The layers as the organization's owner leaves them before any grant."""

    def __init__(self) -> None:
        self.rules: dict[tuple[str, str], dict] = {
            ("organization", ORG): {},
            ("team", TEAM): {"approvalPolicy": {READ: "allow"}, "toolDenylist": [DRAFT, POST]},
            ("personal", SARAH): {},
            ("personal", LEO): {},
        }

    def decide(self, person: str, tool: str, *, team: str = ""):
        layers = tool_layers(person, organization_uid=ORG, team_uid=team)
        return tool_verdict(tool, [(name, uid, self.rules.get((name, uid), {})) for name, uid in layers])

    def set(self, layer: str, subject: str, tool: str, decision: str) -> None:
        self.rules[(layer, subject)] = edited_rules(self.rules[(layer, subject)], tool, decision)


def test_before_the_grant_leo_reads_and_neither_drafts_nor_posts_sarah_has_everything() -> None:
    books = Books()
    assert books.decide(LEO, READ, team=TEAM).decision == "allow"
    drafted = books.decide(LEO, DRAFT, team=TEAM)
    assert (drafted.decision, drafted.layer, drafted.rule) == ("deny", "team", "toolDenylist")
    assert books.decide(LEO, POST, team=TEAM).decision == "deny"
    for tool in (READ, DRAFT, POST):
        assert books.decide(SARAH, tool).decision == "allow"


def test_sarah_turns_drafting_on_ask_for_the_collaborators_leos_draft_is_held_posting_stays_off() -> None:
    books = Books()
    books.set("team", TEAM, DRAFT, "ask")
    drafted = books.decide(LEO, DRAFT, team=TEAM)
    assert (drafted.decision, drafted.layer, drafted.subject) == ("ask", "team", TEAM)
    assert books.decide(LEO, POST, team=TEAM).decision == "deny"
    assert books.decide(LEO, READ, team=TEAM).decision == "allow"
    assert books.decide(SARAH, DRAFT).decision == "allow"


def test_posting_is_off_for_leo_whatever_the_team_says_when_the_organization_refuses_it() -> None:
    books = Books()
    books.set("organization", ORG, POST, "deny")
    books.set("team", TEAM, POST, "allow")
    posted = books.decide(LEO, POST, team=TEAM)
    assert (posted.decision, posted.layer) == ("deny", "organization")
    # The organization's refusal holds its owner too.
    assert books.decide(SARAH, POST).decision == "deny"


def test_a_refusal_on_the_persons_own_layer_wins_over_the_teams_allow() -> None:
    books = Books()
    books.set("team", TEAM, DRAFT, "allow")
    books.set("personal", LEO, DRAFT, "deny")
    drafted = books.decide(LEO, DRAFT, team=TEAM)
    assert (drafted.decision, drafted.layer, drafted.subject) == ("deny", "personal", LEO)


def test_the_accounting_agents_own_layer_never_posts_even_for_sarah_and_cannot_reopen_what_the_team_denies() -> None:
    agent = "agent-accounting"
    books = Books()
    books.rules[("agent", agent)] = {"approvalPolicy": {READ: "allow", DRAFT: "allow"}, "toolDenylist": [POST]}

    def through_the_agent(person: str, tool: str, *, team: str = ""):
        layers = tool_layers(person, organization_uid=ORG, team_uid=team, agent_uid=agent)
        return tool_verdict(tool, [(name, uid, books.rules.get((name, uid), {})) for name, uid in layers])

    posted = through_the_agent(SARAH, POST)
    assert (posted.decision, posted.layer, posted.subject) == ("deny", "agent", agent)
    assert books.decide(SARAH, POST).decision == "allow"  # Sarah posts herself; the agent never does.
    # The agent allows drafting; the team denies it to Leo, and the strictest word wins.
    drafted = through_the_agent(LEO, DRAFT, team=TEAM)
    assert (drafted.decision, drafted.layer, drafted.subject) == ("deny", "team", TEAM)
    assert through_the_agent(LEO, READ, team=TEAM).decision == "allow"


def test_a_tool_nobody_decided_falls_to_its_default() -> None:
    books = Books()
    said = books.decide(LEO, "odoo_accounting_list_journals", team=TEAM)
    assert (said.decision, said.layer, said.rule) == ("allow", "platform", "default")
    layers = [(n, u, books.rules.get((n, u), {})) for n, u in tool_layers(LEO, organization_uid=ORG, team_uid=TEAM)]
    assert tool_verdict("odoo_accounting_list_journals", layers, default="ask").decision == "ask"


# --- the purchasing policy --------------------------------------------------

MONTH = {"amount": 30000, "currency": "EUR", "period": "month", "counted": "person"}
NOW = datetime(2026, 12, 19, 10, tzinfo=timezone.utc)


def _org(**rule) -> PurchasingPolicy:
    return PurchasingPolicy(organization=ORG, owners=(SARAH,), rule=purchasing_rule(rule))


class Ledgers:
    """The budget's ledgers, one per subject and period, as an MCP gateway's store keeps them."""

    def __init__(self, policy: PurchasingPolicy) -> None:
        self.policy = policy
        self.entries: dict[tuple[str, float], dict] = {}

    def _id(self, person: str, at: datetime) -> tuple[str, float]:
        start, _ = period_bounds(self.policy.rule["budget"]["period"], at)
        return subject_of(self.policy.rule, ORG, person), start.timestamp()

    def buy(
        self,
        person: str,
        key: str,
        amount: int,
        *,
        merchant: str = "supplies.example",
        at: datetime = NOW,
        owner_approved: bool = False,
    ):
        """What one purchase comes to; held, then settled the way a gateway does."""
        ledger = self._id(person, at)
        fits, entries = ledger_reserved(
            self.entries.get(ledger, {}),
            key,
            amount,
            budget=self.policy.rule["budget"]["amount"],
            now=at.timestamp(),
            over_budget_allowed=owner_approved,
        )
        self.entries[ledger] = entries
        decision = decide_purchase(
            [self.policy],
            amount=amount,
            currency="EUR",
            merchant=merchant,
            fits={ORG: fits},
            owner_approved=owner_approved,
        )
        if decision.outcome == "allow":
            self.entries[ledger] = ledger_settled(entries, key, amount, bought=True, now=at.timestamp())
        elif decision.refused:
            self.entries[ledger] = ledger_settled(entries, key, amount, bought=False, now=at.timestamp())
        return decision

    def totals(self, person: str, at: datetime = NOW) -> tuple[int, int]:
        return ledger_totals(self.entries.get(self._id(person, at), {}), at.timestamp())


def test_within_the_budget_bought_without_asking_or_asked_of_the_person() -> None:
    allowing = Ledgers(_org(budget=MONTH, within_budget="allow"))
    assert allowing.buy(LEO, "paper", 12000).outcome == "allow"
    assert allowing.totals(LEO) == (12000, 0)
    asking = Ledgers(_org(budget=MONTH))
    assert asking.buy(LEO, "paper", 12000).outcome == "ask_person"
    assert asking.totals(LEO) == (0, 12000)


def test_over_the_budget_refused_or_asked_of_the_owner() -> None:
    refusing = Ledgers(_org(budget=MONTH, within_budget="allow"))
    refusing.buy(LEO, "paper", 25000)
    over = refusing.buy(LEO, "toner", 6000)
    assert over.outcome == "over_the_budget"
    assert refusing.totals(LEO) == (25000, 0)
    owners = Ledgers(_org(budget=MONTH, within_budget="allow", over_budget="ask_owner"))
    owners.buy(LEO, "paper", 25000)
    asked = owners.buy(LEO, "toner", 6000)
    assert asked.outcome == "ask_owner" and asked.owners == (SARAH,)
    # Sarah approves going over: bought.
    assert owners.buy(LEO, "toner", 6000, owner_approved=True).outcome == "allow"
    assert owners.totals(LEO) == (31000, 0)


def test_suppliers_any_one_or_a_list() -> None:
    anyone = Ledgers(_org(budget=MONTH, suppliers={"allowed": "any"}))
    assert anyone.buy(LEO, "a", 100, merchant="whoever.example").outcome == "ask_person"
    one = Ledgers(_org(budget=MONTH, suppliers={"allowed": "listed", "domains": ["supplies.example"]}))
    assert one.buy(LEO, "a", 100, merchant="supplies.example").outcome == "ask_person"
    refused = one.buy(LEO, "b", 100, merchant="other.example")
    assert refused.outcome == "supplier_not_approved"
    assert refused.sentence == "other.example is not one of the suppliers your organization lets its agents buy from."
    listed = Ledgers(
        _org(budget=MONTH, suppliers={"allowed": "listed", "domains": ["supplies.example", "paper.example"]})
    )
    assert listed.buy(LEO, "a", 100, merchant="paper.example").outcome == "ask_person"
    assert listed.buy(LEO, "b", 100, merchant="ink.example").outcome == "supplier_not_approved"


def test_a_new_period_starts_a_new_budget() -> None:
    month = Ledgers(_org(budget=MONTH, within_budget="allow"))
    assert month.buy(LEO, "paper", 30000).outcome == "allow"
    assert month.buy(LEO, "toner", 100).outcome == "over_the_budget"
    january = datetime(2027, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
    assert month.buy(LEO, "toner", 100, at=january).outcome == "allow"
    assert month.totals(LEO, january) == (100, 0)


def test_counted_per_person_or_for_the_whole_organization() -> None:
    per_person = Ledgers(_org(budget=MONTH, within_budget="allow"))
    assert per_person.buy(LEO, "a", 30000).outcome == "allow"
    assert per_person.buy(SARAH, "b", 30000).outcome == "allow"
    whole = Ledgers(_org(budget={**MONTH, "counted": "organization"}, within_budget="allow"))
    assert whole.buy(LEO, "a", 20000).outcome == "allow"
    assert whole.buy(SARAH, "b", 20000).outcome == "over_the_budget"
    assert whole.totals(SARAH) == whole.totals(LEO) == (20000, 0)


def test_a_purchase_waiting_holds_its_amount_once_and_a_decline_releases_it() -> None:
    asking = Ledgers(_org(budget=MONTH))
    assert asking.buy(LEO, "paper", 20000).outcome == "ask_person"
    # Called again while it waits: held once, not twice.
    assert asking.buy(LEO, "paper", 20000).outcome == "ask_person"
    assert asking.totals(LEO) == (0, 20000)
    # What it holds leaves no room for another.
    assert asking.buy(LEO, "toner", 15000).outcome == "over_the_budget"
    # Leo declines: the hold is released and the other fits.
    ledger = asking._id(LEO, NOW)
    asking.entries[ledger] = ledger_settled(asking.entries[ledger], "paper", 20000, bought=False, now=NOW.timestamp())
    assert asking.totals(LEO) == (0, 0)
    assert asking.buy(LEO, "toner", 15000).outcome == "ask_person"
