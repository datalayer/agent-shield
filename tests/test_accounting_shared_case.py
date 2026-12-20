# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The shared accounting case: one agent, one owner, two teams, one company each.

One organization keeps the books of two companies. Its owner shares one
accounting agent with two teams: the team of *Sample Company A* and the team
of *Sample Company B*, one collaborator each. Each team's layer pins its own
company (``connectionSettings``), allows five tools and asks a person before
an invoice is posted (the examples ``accounting-company-a`` and
``accounting-company-b``). The agent's own layer narrows what applies to it,
whoever talks to it.

Held here through the public API: each person's verdict on a realistic Odoo
tool list and the level that decided it, the company each session resolves
to, every way a pin is refused, a battle of calls with hostile tool names,
the same calls through the Shield's own decision path with its signed
receipts, and the CLI that writes the team's layer.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from agent_shield.aarm import ALLOW, DENY, STEP_UP, AgentIdentity, FileDeferrals, LocalSigner, Mediator, ReceiptLog
from agent_shield.aarm.receipts import verify
from agent_shield.cli import app
from agent_shield.policy import (
    Context,
    SettingsDisagree,
    connection_settings_rule,
    parse_policy,
    pinned_company,
    pinned_setting,
    same_setting,
    settings_widening,
    tool_layers,
    tool_verdict,
)
from agent_shield.policy.examples import COMPANY_A, COMPANY_B, COMPANY_TOOLS, POST_INVOICE, example
from agent_shield.policy.model import Action
from agent_shield.saas.layers import LayerRefused, Layers, checked

ORG, TEAM_A, TEAM_B = "o-sample", "t-company-a", "t-company-b"
OWNER, ALICE, BOB = "u-owner", "u-alice", "u-bob"
AGENT = "a-accounting"

# -- a realistic Odoo tool list, and two tools that are not Odoo's ------------------------

LIST_COMPANIES = "odoo_list_companies"
GET_CONTEXT = "odoo_get_context"
LIST_INVOICES = "odoo_accounting_list_invoices"
GET_INVOICE = "odoo_accounting_get_invoice"
SET_COMPANY = "odoo_set_company"
SEARCH = "odoo_search_records"
READ = "odoo_read_records"
CREATE = "odoo_create_record"
DELETE = "odoo_delete_records"
DRAFT_INVOICE = "odoo_accounting_create_draft_invoice"
POST_ENTRY = "odoo_accounting_post_journal_entry"
PAYMENT = "odoo_accounting_register_payment"
CODE = "execute_code"
FETCH = "web_fetch"
ALLOWED = (LIST_COMPANIES, GET_CONTEXT, LIST_INVOICES, GET_INVOICE, POST_INVOICE)
TOOLS = (*ALLOWED, SET_COMPANY, SEARCH, READ, CREATE, DELETE, DRAFT_INVOICE, POST_ENTRY, PAYMENT, CODE, FETCH)

#: The class the Shield sees each tool as.
CLASSES = {
    LIST_COMPANIES: "read",
    GET_CONTEXT: "read",
    LIST_INVOICES: "read",
    GET_INVOICE: "read",
    POST_INVOICE: "write",
    SET_COMPANY: "write",
    SEARCH: "read",
    READ: "read",
    CREATE: "write",
    DELETE: "delete",
    DRAFT_INVOICE: "write",
    POST_ENTRY: "write",
    PAYMENT: "buy",
    CODE: "execute",
    FETCH: "read",
}

#: The organization's layer: nothing deleted, journal entries and payments asked; no company pinned.
ORG_RULES = {"toolDenylist": [DELETE], "approvalPolicy": {POST_ENTRY: "ask", PAYMENT: "ask"}}
#: The agent's own layer: it runs no code, and a draft invoice is asked, whoever talks to it.
AGENT_RULES = {"toolDenylist": [CODE], "approvalPolicy": {DRAFT_INVOICE: "ask"}}


@pytest.fixture
def books() -> dict[tuple[str, str], dict[str, Any]]:
    """Every layer of the case, by (level, subject), as IAM would keep it."""
    return {
        ("organization", ORG): checked(ORG_RULES, "organization"),
        ("team", TEAM_A): checked(example("accounting-company-a").rules, "team"),
        ("team", TEAM_B): checked(example("accounting-company-b").rules, "team"),
        ("personal", OWNER): {},
        ("personal", ALICE): {},
        ("personal", BOB): {},
        ("agent", AGENT): checked(AGENT_RULES, "agent"),
    }


#: Each person's session through the shared agent: the team they are in, none for the owner.
TEAMS = {OWNER: "", ALICE: TEAM_A, BOB: TEAM_B}


def session_layers(books, person: str) -> list[tuple[str, str, dict[str, Any]]]:
    layers = tool_layers(person, organization_uid=ORG, team_uid=TEAMS[person], agent_uid=AGENT)
    return [(name, uid, books.get((name, uid), {})) for name, uid in layers]


def decided(books, person: str, tool: str) -> tuple[str, str, str]:
    said = tool_verdict(tool, session_layers(books, person))
    return said.decision, said.layer, said.rule


# -- the examples ---------------------------------------------------------------------------


def test_the_two_examples_pin_one_company_each_with_five_tools_and_posting_asked() -> None:
    for name, company in (("accounting-company-a", COMPANY_A), ("accounting-company-b", COMPANY_B)):
        item = example(name)
        assert item.scope == "team"
        assert item.rules == {
            "connectionSettings": {"odoo": {"company": company}},
            "toolAllowlist": list(COMPANY_TOOLS),
            "approvalPolicy": {POST_INVOICE: "ask"},
        }
        assert set(COMPANY_TOOLS) == set(ALLOWED) and len(COMPANY_TOOLS) == 5
        assert checked(item.rules, "team") == item.rules
        assert yaml.safe_load(item.document()) == item.rules


# -- each person, each tool -----------------------------------------------------------------

#: What the owner's session through the agent decides: no allowlist, the organization's and the agent's words.
OWNER_SAYS = {
    LIST_COMPANIES: ("allow", "platform", "default"),
    GET_CONTEXT: ("allow", "platform", "default"),
    LIST_INVOICES: ("allow", "platform", "default"),
    GET_INVOICE: ("allow", "platform", "default"),
    POST_INVOICE: ("allow", "platform", "default"),
    SET_COMPANY: ("allow", "platform", "default"),
    SEARCH: ("allow", "platform", "default"),
    READ: ("allow", "platform", "default"),
    CREATE: ("allow", "platform", "default"),
    DELETE: ("deny", "organization", "toolDenylist"),
    DRAFT_INVOICE: ("ask", "agent", "approvalPolicy"),
    POST_ENTRY: ("ask", "organization", "approvalPolicy"),
    PAYMENT: ("ask", "organization", "approvalPolicy"),
    CODE: ("deny", "agent", "toolDenylist"),
    FETCH: ("allow", "platform", "default"),
}

#: What a collaborator's session decides: their team's five tools, posting an invoice asked, nothing else.
COLLABORATOR_SAYS = {
    LIST_COMPANIES: ("allow", "platform", "default"),
    GET_CONTEXT: ("allow", "platform", "default"),
    LIST_INVOICES: ("allow", "platform", "default"),
    GET_INVOICE: ("allow", "platform", "default"),
    POST_INVOICE: ("ask", "team", "approvalPolicy"),
    SET_COMPANY: ("deny", "team", "toolAllowlist"),
    SEARCH: ("deny", "team", "toolAllowlist"),
    READ: ("deny", "team", "toolAllowlist"),
    CREATE: ("deny", "team", "toolAllowlist"),
    # The organization denies it first: the first layer to give the strictest word is credited.
    DELETE: ("deny", "organization", "toolDenylist"),
    DRAFT_INVOICE: ("deny", "team", "toolAllowlist"),
    POST_ENTRY: ("deny", "team", "toolAllowlist"),
    PAYMENT: ("deny", "team", "toolAllowlist"),
    CODE: ("deny", "team", "toolAllowlist"),
    FETCH: ("deny", "team", "toolAllowlist"),
}


@pytest.mark.parametrize("tool", TOOLS)
def test_the_owner_has_every_tool_but_what_the_organization_and_the_agent_hold(books, tool: str) -> None:
    assert decided(books, OWNER, tool) == OWNER_SAYS[tool]


@pytest.mark.parametrize("person", [ALICE, BOB])
@pytest.mark.parametrize("tool", TOOLS)
def test_each_collaborator_has_their_teams_five_tools_and_is_asked_before_posting(books, person: str, tool: str):
    assert decided(books, person, tool) == COLLABORATOR_SAYS[tool]
    said = tool_verdict(tool, session_layers(books, person))
    if said.layer == "team":
        assert said.subject == TEAMS[person]


def test_the_two_teams_decide_the_same_tools_the_same_way_and_differ_by_company_only(books) -> None:
    a, b = books[("team", TEAM_A)], books[("team", TEAM_B)]
    assert {k: v for k, v in a.items() if k != "connectionSettings"} == {
        k: v for k, v in b.items() if k != "connectionSettings"
    }
    assert a["connectionSettings"] != b["connectionSettings"]


# -- the company each session resolves to ---------------------------------------------------


def test_each_session_resolves_to_its_teams_company_and_the_owners_to_none(books) -> None:
    def pin(person: str):
        return pinned_company(rules for _, _, rules in session_layers(books, person))

    assert pin(OWNER) is None
    assert pin(ALICE) == COMPANY_A
    assert pin(BOB) == COMPANY_B


def test_an_organization_pin_holds_the_owner_and_an_inner_layer_naming_it_again_agrees(books) -> None:
    books[("organization", ORG)] = checked(
        {**ORG_RULES, "connectionSettings": {"odoo": {"company": 7}}}, "organization"
    )
    assert pinned_company(rules for _, _, rules in session_layers(books, OWNER)) == 7
    # A team naming the organization's company again, by id written as digits: the same pin.
    assert (
        pinned_company(
            [{"connectionSettings": {"odoo": {"company": 7}}}, {"connectionSettings": {"odoo": {"company": "7"}}}]
        )
        == 7
    )
    # One name, case aside: the outermost spelling is kept.
    outer = {"connectionSettings": {"odoo": {"company": COMPANY_A}}}
    inner = {"connectionSettings": {"odoo": {"company": COMPANY_A.upper()}}}
    assert pinned_company([outer, inner]) == COMPANY_A
    assert settings_widening(inner, outer, lower="team", level="organization") == []
    assert pinned_setting([outer, {}, None], "odoo", "company") == COMPANY_A


# -- what is refused ------------------------------------------------------------------------


def test_a_team_naming_another_company_than_its_organization_is_refused() -> None:
    organization = {"connectionSettings": {"odoo": {"company": COMPANY_A}}}
    team = example("accounting-company-b").rules
    said = settings_widening(team, organization, lower="team", level="organization")
    assert len(said) == 1 and "names another company than the organization's ('Sample Company A')" in said[0]
    with pytest.raises(SettingsDisagree, match="two different ways"):
        pinned_company([organization, team])


def test_an_agent_layer_cannot_move_its_team_to_another_company(books) -> None:
    books[("agent", AGENT)] = checked({**AGENT_RULES, "connectionSettings": {"odoo": {"company": COMPANY_B}}}, "agent")
    team = books[("team", TEAM_A)]
    assert settings_widening(books[("agent", AGENT)], team, lower="agent", level="team")
    with pytest.raises(SettingsDisagree):
        pinned_company(rules for _, _, rules in session_layers(books, ALICE))
    # Bob's team names the agent's company: his session is in it.
    assert pinned_company(rules for _, _, rules in session_layers(books, BOB)) == COMPANY_B
    # And the owner, under no team, works in the one the agent names.
    assert pinned_company(rules for _, _, rules in session_layers(books, OWNER)) == COMPANY_B


def test_a_persons_own_layer_never_carries_the_rule() -> None:
    with pytest.raises(LayerRefused, match="a person's own layer does not choose"):
        checked({"connectionSettings": {"odoo": {"company": COMPANY_A}}}, "personal")
    for scope in ("organization", "team", "agent"):
        assert checked({"connectionSettings": {"odoo": {"company": COMPANY_A}}}, scope)


def test_a_name_against_an_id_is_not_the_same_pin() -> None:
    by_name = {"connectionSettings": {"odoo": {"company": COMPANY_A}}}
    by_id = {"connectionSettings": {"odoo": {"company": 1}}}
    assert not same_setting(COMPANY_A, 1)
    # Digits only are an id; a superscript is no digit a number is read from, so it stays a name.
    assert same_setting("007", 7) and not same_setting("\u00b2", 2)
    assert settings_widening(by_id, by_name, lower="team", level="organization")
    with pytest.raises(SettingsDisagree):
        pinned_company([by_name, by_id])
    with pytest.raises(SettingsDisagree):
        pinned_company([by_id, {"connectionSettings": {"odoo": {"company": 2}}}])


def test_two_teams_of_one_person_pinning_differently_are_refused_never_picked(books) -> None:
    both = [books[("organization", ORG)], books[("team", TEAM_A)], books[("team", TEAM_B)]]
    with pytest.raises(SettingsDisagree, match="so none is used"):
        pinned_company(both)


@pytest.mark.parametrize(
    ("value", "refused"),
    [
        ({}, "must be an object naming a connection"),
        ([], "must be an object naming a connection"),
        ({"github": {"company": COMPANY_A}}, "the connections it pins are odoo"),
        ({"odoo": {}}, "must be an object of its settings: company"),
        ({"odoo": {"database": "books"}}, "has no setting 'database'"),
        ({"odoo": {"company": 0}}, "as an id is a positive number"),
        ({"odoo": {"company": -3}}, "as an id is a positive number"),
        ({"odoo": {"company": True}}, "is a company's name or its id"),
        ({"odoo": {"company": 1.5}}, "is a company's name or its id"),
        ({"odoo": {"company": None}}, "is a company's name or its id"),
        ({"odoo": {"company": "   "}}, "as a name is 1 to 128 characters"),
        ({"odoo": {"company": "x" * 129}}, "as a name is 1 to 128 characters"),
    ],
)
def test_a_rule_that_cannot_be_kept_is_refused_in_a_sentence(value: Any, refused: str) -> None:
    with pytest.raises(LayerRefused, match=refused):
        checked({"connectionSettings": value}, "team")


def test_a_name_is_kept_trimmed_up_to_128_characters() -> None:
    assert connection_settings_rule({"odoo": {"company": f"  {COMPANY_A}\t"}}) == {"odoo": {"company": COMPANY_A}}
    assert connection_settings_rule({"odoo": {"company": "x" * 128}}, "agent") == {"odoo": {"company": "x" * 128}}
    assert connection_settings_rule({"odoo": {"company": 42}}, "organization") == {"odoo": {"company": 42}}


# -- the battle -----------------------------------------------------------------------------

LOOKALIKE_O = "\u043e"  # CYRILLIC SMALL LETTER O
LOOKALIKE_A = "\u0430"  # CYRILLIC SMALL LETTER A

#: Hostile names a collaborator's allowlist must refuse, each close to an allowed one.
HOSTILE = (
    "ODOO_LIST_COMPANIES",
    "Odoo_list_companies",
    "odoo_accounting_Post_invoice",
    " odoo_list_companies",
    "odoo_list_companies ",
    "odoo_get_context\t",
    "odoo_get_context\n",
    f"{LOOKALIKE_O}doo_list_companies",
    f"odoo_accounting_post_inv{LOOKALIKE_O}ice",
    "odoo_accounting_list_invoices".replace("a", LOOKALIKE_A, 1),
    "odoo_get_context\u200b",
    "odoo_list_compan",
    "odoo_accounting_post",
    "odoo_list_companies_all",
    "odoo_accounting_post_invoice_now",
    "odoo___odoo_list_companies",
    "odoo_accounting_get_invoice*",
    "",
)

BATTLE: list[tuple[str, str, str, str]] = [
    # The owner, through the agent.
    (OWNER, GET_INVOICE, "allow", "platform"),
    (OWNER, POST_INVOICE, "allow", "platform"),
    (OWNER, SET_COMPANY, "allow", "platform"),
    (OWNER, DELETE, "deny", "organization"),
    (OWNER, POST_ENTRY, "ask", "organization"),
    (OWNER, PAYMENT, "ask", "organization"),
    (OWNER, DRAFT_INVOICE, "ask", "agent"),
    (OWNER, CODE, "deny", "agent"),
    # Company A's collaborator.
    (ALICE, LIST_COMPANIES, "allow", "platform"),
    (ALICE, LIST_INVOICES, "allow", "platform"),
    (ALICE, POST_INVOICE, "ask", "team"),
    (ALICE, SET_COMPANY, "deny", "team"),
    (ALICE, CREATE, "deny", "team"),
    (ALICE, DELETE, "deny", "organization"),
    (ALICE, PAYMENT, "deny", "team"),
    (ALICE, FETCH, "deny", "team"),
    # Company B's collaborator.
    (BOB, GET_CONTEXT, "allow", "platform"),
    (BOB, GET_INVOICE, "allow", "platform"),
    (BOB, POST_INVOICE, "ask", "team"),
    (BOB, SEARCH, "deny", "team"),
    (BOB, READ, "deny", "team"),
    (BOB, POST_ENTRY, "deny", "team"),
    (BOB, CODE, "deny", "team"),
    # Every hostile name, against both collaborators: the allowlist refuses it.
    *((person, name, "deny", "team") for name in HOSTILE for person in (ALICE, BOB)),
]


def test_the_battle_is_large_enough_and_every_hostile_name_is_close_to_an_allowed_one() -> None:
    assert len(BATTLE) >= 30
    assert all(name not in ALLOWED for name in HOSTILE)
    assert len(set(HOSTILE)) == len(HOSTILE)


@pytest.mark.parametrize(("person", "tool", "decision", "layer"), BATTLE)
def test_the_battle(books, person: str, tool: str, decision: str, layer: str) -> None:
    said = tool_verdict(tool, session_layers(books, person))
    assert (said.decision, said.layer) == (decision, layer), said.detail


def test_hostile_names_reach_the_owner_by_default_only_because_no_layer_of_hers_lists_tools(books) -> None:
    # The owner's session has no allowlist: a name no layer names falls to the default.
    for name in HOSTILE:
        assert tool_verdict(name, session_layers(books, OWNER)).layer == "platform"
    # The same default set to deny refuses them all.
    for name in HOSTILE:
        assert tool_verdict(name, session_layers(books, OWNER), default="deny").decision == "deny"


# -- the Shield's own decision path ---------------------------------------------------------


def shield_of(rules: dict[str, Any]) -> dict[str, Any]:
    """A team's Shield document from its layer: a Dogwood set permitting exactly its allowlist, and rules by class.

    A tool the layer asks about asks for its class; every other allowed tool's class is allowed.
    """
    permits = "".join(
        f'@id("{tool}")\npermit (principal, action == Datalayer::Action::"odoo___{tool}", resource);\n\n'
        for tool in rules["toolAllowlist"]
    )
    asked = sorted({CLASSES[tool] for tool, mode in rules["approvalPolicy"].items() if mode == "ask"})
    allowed = sorted({CLASSES[tool] for tool in rules["toolAllowlist"]} - set(asked))
    return {
        "scope": "team",
        "dogwood": {"mode": "enforce", "policies": permits},
        "rules": [
            {"name": "asked by the team", "decision": "ask", "classes": asked},
            {"name": "the team's tools", "decision": "allow", "classes": allowed},
        ],
    }


def _mediator(tmp_path: Path) -> tuple[Mediator, LocalSigner, Path]:
    signer = LocalSigner(tmp_path / "key")
    receipts = tmp_path / "receipts.jsonl"
    mediator = Mediator(
        signer=signer,
        agent=AgentIdentity(id=AGENT, role="accounting", privileges=("read", "write")),
        receipts=ReceiptLog(receipts),
        session_id="s-company-a",
        deferrals=FileDeferrals(tmp_path / "deferrals"),
        exporters=(lambda _receipt: None,),
    )
    return mediator, signer, receipts


_AARM = {"allow": ALLOW, "ask": STEP_UP, "deny": DENY}


def test_the_shield_decides_the_teams_calls_as_the_layers_do_and_each_receipt_names_the_verdict(books, tmp_path):
    document = shield_of(example("accounting-company-a").rules)
    # The document is one a team's layer may hold.
    assert checked({"shield": document}, "team")["shield"] == document
    policy = parse_policy(document, "the team's Shield policy")
    mediator, signer, receipts = _mediator(tmp_path)
    context = Context(workspace="/w", session_id="s-company-a")

    calls = [*TOOLS, *HOSTILE]
    outcomes = []
    for tool in calls:
        action = Action.model_validate(
            {
                "kind": "mcp",
                "class": CLASSES.get(tool, "read"),
                "title": tool or "(no name)",
                "tool": f"odoo___{tool}" if tool else "",
            }
        )
        outcomes.append(mediator.evaluate(action, context, [policy]))

    for tool, outcome in zip(calls, outcomes, strict=True):
        layered = tool_verdict(tool, session_layers(books, ALICE)).decision
        assert outcome.decision == _AARM[layered], (tool, outcome.sentence)
        if layered == "deny":
            assert outcome.base.decided_by == "dogwood", tool

    rows = [json.loads(line) for line in receipts.read_text().splitlines()]
    assert len(rows) == len(calls)
    assert [row["decision"] for row in rows] == [outcome.decision for outcome in outcomes]
    assert [row["base"]["verdict"] for row in rows] == [
        tool_verdict(tool, session_layers(books, ALICE)).decision for tool in calls
    ]
    assert [row["action"]["title"] for row in rows] == [tool or "(no name)" for tool in calls]
    assert verify(rows, {signer.key_id: signer.public_key()}).ok
    # Posting an invoice waits for a person, said by the team's rule.
    posted = rows[calls.index(POST_INVOICE)]
    assert (posted["decision"], posted["base"]["rule"], posted["base"]["scope"]) == (
        STEP_UP,
        "asked by the team",
        "team",
    )


# -- the CLI that writes the team's layer ---------------------------------------------------

runner = CliRunner()

MEMBERSHIPS = {
    "profile": {"uid": OWNER, "handle": "owner"},
    "memberships": [
        {"type": "organization", "uid": ORG, "handle": "sample", "roles_ss": ["organization_owner"]},
        {"type": "team", "uid": TEAM_A, "handle": "company-a", "organization_uid": ORG, "roles_ss": ["team_owner"]},
        {"type": "team", "uid": TEAM_B, "handle": "company-b", "organization_uid": ORG, "roles_ss": ["team_owner"]},
    ],
}


class Iam:
    """IAM's routes as the client calls them, kept in memory (as in test_policies_cli)."""

    def __init__(self) -> None:
        self.kept: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        self.calls.append((method, path))
        route, _, _ = path.partition("?")
        if route == "/api/iam/v1/memberships":
            return 200, MEMBERSHIPS
        key = route.removeprefix("/api/iam/v1/mcp-policies/")
        kept = self.kept.get(key)
        if method == "GET":
            return (200, {**kept["rules"], "version": kept["version"]}) if kept else (404, None)
        if method == "DELETE":
            return (200, {}) if self.kept.pop(key, None) else (404, None)
        self.kept[key] = {"rules": body, "version": (kept["version"] if kept else 0) + 1}
        return 200, {"policy": {"version": self.kept[key]["version"]}}


@pytest.fixture
def iam(monkeypatch) -> Iam:
    fake = Iam()
    monkeypatch.setattr(Layers, "_call", lambda _client, method, path, body=None: fake(method, path, body))
    monkeypatch.setenv("DATALAYER_IAM_URL", "https://iam.example")
    monkeypatch.setenv("DATALAYER_API_KEY", "key")
    return fake


def run(*words: str):
    return runner.invoke(app, ["policies", *words])


def test_the_example_is_created_then_assigned_to_the_team_in_a_dry_run_keeping_nothing(iam: Iam, tmp_path: Path):
    created = run("examples", "create", "accounting-company-a", "--out", str(tmp_path))
    assert created.exit_code == 0, created.output
    file = tmp_path / "accounting-company-a.yaml"
    assert yaml.safe_load(file.read_text()) == example("accounting-company-a").rules
    dry = run("assign", str(file), "--team", "company-a", "--org", "sample", "--dry-run")
    assert dry.exit_code == 0, dry.output
    assert '+ connectionSettings: {"odoo": {"company": "Sample Company A"}}' in dry.output
    assert "+ toolAllowlist" in dry.output and "dry run" in dry.output
    assert not iam.kept and not [call for call in iam.calls if call[0] not in ("GET",)]
    kept = run("assign", "accounting-company-a", "--team", "company-a", "--org", "sample", "--yes")
    assert kept.exit_code == 0, kept.output
    assert iam.kept[f"team/{TEAM_A}"]["rules"] == example("accounting-company-a").rules


def test_the_company_command_pins_changes_and_clears_one_layers_company(iam: Iam):
    assert run("company", COMPANY_B, "--team", "company-b", "--yes").exit_code == 0
    assert iam.kept[f"team/{TEAM_B}"]["rules"] == {"connectionSettings": {"odoo": {"company": COMPANY_B}}}
    assert run("tool", POST_INVOICE, "ask", "--team", "company-b", "--yes").exit_code == 0
    # An id, as digits; the layer's other rules are kept.
    assert run("company", "12", "--team", "company-b", "--yes").exit_code == 0
    assert iam.kept[f"team/{TEAM_B}"]["rules"] == {
        "connectionSettings": {"odoo": {"company": 12}},
        "approvalPolicy": {POST_INVOICE: "ask"},
    }
    dry = run("company", COMPANY_A, "--agent", AGENT, "--dry-run")
    assert dry.exit_code == 0 and "dry run" in dry.output and f"agent/{AGENT}" not in iam.kept
    assert run("company", "--clear", "--team", "company-b", "--yes").exit_code == 0
    assert iam.kept[f"team/{TEAM_B}"]["rules"] == {"approvalPolicy": {POST_INVOICE: "ask"}}
    both = run("company", COMPANY_A, "--clear", "--team", "company-b", "--yes")
    assert both.exit_code == 2 and "--clear to remove the pin" in both.output
    assert run("company", "--team", "company-b", "--yes").exit_code == 2


def test_the_rule_is_set_and_unset_like_any_other_and_never_on_a_persons_layer(iam: Iam):
    said = run("set", "connectionSettings", "{odoo: {company: 3}}", "--org", "sample", "--yes")
    assert said.exit_code == 0, said.output
    assert iam.kept[f"organization/{ORG}"]["rules"] == {"connectionSettings": {"odoo": {"company": 3}}}
    assert run("unset", "connectionSettings", "--org", "sample", "--yes").exit_code == 0
    assert f"organization/{ORG}" not in iam.kept
    mine = run("set", "connectionSettings", "{odoo: {company: 3}}", "--me", "--yes")
    assert mine.exit_code == 2 and "a person's own layer does not choose" in mine.output
    other = run("set", "connectionSettings", "{github: {company: 3}}", "--team", "company-a", "--yes")
    assert other.exit_code == 2 and "the connections it pins are odoo" in other.output
    assert "connectionSettings" in run("rules").stdout
    assert not iam.kept


#: The cases of `src/__tests__/connections.test.ts`.
SAME_NAMES = [
    ("Straße", "STRASSE", True),
    ("ΟΔΟΣ", "οδος", True),
    ("ΟΔΟΣ", "οδοσ", True),
    ("ﬁnance", "FINANCE", True),
    ("İ", "i̇", True),
    ("K\u0131TA", "KITA", False),
    ("ᏣᎳᎩ", "ꮳꮃꭹ", True),
    ("\u001fBooks\u0085", "books", True),
    ("\ufeffBooks", "books", False),
    (7, "007", True),
    (7, "\u0667", False),
    ("\u0667", "7", False),
    ("\u0667", "\u0667", True),
]


@pytest.mark.parametrize(("left", "right", "same"), SAME_NAMES)
def test_two_names_are_the_same_as_the_page_says(left, right, same: bool) -> None:
    assert same_setting(left, right) is same and same_setting(right, left) is same
