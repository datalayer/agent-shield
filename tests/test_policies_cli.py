# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""`agent-shield policies`: the layers a person reaches, read, assigned and edited; and the examples."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from agent_shield.cli import app
from agent_shield.policy import tool_layers, tool_verdict
from agent_shield.policy.examples import DRAFT_ENTRY, EXAMPLES, POST_ENTRY, READ_INVOICE, example
from agent_shield.reactor_extension import GROUP, AgentShieldCliExtension
from agent_shield.saas import layers as layers_module
from agent_shield.saas.layers import RULE_SAYS, RULES, LayerRefused, Layers, LayersUnavailable, checked, credentials

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]

SARAH, ORG, TEAM, OTHER = "u-sarah", "o-books", "t-collab", "o-other"
MEMBERSHIPS = {
    "profile": {"uid": SARAH, "handle": "sarah"},
    "memberships": [
        {"type": "organization", "uid": ORG, "handle": "books", "roles_ss": ["organization_owner"]},
        {"type": "organization", "uid": OTHER, "handle": "other", "roles_ss": ["organization_member"]},
        {"type": "team", "uid": TEAM, "handle": "collaborators", "organization_uid": ORG, "roles_ss": ["team_member"]},
        {
            "type": "team",
            "uid": "t-other",
            "handle": "collaborators",
            "organization_uid": OTHER,
            "roles_ss": ["team_member"],
        },
    ],
}


class Iam:
    """IAM's routes as the client calls them, kept in memory."""

    def __init__(self) -> None:
        self.kept: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []

    def __call__(self, _client: Layers, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        self.calls.append((method, path))
        route, _, query = path.partition("?")
        if route == "/api/iam/v1/memberships":
            return 200, MEMBERSHIPS
        if "/accounts/" in route:
            return 200, {"policies": [{"scope": "organization"}], "layers": [{"scope": "team"}]}
        if "/agents/" in route:
            return 200, {"policies": [{"scope": "team"}, {"scope": "session"}], "layers": [{"scope": "agent"}]}
        key = route.removeprefix("/api/iam/v1/mcp-policies/")
        kept = self.kept.get(key)
        if method == "GET":
            return (200, {**kept["rules"], "version": kept["version"]}) if kept else (404, None)
        expected = int(query.removeprefix("expected_version=") or 0) if query else 0
        if method == "DELETE":
            if kept and expected and expected != kept["version"]:
                raise LayersUnavailable(
                    "somebody changed this layer meanwhile: read it again, then make the change", 409
                )
            return (200, {}) if self.kept.pop(key, None) else (404, None)
        if kept and expected != kept["version"]:
            raise LayersUnavailable("somebody changed this layer meanwhile: read it again, then make the change", 409)
        self.kept[key] = {"rules": body, "version": (kept["version"] if kept else 0) + 1}
        return 200, {"policy": {"version": self.kept[key]["version"]}}


@pytest.fixture
def iam(monkeypatch) -> Iam:
    fake = Iam()
    monkeypatch.setattr(Layers, "_call", lambda client, method, path, body=None: fake(client, method, path, body))
    monkeypatch.setenv("DATALAYER_IAM_URL", "https://iam.example")
    monkeypatch.setenv("DATALAYER_API_KEY", "key")
    return fake


def run(*words: str):
    return runner.invoke(app, ["policies", *words])


def test_the_host_clis_get_the_group_shield_and_the_agent_cli_is_an_entry_point():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10: tomllib arrived in 3.11
        import tomli as tomllib
    import typer

    points = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["entry-points"]
    for group in ("datalayer.cli", "datalayer.reactor.cli", "agent.cli"):
        assert points[group] == {"agent-shield": "agent_shield.reactor_extension:plugin"}
    # The group is added through reactor's add_lazy_typer: reactor is optional.
    pytest.importorskip("reactor")
    host = typer.Typer()
    AgentShieldCliExtension().provide_cli(host)
    assert [group.name for group in host.registered_groups] == [GROUP] == ["shield"]


def test_ls_lists_my_layer_my_organizations_and_my_teams_with_what_i_may_write(iam: Iam):
    iam.kept[f"team/{TEAM}"] = {"rules": {"toolDenylist": [POST_ENTRY]}, "version": 3}
    rows = json.loads(run("ls", "--json").stdout)
    assert [(row["scope"], row["name"], row["writes"]) for row in rows] == [
        ("personal", "sarah", True),
        ("organization", "books", True),
        ("organization", "other", False),
        ("team", "collaborators", True),
        ("team", "collaborators", False),
    ]
    assert rows[3]["policy"] == "version 3, 1 rule(s)" and rows[0]["policy"] == "none"


def test_assigning_the_accounting_examples_gives_the_decks_case(iam: Iam):
    assert run("assign", "accounting-organization", "--org", "books", "--yes").exit_code == 0
    assert (
        run("assign", "accounting-collaborators", "--team", "collaborators", "--org", "books", "--yes").exit_code == 0
    )

    def decides(person: str, tool: str, team: str = "") -> str:
        layers = tool_layers(person, organization_uid=ORG, team_uid=team)
        return tool_verdict(
            tool, [(n, u, (iam.kept.get(f"{n}/{u}") or {}).get("rules", {})) for n, u in layers]
        ).decision

    assert [decides("u-leo", tool, TEAM) for tool in (READ_INVOICE, DRAFT_ENTRY, POST_ENTRY)] == [
        "allow",
        "deny",
        "deny",
    ]
    assert decides(SARAH, POST_ENTRY) == "ask" and decides(SARAH, DRAFT_ENTRY) != "deny"
    # The owner's grant, as one tool's word in the team's layer: drafting is approved each time, posting stays refused.
    assert run("tool", DRAFT_ENTRY, "ask", "--team", TEAM, "--yes").exit_code == 0
    assert [decides("u-leo", tool, TEAM) for tool in (DRAFT_ENTRY, POST_ENTRY)] == ["ask", "deny"]
    assert iam.kept[f"team/{TEAM}"]["rules"] == example("accounting-collaborators-drafting").rules
    assert iam.kept[f"team/{TEAM}"]["version"] == 2


def test_a_team_handle_shared_by_two_organizations_needs_org_and_an_example_goes_to_its_own_scope(iam: Iam):
    twice = run("show", "--team", "collaborators")
    assert twice.exit_code == 2 and "say which organization with --org" in twice.output
    wrong = run("assign", "accounting-collaborators", "--org", "books", "--yes")
    assert wrong.exit_code == 2 and "is a policy for a team" in wrong.output
    nobody = run("show", "--org", "elsewhere")
    assert nobody.exit_code == 2 and "you are in no organization 'elsewhere'" in nobody.output
    assert run("show").exit_code == 2 and not iam.kept


def test_set_unset_and_purchasing_change_one_rule_and_keep_the_others(iam: Iam):
    assert run("set", "maxCreditsPerDay", "50", "--team", TEAM, "--yes").exit_code == 0
    assert run("set", "allowedClients", "claude.ai,vscode", "--team", TEAM, "--yes").exit_code == 0
    assert iam.kept[f"team/{TEAM}"]["rules"] == {"maxCreditsPerDay": 50, "allowedClients": ["claude.ai", "vscode"]}
    assert run("unset", "maxCreditsPerDay", "--team", TEAM, "--yes").exit_code == 0
    assert iam.kept[f"team/{TEAM}"]["rules"] == {"allowedClients": ["claude.ai", "vscode"]}
    bought = run(
        "purchasing",
        "--org",
        "books",
        "--amount",
        "300",
        "--suppliers",
        "supplies.example",
        "--within-budget",
        "allow",
        "--yes",
    )
    assert bought.exit_code == 0
    assert iam.kept[f"organization/{ORG}"]["rules"]["purchasing"] == example("purchasing-supplies").rules["purchasing"]
    assert (
        run("purchasing", "--org", "books", "--clear", "--yes").exit_code == 0 and f"organization/{ORG}" not in iam.kept
    )


def test_a_budget_is_kept_in_its_currencys_minor_units(iam: Iam):
    def kept(amount: str, currency: str) -> int:
        done = run("purchasing", "--org", "books", "--amount", amount, "--currency", currency, "--yes")
        assert done.exit_code == 0, done.output
        return iam.kept[f"organization/{ORG}"]["rules"]["purchasing"]["budget"]["amount"]

    assert kept("300", "JPY") == 300 and kept("1.234", "kwd") == 1234 and kept("12.50", "EUR") == 1250
    before = dict(iam.kept)
    for amount, currency in (("15.5", "JPY"), ("12.505", "EUR"), ("0", "EUR"), ("much", "EUR")):
        refused = run("purchasing", "--org", "books", "--amount", amount, "--currency", currency, "--yes")
        assert refused.exit_code == 2 and "is not an amount" in refused.output and iam.kept == before


def test_what_cannot_be_kept_is_refused_before_it_is_sent(iam: Iam, tmp_path: Path):
    zero = run("set", "maxCallsPerMinute", "0", "--me", "--yes")
    assert zero.exit_code == 2 and "1 or more" in zero.output
    unknown = run("set", "nothing", "1", "--me", "--yes")
    assert unknown.exit_code == 2 and "is not a rule of a layer" in unknown.output
    shield = tmp_path / "shield.yaml"
    shield.write_text(yaml.safe_dump(example("shield-team").rules["shield"]))
    mine = run("set", "shield", f"@{shield}", "--me", "--yes")
    assert mine.exit_code == 2 and "a person's layer has none" in mine.output
    scope = run("set", "shield", f"@{shield}", "--org", "books", "--yes")
    assert scope.exit_code == 2 and "`scope: organization`" in scope.output
    assert not iam.kept and not [call for call in iam.calls if call[0] != "GET"]


def test_a_dry_run_keeps_nothing_a_file_is_assigned_and_rm_removes(iam: Iam, tmp_path: Path):
    assert run("examples", "create", "personal-careful", "--out", str(tmp_path)).exit_code == 0
    file = tmp_path / "personal-careful.yaml"
    assert run("assign", str(file), "--me", "--dry-run").exit_code == 0 and not iam.kept
    assert run("assign", str(file), "--me", "--yes").exit_code == 0
    assert iam.kept[f"personal/{SARAH}"]["rules"] == example("personal-careful").rules
    shown = run("show", "--me", "--json")
    assert json.loads(shown.stdout) == {
        "scope": "personal",
        "uid": SARAH,
        "version": 1,
        "rules": example("personal-careful").rules,
    }
    assert run("rm", "--me", "--yes").exit_code == 0 and not iam.kept
    assert run("rm", "--me", "--yes").exit_code == 1
    assert json.loads(run("in-force").stdout) == {
        "shield": [{"scope": "organization"}],
        "permissions": [{"scope": "team"}],
    }


def test_every_example_is_a_layer_that_can_be_kept_for_its_scope_and_is_written_as_a_file(tmp_path: Path):
    listed = run("examples", "ls")
    assert listed.exit_code == 0
    for name, item in EXAMPLES.items():
        assert checked(item.rules, item.scope) == item.rules, name
        assert name in listed.stdout and set(item.rules) <= set(RULES)
        assert yaml.safe_load(item.document()) == item.rules
    assert {item.scope for item in EXAMPLES.values()} == {"organization", "team", "personal", "agent"}
    assert set().union(*(item.rules for item in EXAMPLES.values())) >= {
        "approvalPolicy",
        "toolDenylist",
        "purchasing",
        "shield",
        "skills",
        "guards",
    }
    assert set(example("shield-organization").rules["shield"]) >= {
        "rules",
        "limits",
        "network",
        "mcp",
        "harnesses",
        "firewall",
        "rate_limits",
        "aarm",
    }
    created = run("examples", "create", "--out", str(tmp_path / "all"))
    assert created.exit_code == 0 and sorted(p.stem for p in (tmp_path / "all").iterdir()) == sorted(EXAMPLES)
    again = run("examples", "create", "team-budget", "--out", str(tmp_path / "all"))
    assert "kept as it is" in again.output
    assert run("examples", "show", "nothing").exit_code == 2
    assert set(RULE_SAYS) == set(RULES) and all(name in run("rules").stdout for name in RULES)


def test_an_agents_own_layer_is_addressed_by_its_uid_without_memberships_and_only_narrows(iam: Iam):
    agent = "a-accounting"
    assert run("assign", "accounting-agent", "--agent", agent, "--yes").exit_code == 0
    assert iam.kept[f"agent/{agent}"]["rules"] == example("accounting-agent").rules
    # The agent is not a membership: writing its layer never lists them.
    assert ("GET", "/api/iam/v1/memberships") not in iam.calls
    assert run("tool", DRAFT_ENTRY, "deny", "--agent", agent, "--yes").exit_code == 0
    assert run("set", "maxCallsPerMinute", "30", "--agent", agent, "--yes").exit_code == 0
    assert run("unset", "maxCallsPerMinute", "--agent", agent, "--yes").exit_code == 0
    shown = json.loads(run("show", "--agent", agent, "--json").stdout)
    assert (shown["scope"], shown["uid"], shown["version"]) == ("agent", agent, 4)
    assert DRAFT_ENTRY in shown["rules"]["toolDenylist"]

    layers = tool_layers(SARAH, organization_uid=ORG, team_uid=TEAM, agent_uid=agent)
    rules = [(n, u, (iam.kept.get(f"{n}/{u}") or {}).get("rules", {})) for n, u in layers]
    assert tool_verdict(POST_ENTRY, rules).layer == "agent"

    both = run("show", "--agent", agent, "--me")
    assert both.exit_code == 2 and "--agent is the agent's own layer" in both.output
    wrong = run("assign", "personal-careful", "--agent", agent, "--yes")
    assert wrong.exit_code == 2 and "is a policy for a personal, and this is the agent a-accounting" in wrong.output
    bought = run("set", "purchasing", "@/dev/null", "--agent", agent, "--yes")
    assert bought.exit_code == 2
    assert json.loads(run("in-force", "--agent", agent).stdout) == {
        "shield": [{"scope": "team"}, {"scope": "session"}],
        "permissions": [{"scope": "agent"}],
    }
    assert ("GET", f"/api/iam/v1/mcp-policies/shield/agents/{agent}") in iam.calls
    assert ("GET", f"/api/iam/v1/mcp-policies/agent-permissions/agents/{agent}") in iam.calls
    assert run("rm", "--agent", agent, "--yes").exit_code == 0 and f"agent/{agent}" not in iam.kept


def test_rm_removes_the_version_it_read_and_a_layer_changed_meanwhile_is_kept(iam: Iam, monkeypatch):
    iam.kept[f"team/{TEAM}"] = {"rules": {"maxCallsPerMinute": 30}, "version": 3}
    assert run("rm", "--team", TEAM, "--yes").exit_code == 0 and f"team/{TEAM}" not in iam.kept
    assert ("DELETE", f"/api/iam/v1/mcp-policies/team/{TEAM}?expected_version=3") in iam.calls

    # Another owner writes the layer after it was read, before the removal is sent: nothing is removed.
    iam.kept[f"team/{TEAM}"] = {"rules": {"maxCallsPerMinute": 30}, "version": 3}
    answer = iam.__call__

    def raced(client: Layers, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        if method == "DELETE":
            iam.kept[f"team/{TEAM}"] = {"rules": {"maxCallsPerMinute": 10}, "version": 4}
        return answer(client, method, path, body)

    monkeypatch.setattr(Layers, "_call", raced)
    stale = run("rm", "--team", TEAM, "--yes")
    assert stale.exit_code == 1 and "somebody changed this layer meanwhile" in stale.output
    assert iam.kept[f"team/{TEAM}"] == {"rules": {"maxCallsPerMinute": 10}, "version": 4}
    # Removing a layer's last rule is a removal too, and carries the version read.
    iam.kept[f"team/{TEAM}"] = {"rules": {"maxCallsPerMinute": 10}, "version": 4}
    monkeypatch.setattr(Layers, "_call", lambda client, method, path, body=None: iam(client, method, path, body))
    assert run("unset", "maxCallsPerMinute", "--team", TEAM, "--yes").exit_code == 0
    assert ("DELETE", f"/api/iam/v1/mcp-policies/team/{TEAM}?expected_version=4") in iam.calls


def test_remove_sends_the_version_read_and_iam_refusing_it_is_the_writes_conflict(monkeypatch):
    import io
    import urllib.error
    import urllib.request

    from agent_shield.saas.layers import Subject

    sent: list[tuple[str, str]] = []

    def refused(request, timeout=0):
        sent.append((request.get_method(), request.full_url))
        raise urllib.error.HTTPError(request.full_url, 409, "Conflict", {}, io.BytesIO(b'{"detail": "changed"}'))

    monkeypatch.setattr(urllib.request, "urlopen", refused)
    layers = Layers("https://iam.example", "key")
    with pytest.raises(LayersUnavailable, match="somebody changed this layer meanwhile") as conflict:
        layers.remove(Subject("team", TEAM), replaces=7)
    assert conflict.value.status == 409
    with pytest.raises(LayersUnavailable, match="somebody changed this layer meanwhile"):
        layers.write(Subject("team", TEAM), {"maxCallsPerMinute": 5}, replaces=7)
    assert sent == [
        ("DELETE", f"https://iam.example/api/iam/v1/mcp-policies/team/{TEAM}?expected_version=7"),
        ("PUT", f"https://iam.example/api/iam/v1/mcp-policies/team/{TEAM}?expected_version=7"),
    ]


def test_a_layer_read_absent_is_never_removed(monkeypatch):
    # Version 0 is a layer that was not there when read: nothing is sent, so a layer
    # another owner created since is never deleted without a conflict.
    import urllib.request

    from agent_shield.saas.layers import Subject

    sent: list[str] = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout=0: sent.append(request.get_method()))
    assert Layers("https://iam.example", "key").remove(Subject("team", TEAM), replaces=0) is False
    assert sent == []


def test_an_agents_shield_says_scope_session_and_an_agent_buys_nothing_of_its_own():
    assert checked({"shield": {"scope": "session", "limits": {"spend": {"soft": 1, "hard": 2}}}}, "agent")
    with pytest.raises(LayerRefused, match="`scope: session`"):
        checked({"shield": {"scope": "team"}}, "agent")
    with pytest.raises(LayerRefused, match="an agent has none"):
        checked({"purchasing": example("purchasing-supplies").rules["purchasing"]}, "agent")
    with pytest.raises(LayerRefused, match="rate_limits"):
        checked({"shield": {"scope": "session", "rate_limits": {"requests": {"rate": 1, "per": "minute"}}}}, "agent")


def test_credentials_are_said_or_refused_in_a_sentence(monkeypatch):
    for name in ("DATALAYER_IAM_URL", "DATALAYER_API_KEY", "DATALAYER_EXTERNAL_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert credentials("https://iam.example/", "key") == ("https://iam.example", "key")
    with pytest.raises(LayerRefused, match="http"):
        credentials("ftp://iam.example", "key")
    monkeypatch.setitem(__import__("sys").modules, "datalayer_core.client.client", None)
    with pytest.raises(LayerRefused, match="where IAM is"):
        credentials("", "key")
    with pytest.raises(LayerRefused, match="nobody is signed in"):
        credentials("https://iam.example", "")
    assert layers_module.KEY_ENVS[0] == "DATALAYER_API_KEY"
