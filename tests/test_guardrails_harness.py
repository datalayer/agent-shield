# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The skills and guards rules of the levels, as the documents a native agent's harness is held to."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_shield.guardrails.harness import (
    HOME_SKILL_DIRS,
    SKILL_DIRS,
    KnownGuard,
    SetAsideRefused,
    enforced_before,
    guard_forms,
    harness_permissions,
    not_enforced,
    rules_for_harness,
    set_aside_kept,
    set_aside_place,
    set_aside_skills,
    skill_named,
    skill_rules,
    workspace_skills,
)
from agent_shield.policy import Action, Context, Harnesses, Policy, credentials_rule, decide, parse_policy
from agent_shield.saas.permissions import NO_PERMISSIONS, effective_permissions

ORG = "01ORGANIZATION"
TEAM = "01TEAM"
WITHHELD = "The skill github is withheld: the organization 01ORGANIZATION denies it."


def org(**rules: Any) -> dict:
    return {"scope": "organization", "subject": ORG, **rules}


def team(**rules: Any) -> dict:
    return {"scope": "team", "subject": TEAM, **rules}


def decided(policies: list[Policy], **action: Any) -> Any:
    action.setdefault("title", "a step")
    action.setdefault("class", "read")
    return decide(Action(**action), Context(workspace="/w"), policies)


@pytest.fixture(autouse=True)
def shield_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "shield-home"
    monkeypatch.setenv("AGENT_SHIELD_HOME", str(home))
    return home


def a_skill(root: Path, folder: str, skill: str) -> Path:
    where = root / folder / skill
    where.mkdir(parents=True)
    (where / "SKILL.md").write_text(f"---\nname: {skill}\n---\n")
    return where


KNOWN = {
    "confidence-guard": KnownGuard(name="Confidence Guard"),
    "consensus-guard": KnownGuard(name="Consensus Guard"),
    "permission-guard": KnownGuard(
        name="Permission Guard",
        policy=parse_policy(
            {"scope": "team", "rules": [{"name": "no deletes", "decision": "deny", "classes": ["delete"]}]}, "strict"
        ),
    ),
    "data-source-authorization-guard": KnownGuard(name="Data Source Authorization Guard"),
}


# -- skills -----------------------------------------------------------------------------------


def test_a_withheld_skill_s_folder_is_refused_in_a_path_or_a_command_with_its_sentence() -> None:
    held = harness_permissions(
        effective_permissions([org(skills={"deny": ["github"]})]), skills=["crawl", "github:0.0.1"]
    )
    assert held.withheld == {"github": WITHHELD} and held.said == (WITHHELD,)
    policies = held.documents()
    assert [document.scope for document in policies] == ["organization"]
    for action in (
        {"kind": "read", "class": "read", "path": ".claude/skills/github/SKILL.md"},
        {"kind": "read", "class": "read", "path": "/home/me/.claude/skills/github"},
        {"kind": "execute", "class": "execute", "command": "cat .agents/skills/github/run.py"},
        {"kind": "edit", "class": "write", "path": ".opencode/skills/github/SKILL.md"},
    ):
        decision = decided(policies, **action)
        assert decision.verdict == "deny" and decision.scope == "organization", action
        assert WITHHELD in decision.sentence
    # Another skill, and a name that only begins the same, are not withheld by these rules.
    for action in (
        {"kind": "read", "class": "read", "path": ".claude/skills/crawl/SKILL.md"},
        {"kind": "read", "class": "read", "path": ".claude/skills/github-actions/SKILL.md"},
        {"kind": "execute", "class": "execute", "command": "cat .claude/skills/github-actions/run.py"},
    ):
        decision = decided(policies, **action)
        assert WITHHELD not in decision.sentence, action
    assert [rule.name for rule in skill_rules("github", WITHHELD)] == [
        "skill github withheld",
        "skill github withheld: a command naming it",
    ]


def test_a_skill_denied_by_name_or_already_there_is_withheld_whoever_names_it(tmp_path: Path) -> None:
    workspace, home = tmp_path / "w", tmp_path / "home"
    a_skill(workspace, ".claude/skills", "pdf")
    a_skill(workspace, "own/skills", "xlsx")
    a_skill(home, ".agents/skills", "docx")
    assert workspace_skills(workspace) == ["pdf"]
    assert workspace_skills(workspace, "own/skills", home) == ["pdf", "xlsx", "docx"]
    permissions = effective_permissions([org(skills={"deny": ["github"], "allow": ["crawl", "github", "pdf"]})])
    held = harness_permissions(permissions, workspace=workspace, skills_dir="own/skills", home=home)
    # The agent names none: the denied one, and those there outside the allow list.
    assert sorted(held.withheld) == ["docx", "github", "xlsx"]
    assert "outside the organization" in held.withheld["xlsx"]
    # One set aside is checked as if still there.
    again = harness_permissions(permissions, workspace=workspace, set_aside=["slides"])
    assert "slides" in again.withheld
    assert harness_permissions(NO_PERMISSIONS, skills=["github"]).documents() == []


def test_a_call_of_a_skill_tool_naming_a_withheld_skill_is_found() -> None:
    withheld = {"github": WITHHELD}
    for given in ({"skill": "github"}, {"skill_name": "/github open a PR"}, {"skillName": "github:0.0.1"}):
        assert skill_named(SimpleNamespace(input=given), withheld) == "github"
    for given in ({"skill": "crawl"}, {"skill": ""}, {"other": "github"}, None, "github", {"skill": 3}):
        assert skill_named(SimpleNamespace(input=given), withheld) is None
    assert skill_named(SimpleNamespace(input={"skill": "github"}), {}) is None


# -- guards -----------------------------------------------------------------------------------


def test_a_required_guard_becomes_shield_rules_whatever_the_agent_names() -> None:
    held = harness_permissions(effective_permissions([org(guards={"required": ["sensitive-data-guard"]})]))
    assert held.guards == {"sensitive-data-guard": "required by the organization 01ORGANIZATION"}
    policies = held.documents()
    refused = decided(policies, kind="execute", command="cat .env", **{"class": "execute"})
    assert refused.verdict == "deny" and refused.scope == "organization"
    assert "sensitive-data-guard" in refused.sentence
    assert decided(policies, kind="read", path="config/.env", **{"class": "read"}).verdict == "deny"
    assert decided(policies, kind="read", path="/home/me/.ssh/id_ed25519", **{"class": "read"}).verdict == "deny"


def test_a_required_guard_cannot_be_turned_off_by_a_level_below() -> None:
    permissions = effective_permissions(
        [org(guards={"required": ["tool-use-policy-guard"]}), team(guards={"disabled": ["tool-use-policy-guard"]})]
    )
    held = harness_permissions(permissions)
    assert "tool-use-policy-guard" in held.guards
    assert decided(held.documents(), kind="other", **{"class": "write"}).verdict == "deny"


def test_a_guard_the_agent_names_runs_unless_a_level_turns_it_off() -> None:
    named = ["sensitive-data-guard:0.0.1", "confidence-guard"]
    held = harness_permissions(NO_PERMISSIONS, guards=named, known=KNOWN.get)
    refused = decided(held.documents(), kind="execute", command="echo $API_KEY", **{"class": "execute"})
    assert refused.verdict == "deny" and refused.scope == "team"
    assert held.guards == {"sensitive-data-guard": "named by the agent"}
    assert any("Confidence Guard" in line and "not checked on a harness" in line for line in held.said)
    off = harness_permissions(
        effective_permissions([team(guards={"disabled": ["sensitive-data-guard"]})]), guards=named, known=KNOWN.get
    )
    assert off.guards == {} and off.documents() == []
    assert "The guard sensitive-data-guard is turned off by the team 01TEAM." in off.said


def test_a_required_guard_a_harness_cannot_be_held_to_refuses_it() -> None:
    permissions = effective_permissions([org(guards={"required": ["consensus-guard", "unheard-of-guard"]})])
    held = harness_permissions(permissions, known=KNOWN.get)
    assert len(held.refused) == 2 and held.guards == {}
    assert "The Consensus Guard is required by the organization 01ORGANIZATION" in held.refused[0]
    assert "cannot be held to it by the Shield" in held.refused[0] and "guard unheard-of-guard" in held.refused[1]
    # With no word of the host on its guards, a required guard that is a Policy is refused too: fail closed.
    unknown = harness_permissions(effective_permissions([org(guards={"required": ["permission-guard"]})]))
    assert unknown.refused and unknown.guards == {}


def test_a_guard_that_is_a_policy_puts_its_document_in_force() -> None:
    permissions = effective_permissions(
        [org(guards={"required": ["permission-guard", "data-source-authorization-guard"]})]
    )
    held = harness_permissions(permissions, known=KNOWN.get)
    assert sorted(held.guards) == ["data-source-authorization-guard", "permission-guard"] and not held.refused
    # The one with a Policy of its own adds it; the one on the platform's default adds nothing.
    assert [document.scope for document in held.guard_documents] == ["team"]
    assert decided(held.documents(), kind="delete", path="a", **{"class": "delete"}).verdict == "deny"


def test_the_documents_say_nothing_of_whose_key_runs_it() -> None:
    held = harness_permissions(effective_permissions([org(skills={"deny": ["github"]})]))
    documents = held.documents()
    assert [d.scope for d in documents] == ["organization"]
    assert documents[0].harnesses.credentials is None and documents[0].harnesses.admit == []
    theirs = Policy(scope="session", harnesses=Harnesses(credentials="platform"))
    assert credentials_rule([*documents, theirs]) == "platform"
    assert set(guard_forms()) == {
        "sensitive-data-guard",
        "tool-use-policy-guard",
        "permission-guard",
        "data-source-authorization-guard",
    }


# -- a withheld skill's folder is set aside ---------------------------------------------------


def test_on_a_managed_runtime_a_withheld_skill_s_folder_is_set_aside_and_put_back(
    tmp_path: Path, shield_home: Path
) -> None:
    workspace, home = tmp_path / "w", tmp_path / "home"
    a_skill(workspace, ".claude/skills", "github")
    a_skill(workspace, ".claude/skills", "crawl")
    a_skill(home, ".claude/skills", "github")
    permissions = effective_permissions([org(skills={"deny": ["github"]})])
    held = rules_for_harness(permissions, workspace=workspace, managed=True, home=home)
    assert not (workspace / ".claude/skills/github").exists() and not (home / ".claude/skills/github").exists()
    assert (workspace / ".claude/skills/crawl/SKILL.md").is_file()
    assert [(item.skill, item.source) for item in held.set_aside] == [
        ("github", ".claude/skills/github"),
        ("github", "~/.claude/skills/github"),
    ]
    place = set_aside_place(workspace)
    assert shield_home in place.parents and all(Path(item.kept, "SKILL.md").is_file() for item in held.set_aside)
    assert any("is set aside out of the workspace" in line for line in held.said)
    assert any("is set aside out of the harness home" in line for line in held.said)
    manifest = json.loads((place / "set-aside.json").read_text())
    assert manifest["workspace"] == str(workspace.resolve()) and len(manifest["items"]) == 2
    assert [whose for whose, _ in set_aside_kept()] == [str(workspace.resolve())] * 2
    assert len(set_aside_kept(workspace)) == 2
    # Still withheld at the next session, though no folder is there any more.
    again = rules_for_harness(permissions, workspace=workspace, managed=True, home=home)
    assert again.withheld == {"github": WITHHELD} and len(again.set_aside) == 2
    # Allowed again: put back where it was.
    back = rules_for_harness(NO_PERMISSIONS, workspace=workspace, managed=True, home=home)
    assert (workspace / ".claude/skills/github/SKILL.md").is_file()
    assert (home / ".claude/skills/github/SKILL.md").is_file()
    assert back.set_aside == () and sum("is back in" in line for line in back.said) == 2
    assert set_aside_kept(workspace) == []


def test_on_a_person_s_own_machine_nothing_is_moved(tmp_path: Path) -> None:
    workspace = tmp_path / "w"
    a_skill(workspace, ".claude/skills", "github")
    held = rules_for_harness(
        effective_permissions([org(skills={"deny": ["github"]})]), workspace=workspace, home=tmp_path / "home"
    )
    assert (workspace / ".claude/skills/github/SKILL.md").is_file()
    assert held.withheld == {"github": WITHHELD} and held.set_aside == ()


def test_a_folder_allowed_again_stays_set_aside_when_another_is_there_now(tmp_path: Path) -> None:
    workspace = tmp_path / "w"
    a_skill(workspace, ".claude/skills", "github")
    items, _ = set_aside_skills(workspace, {"github": WITHHELD})
    assert len(items) == 1
    a_skill(workspace, ".claude/skills", "github")
    items, said = set_aside_skills(workspace, {})
    assert len(items) == 1 and "stays set aside" in said[0]
    # Withheld again: the second folder is kept beside the first, never over it.
    items, _ = set_aside_skills(workspace, {"github": WITHHELD})
    assert sorted(Path(item.kept).name for item in items) == ["github", "github.2"]


def test_what_cannot_be_set_aside_refuses_the_harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = tmp_path / "w"
    a_skill(workspace, ".claude/skills", "github")
    # The Shield's home inside the workspace: the folder would not leave it.
    monkeypatch.setenv("AGENT_SHIELD_HOME", str(workspace / ".shield"))
    with pytest.raises(SetAsideRefused, match="set AGENT_SHIELD_HOME outside it"):
        set_aside_skills(workspace, {"github": WITHHELD})
    assert (workspace / ".claude/skills/github/SKILL.md").is_file()
    # A record that cannot be read: what it holds would be lost.
    monkeypatch.setenv("AGENT_SHIELD_HOME", str(tmp_path / "elsewhere"))
    place = set_aside_place(workspace)
    place.mkdir(parents=True)
    (place / "set-aside.json").write_text("{not json")
    with pytest.raises(SetAsideRefused, match="cannot be read"):
        set_aside_skills(workspace, {"github": WITHHELD})
    # A required guard that cannot be held refuses before anything is moved.
    (place / "set-aside.json").unlink()
    held = rules_for_harness(
        effective_permissions([org(skills={"deny": ["github"]}, guards={"required": ["consensus-guard"]})]),
        workspace=workspace,
        managed=True,
        home=tmp_path / "home",
    )
    assert held.refused and (workspace / ".claude/skills/github/SKILL.md").is_file()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not here")
def test_a_tracked_folder_set_aside_is_kept_out_of_a_commit(tmp_path: Path) -> None:
    workspace = tmp_path / "w"
    a_skill(workspace, ".claude/skills", "github")

    def git(*args: str) -> str:
        done = subprocess.run(["git", "-C", str(workspace), *args], capture_output=True, text=True, check=True)
        return done.stdout

    git("init", "-q")
    git("-c", "user.email=a@example.org", "-c", "user.name=A", "add", "-A")
    git("-c", "user.email=a@example.org", "-c", "user.name=A", "commit", "-q", "-m", "first")
    set_aside_skills(workspace, {"github": WITHHELD})
    assert not (workspace / ".claude/skills/github").exists()
    # The harness's `git add -A` does not record the organization's withheld skill removed.
    assert git("status", "--porcelain") == ""
    set_aside_skills(workspace, {})
    assert (workspace / ".claude/skills/github/SKILL.md").is_file() and git("status", "--porcelain") == ""
    assert "S " not in git("ls-files", "-v")


# -- what is said -----------------------------------------------------------------------------


def test_what_is_and_is_not_decided_before_a_step_is_said_for_each_harness() -> None:
    claude = SimpleNamespace(id="claude-code", name="Claude Code", capabilities=SimpleNamespace(auto_run=["cat", "ls"]))
    said = enforced_before(claude)
    assert len(said) == 1 and "Claude Code asks before every command" in said[0] and "2 families" in said[0]
    assert any("mod you installed" in line for line in not_enforced(claude))
    other = SimpleNamespace(id="someone-else", name="Other", capabilities=None)
    assert enforced_before(other) == []
    assert any("Other is not made to ask" in line for line in not_enforced(other))
    for harness_id in ("codex", "opencode", "pi"):
        harness = SimpleNamespace(id=harness_id, name=harness_id, capabilities=None)
        assert enforced_before(harness) and len(not_enforced(harness)) >= 2
    assert SKILL_DIRS == (".claude/skills", ".agents/skills", ".opencode/skills")
    assert all(folder.startswith("~/") for folder in HOME_SKILL_DIRS)
