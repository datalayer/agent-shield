# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The skills an agent may load and the guards that run, as its organization, teams and person say."""

from __future__ import annotations

import base64
import io
import json
import urllib.error
from typing import Any

import pytest

from agent_shield.saas import permissions as module
from agent_shield.saas.permissions import (
    NO_PERMISSIONS,
    PermissionsUnavailable,
    effective_permissions,
    permissions_path,
    read_layers,
)

ORG = "01ORGANIZATION"
TEAM = "01TEAM"
USER = "01PERSON"


def org(**rules: Any) -> dict:
    return {"scope": "organization", "subject": ORG, **rules}


def team(**rules: Any) -> dict:
    return {"scope": "team", "subject": TEAM, **rules}


def personal(**rules: Any) -> dict:
    return {"scope": "personal", "subject": USER, **rules}


def own(**rules: Any) -> dict:
    return {"scope": "agent", "subject": "01AGENT", **rules}


def test_denied_is_every_levels_deny_and_what_an_allow_list_leaves_out() -> None:
    effective = effective_permissions(
        [
            own(skills={"deny": ["pdf-forms"]}),
            personal(skills={"deny": ["docx"], "allow": None}),
            org(skills={"deny": ["github"], "allow": ["pdf", "pdf-forms", "docx", "github", "xlsx"]}),
            team(skills={"deny": [], "allow": ["pdf", "pdf-forms", "docx", "github"]}),
        ]
    )
    # Strictest first, whatever order IAM served them in; the agent's own is the innermost.
    assert [layer.scope for layer in effective.layers] == ["organization", "team", "personal", "agent"]
    assert effective.skill_refusal("pdf") is None
    assert effective.skill_refusal("github:0.0.1") == f"The skill github is withheld: the organization {ORG} denies it."
    assert effective.skill_refusal("xlsx") == f"The skill xlsx is withheld: it is outside the team {TEAM}'s allow list."
    assert effective.skill_refusal("slack") == (
        f"The skill slack is withheld: it is outside the organization {ORG}'s allow list."
    )
    assert effective.skill_refusal("docx") == "The skill docx is withheld: the personal policy denies it."
    assert effective.skill_refusal("pdf-forms") == "The skill pdf-forms is withheld: the agent 01AGENT denies it."
    kept, withheld = effective.withhold(["pdf", "github:0.0.1", {"id": "docx"}])
    assert kept == ["pdf"] and sorted(withheld) == ["docx", "github"]
    assert effective.to_json()["levels"][0] == f"the organization {ORG}"
    assert NO_PERMISSIONS.skill_refusal("anything") is None and NO_PERMISSIONS.required == {}


def test_required_is_a_union_and_disabled_drops_what_any_level_requires() -> None:
    effective = effective_permissions(
        [
            org(guards={"required": ["permission-guard"], "disabled": ["tool-use-policy-guard"]}),
            team(guards={"required": ["sensitive-data-guard"], "disabled": []}),
            personal(guards={"required": [], "disabled": ["sensitive-data-guard", "required-frame-guard"]}),
        ]
    )
    assert effective.required == {
        "permission-guard": [f"the organization {ORG}"],
        "sensitive-data-guard": [f"the team {TEAM}"],
    }
    assert effective.disabled == {
        "tool-use-policy-guard": [f"the organization {ORG}"],
        "required-frame-guard": ["the personal policy"],
    }


@pytest.mark.parametrize(
    "served",
    [
        {"scope": "enterprise", "subject": ORG},
        org(skills={"deny": "github"}),
        org(skills={"denied": []}),
        org(guards={"required": [""]}),
        org(guards=["permission-guard"]),
    ],
)
def test_a_layer_that_cannot_be_read_fails_closed(served) -> None:
    with pytest.raises(PermissionsUnavailable):
        effective_permissions([served])


def _jwt(uid: str) -> str:
    claims = base64.urlsafe_b64encode(json.dumps({"user": {"uid": uid}}).encode()).decode().rstrip("=")
    return f"e30.{claims}.sig"


def test_iam_is_asked_for_the_credentials_account_or_for_the_agent_named(monkeypatch) -> None:
    asked = []

    def answer(request, timeout):
        asked.append((request.full_url, request.headers["Authorization"]))
        return io.BytesIO(
            json.dumps({"success": True, "layers": [org(skills={"deny": ["github"], "allow": None})]}).encode()
        )

    monkeypatch.setattr(module.urllib.request, "urlopen", answer)
    token = _jwt(USER)
    layers = read_layers("http://iam.test/", token)
    read_layers("http://iam.test", token, agent="01AGENT/x")
    assert asked == [
        (f"http://iam.test{permissions_path(account=USER)}", f"Bearer {token}"),
        ("http://iam.test/api/iam/v1/mcp-policies/agent-permissions/agents/01AGENT%2Fx", f"Bearer {token}"),
    ]
    assert permissions_path(account=USER) == f"/api/iam/v1/mcp-policies/agent-permissions/accounts/{USER}"
    assert effective_permissions(layers).denied == {"github": [f"the organization {ORG}"]}


def test_what_cannot_be_read_is_refused_in_a_sentence(monkeypatch) -> None:
    def refused(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 503, "down", {}, None)

    monkeypatch.setattr(module.urllib.request, "urlopen", refused)
    with pytest.raises(PermissionsUnavailable, match="IAM at http://iam.test answered 503"):
        read_layers("http://iam.test", _jwt(USER))
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda request, timeout: io.BytesIO(b'{"success": true}'))
    with pytest.raises(PermissionsUnavailable, match="no list of layers"):
        read_layers("http://iam.test", _jwt(USER))
    with pytest.raises(PermissionsUnavailable, match="names no account"):
        read_layers("http://iam.test", "an-api-key")
    with pytest.raises(PermissionsUnavailable, match="http\\(s\\)"):
        read_layers("ftp://iam.test", _jwt(USER))
    with pytest.raises(PermissionsUnavailable, match="no credential"):
        read_layers("http://iam.test", "", account=USER)
