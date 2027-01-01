# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The policy layers a person may reach on Datalayer, read and written over HTTP.

A layer is the policy of one subject: an organization, a team, the person
themself, or one agent. IAM keeps them, composes them (each only narrows what
is above it) and decides who may write which: a person their own, a team's
owner the team's, an organization's owner the organization's and its teams',
an agent's owner the agent's. Nobody writes another person's layer: what one
person may do, as its organization decides it, is said by the team they are
in.

An agent runs for one entity: a team (its organization's layer and the
team's apply), an organization (its layer), or a person (their own layer).
Its owner's other memberships do not apply. The agent's own layer is the
innermost: it only narrows what its entity says. The agents a person reaches
are not listed here: one is addressed by its uid.

This module is the client: who the caller is and what they are a member of,
a layer's rules with their version, a write that names the version it
replaces, and what is in force for the caller. The checks here (`checked`)
are the ones that can be made without IAM, so a document is refused before
it is sent; IAM stays the one that decides.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agent_shield.policy import PolicyRefused, parse_policy, purchasing_rule
from agent_shield.policy.connections import ConnectionSettingsRefused, connection_settings_rule
from agent_shield.policy.purchasing import PurchasingRefused

ORGANIZATION = "organization"
TEAM = "team"
PERSONAL = "personal"
AGENT = "agent"
SCOPES = (ORGANIZATION, TEAM, PERSONAL, AGENT)
#: The Shield document's own scope, by the layer that holds it: an agent's says `session`.
SHIELD_SCOPE = {ORGANIZATION: "organization", TEAM: "team", AGENT: "session"}

#: Where IAM is said, and the caller's key.
IAM_URL_ENV = "DATALAYER_IAM_URL"
KEY_ENVS = ("DATALAYER_API_KEY", "DATALAYER_EXTERNAL_TOKEN")

_ROUTE = "/api/iam/v1/mcp-policies/{scope}/{uid}"
_MEMBERSHIPS = "/api/iam/v1/memberships"
_IN_FORCE = "/api/iam/v1/mcp-policies/shield/accounts/{uid}"
_PERMISSIONS = "/api/iam/v1/mcp-policies/agent-permissions/accounts/{uid}"
_AGENT_IN_FORCE = "/api/iam/v1/mcp-policies/shield/agents/{uid}"
_AGENT_PERMISSIONS = "/api/iam/v1/mcp-policies/agent-permissions/agents/{uid}"

#: Every rule a layer may hold, by what its value is.
LIST_RULES = ("toolDenylist", "toolAllowlist", "allowedClients", "allowedProviders", "allowedEnvironments")
WHOLE_CAPS = ("maxCallsPerMinute", "maxConcurrentSandboxes", "storageBytes")
NUMBER_CAPS = ("maxCreditsPerDay", "gpuHoursPerMonth", "sessionMaxHours")
BOOLEAN_RULES = ("ssoAdmitsWithoutConsent",)
DOCUMENT_RULES = (
    "approvalPolicy",
    "environments",
    "agentProtocols",
    "purchasing",
    "shield",
    "skills",
    "guards",
    "connectionSettings",
)
RULES = (*LIST_RULES, *WHOLE_CAPS, *NUMBER_CAPS, *BOOLEAN_RULES, *DOCUMENT_RULES)

#: What each rule says, one line each: `policies rules` prints them.
RULE_SAYS: dict[str, str] = {
    "toolDenylist": "tools nobody under this layer may call",
    "toolAllowlist": "the only tools that may be called (none said: every tool)",
    "approvalPolicy": "per tool, `allow` or `ask` (a person approves each call); `destructiveHint`: all destructive",
    "allowedClients": "the MCP clients admitted, by client id or host",
    "allowedProviders": "the providers a sandbox may be launched on",
    "allowedEnvironments": "the environments agents may run in",
    "maxCallsPerMinute": "tool calls a minute, at most",
    "maxCreditsPerDay": "credits a day, at most",
    "maxConcurrentSandboxes": "sandboxes at once, at most",
    "gpuHoursPerMonth": "GPU hours a month, at most",
    "storageBytes": "bytes of storage, at most",
    "sessionMaxHours": "hours a sign-in lasts, at most",
    "ssoAdmitsWithoutConsent": "whether single sign-on admits a member without the consent page",
    "environments": "what a custom environment may be built from: bases, indexes, registries, packages, licenses, scan",
    "agentProtocols": "which agent protocols are on, and their terms",
    "purchasing": "what agents may buy: budget, suppliers, within budget, over budget (organization only)",
    "shield": "the Shield's document: rules, limits, network, MCP servers, harnesses, firewall, rate limits, AARM",
    "skills": "skills denied, and the only ones allowed",
    "guards": "guards required, and those turned off",
    "connectionSettings": "what a connection works on: the one Odoo company (name or id); not a person's layer",
}


class LayerRefused(ValueError):
    """A layer's document, or a word about it, that cannot be kept: said in a sentence."""


class LayersUnavailable(RuntimeError):
    """IAM did not answer, or refused: said in a sentence."""

    def __init__(self, sentence: str, status: int = 0) -> None:
        super().__init__(sentence)
        self.status = status


@dataclass(frozen=True)
class Subject:
    """Whose layer: an organization, a team, the caller, or an agent."""

    scope: str
    uid: str
    handle: str = ""
    name: str = ""
    roles: tuple[str, ...] = ()
    organization_uid: str = ""
    #: Whether the caller may write this layer, as far as their roles say.
    writes: bool = False

    @property
    def label(self) -> str:
        return self.handle or self.name or self.uid


@dataclass(frozen=True)
class Layer:
    """A subject's rules as IAM keeps them; `version` 0 when nobody wrote one."""

    subject: Subject
    rules: dict[str, Any] = field(default_factory=dict)
    version: int = 0

    @property
    def written(self) -> bool:
        return self.version > 0


def credentials(iam_url: str = "", token: str = "") -> tuple[str, str]:
    """IAM's URL and the caller's key: as given, then the environment, then the Datalayer CLI's sign-in."""
    url = (iam_url or os.environ.get(IAM_URL_ENV) or "").strip()
    key = (token or next((os.environ[name] for name in KEY_ENVS if os.environ.get(name)), "")).strip()
    if not url or not key:
        try:
            from datalayer_core.client.client import DatalayerClient
        except ImportError:
            DatalayerClient = None  # type: ignore[assignment,misc]  # noqa: N806
        if DatalayerClient is not None:
            client = DatalayerClient()
            url = url or str(getattr(getattr(client, "urls", None), "iam_url", "") or "")
            key = key or str(client._get_api_key() or "")
    if not url:
        raise LayerRefused(f"where IAM is must be said: --iam-url or {IAM_URL_ENV}")
    if not url.startswith(("https://", "http://")):
        raise LayerRefused(f"IAM's URL is http(s), not {url!r}")
    if not key:
        raise LayerRefused(f"nobody is signed in: sign in with the Datalayer CLI, or set {KEY_ENVS[0]}")
    return url.rstrip("/"), key


def _document(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise LayerRefused(f"{where} is a mapping, not {type(value).__name__}")
    return value


def _list(key: str, value: Any, _scope: str) -> Any:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise LayerRefused(f"{key} is a list of names")
    return value


def _whole(key: str, value: Any, _scope: str) -> Any:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise LayerRefused(f"{key} is a whole number, 1 or more (no cap: leave it out)")
    return value


def _number(key: str, value: Any, _scope: str) -> Any:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise LayerRefused(f"{key} is a number above 0 (no cap: leave it out)")
    return value


def _boolean(key: str, value: Any, _scope: str) -> Any:
    if not isinstance(value, bool):
        raise LayerRefused(f"{key} is true or false")
    return value


def _approvals(key: str, value: Any, _scope: str) -> Any:
    for tool, mode in _document(value, key).items():
        if mode not in ("allow", "ask"):
            raise LayerRefused(f"approvalPolicy says allow or ask for {tool}, not {mode!r} (deny: toolDenylist)")
    return value


def _purchasing(_key: str, value: Any, scope: str) -> Any:
    if scope != ORGANIZATION:
        raise LayerRefused("the purchasing rule is the organization's: a team, a person or an agent has none")
    try:
        return purchasing_rule(value)
    except PurchasingRefused as refused:
        raise LayerRefused(str(refused)) from None


def _shield(key: str, value: Any, scope: str) -> Any:
    if scope not in SHIELD_SCOPE:
        raise LayerRefused("a Shield policy is an organization's, a team's or an agent's: a person's layer has none")
    said, expected = _document(value, key).get("scope"), SHIELD_SCOPE[scope]
    if said != expected:
        raise LayerRefused(f"the {scope}'s Shield policy says `scope: {expected}`, not {said!r}")
    try:
        parse_policy(dict(value), f"the {scope}'s Shield policy")
    except PolicyRefused as refused:
        raise LayerRefused(str(refused)) from None
    return value


def _connection_settings(_key: str, value: Any, scope: str) -> Any:
    try:
        return connection_settings_rule(value, scope)
    except ConnectionSettingsRefused as refused:
        raise LayerRefused(str(refused)) from None


def _mapping(key: str, value: Any, _scope: str) -> Any:
    return _document(value, key)


_CHECKS = {
    **dict.fromkeys(LIST_RULES, _list),
    **dict.fromkeys(WHOLE_CAPS, _whole),
    **dict.fromkeys(NUMBER_CAPS, _number),
    **dict.fromkeys(BOOLEAN_RULES, _boolean),
    **dict.fromkeys(DOCUMENT_RULES, _mapping),
    "approvalPolicy": _approvals,
    "purchasing": _purchasing,
    "shield": _shield,
    "connectionSettings": _connection_settings,
}


def checked(rules: Any, scope: str) -> dict[str, Any]:
    """A layer's rules as they may be sent, or `LayerRefused`: what can be told without IAM."""
    if scope not in SCOPES:
        raise LayerRefused(f"a layer is one of {', '.join(SCOPES)}, not {scope!r}")
    out: dict[str, Any] = {}
    for key, value in _document(rules, "a layer").items():
        if key not in _CHECKS:
            raise LayerRefused(f"{key!r} is not a rule of a layer: `policies rules` lists them")
        out[key] = _CHECKS[key](key, value, scope)
    return out


class Layers:
    """IAM's policy layers, with the caller's key."""

    def __init__(self, iam_url: str, token: str, *, timeout: float = 15.0) -> None:
        if not iam_url.startswith(("https://", "http://")):
            raise LayerRefused(f"IAM's URL is http(s), not {iam_url!r}")
        if not token:
            raise LayerRefused("a key is needed to reach the policy layers")
        self.iam_url = iam_url.rstrip("/")
        self._token = token
        self.timeout = timeout

    def _call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        """The answer's status and JSON; a 404 is an answer, every other refusal a sentence."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(  # noqa: S310 - the scheme is checked at construction: http(s) only
            self.iam_url + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as answer:  # noqa: S310 - http(s) only
                status, text = answer.status, answer.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return 404, None
            raise LayersUnavailable(_refusal(error, method, path), error.code) from None
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            reason = getattr(error, "reason", None) or error
            raise LayersUnavailable(f"IAM at {self.iam_url} could not be reached ({reason})") from None
        try:
            return status, json.loads(text) if text else {}
        except ValueError:
            raise LayersUnavailable(f"IAM at {self.iam_url} answered something that is not JSON") from None

    def subjects(self) -> list[Subject]:
        """The caller, then their organizations, then their teams: every layer they may read."""
        status, answer = self._call("GET", _MEMBERSHIPS)
        if status == 404 or not isinstance(answer, Mapping):
            raise LayersUnavailable("IAM did not say who is signed in")
        profile = answer.get("profile") if isinstance(answer.get("profile"), Mapping) else {}
        me = str(profile.get("uid") or "")
        if not me:
            raise LayersUnavailable("IAM did not say who is signed in")
        found = [
            Subject(
                PERSONAL, me, str(profile.get("handle") or profile.get("handle_s") or ""), roles=("you",), writes=True
            )
        ]
        members = [m for m in answer.get("memberships") or [] if isinstance(m, Mapping)]
        owned = set()
        for kind in (ORGANIZATION, TEAM):
            for member in members:
                if str(member.get("type") or "").lower() != kind:
                    continue
                roles = tuple(str(role) for role in member.get("roles_ss") or member.get("roles") or ())
                uid, parent = str(member.get("uid") or ""), str(member.get("organization_uid") or "")
                if kind == ORGANIZATION and "organization_owner" in roles:
                    owned.add(uid)
                found.append(
                    Subject(
                        kind,
                        uid,
                        str(member.get("handle") or ""),
                        str(member.get("name") or ""),
                        roles,
                        parent if kind == TEAM else "",
                        writes=(kind == ORGANIZATION and uid in owned)
                        or (kind == TEAM and ("team_owner" in roles or parent in owned)),
                    )
                )
        return found

    def read(self, subject: Subject) -> Layer:
        status, answer = self._call("GET", _path(subject))
        if status == 404 or not isinstance(answer, Mapping):
            return Layer(subject)
        rules = {key: value for key, value in answer.items() if key in RULES}
        return Layer(subject, rules, int(answer.get("version") or 0))

    def write(self, subject: Subject, rules: Mapping[str, Any], *, replaces: int) -> int:
        """Keep `rules` as the subject's whole layer, replacing version `replaces`; the new version."""
        sent = checked(rules, subject.scope)
        query = f"?expected_version={replaces}" if replaces else ""
        status, answer = self._call("PUT", _path(subject) + query, sent)
        if status == 404:
            raise LayersUnavailable(f"IAM knows no {subject.scope} {subject.label}", 404)
        policy = (
            answer.get("policy") if isinstance(answer, Mapping) and isinstance(answer.get("policy"), Mapping) else {}
        )
        return int(policy.get("version") or 0)

    def remove(self, subject: Subject, *, replaces: int) -> bool:
        """Remove the subject's layer as read at version `replaces`; whether there was one.

        IAM refuses (409) when somebody changed the layer since it was read, as `write` is refused.
        A layer read absent (version 0) is not removed: nothing is sent, so one another owner
        created since is never deleted by somebody who never saw it.
        """
        if not replaces:
            return False
        status, _ = self._call("DELETE", _path(subject) + f"?expected_version={replaces}")
        return status != 404

    def in_force(self, account_uid: str) -> dict[str, Any]:
        """What applies to the account: the Shield documents and the permission layers, strictest first."""
        return self._in_force(_IN_FORCE, _PERMISSIONS, account_uid)

    def in_force_for_agent(self, agent_uid: str) -> dict[str, Any]:
        """What applies to the agent: its entity's layers then its own, the Shield documents and permission layers."""
        return self._in_force(_AGENT_IN_FORCE, _AGENT_PERMISSIONS, agent_uid)

    def _in_force(self, shield_route: str, permissions_route: str, uid: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(uid, safe="")
        _, shield = self._call("GET", shield_route.format(uid=quoted))
        _, permissions = self._call("GET", permissions_route.format(uid=quoted))
        return {
            "shield": list((shield or {}).get("policies") or []),
            "permissions": list((permissions or {}).get("layers") or []),
        }


def _path(subject: Subject) -> str:
    return _ROUTE.format(scope=subject.scope, uid=urllib.parse.quote(subject.uid, safe=""))


def _refusal(error: urllib.error.HTTPError, method: str, path: str) -> str:
    """IAM's own words when it gives some, the status otherwise."""
    try:
        said = json.loads(error.read().decode("utf-8"))
    except (ValueError, OSError):
        said = {}
    detail = said.get("detail") or said.get("message") if isinstance(said, Mapping) else ""
    if error.code == 409:
        return "somebody changed this layer meanwhile: read it again, then make the change"
    if error.code in (401, 403) and not detail:
        detail = "this key may not do that"
    return str(detail) if detail else f"IAM answered {error.code} to {method} {path.split('?')[0]}"


__all__ = [
    "AGENT",
    "IAM_URL_ENV",
    "KEY_ENVS",
    "ORGANIZATION",
    "PERSONAL",
    "RULES",
    "RULE_SAYS",
    "SCOPES",
    "SHIELD_SCOPE",
    "TEAM",
    "Layer",
    "LayerRefused",
    "Layers",
    "LayersUnavailable",
    "Subject",
    "checked",
    "credentials",
]
