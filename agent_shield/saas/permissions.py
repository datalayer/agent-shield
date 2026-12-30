# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Which skills an agent may load and which guards must run, as its organization, teams and person say.

IAM stores two rules in each policy layer (organization, team, personal,
and an agent's own):

- ``skills``: ``{"deny": [ids], "allow": [ids] | null}``; ``deny`` withholds
  skills, ``allow``, when a list, is the only set admitted at that level;
- ``guards``: ``{"required": [ids], "disabled": [ids]}``; a required guard
  runs on every agent under that level whatever its spec says, a disabled
  one is turned off.

Every level only narrows, and the effective result
(:class:`EffectivePermissions`) is: denied = every level's ``deny`` and
anything outside any level's ``allow`` list; required = the union of
``required``; disabled = the union of ``disabled`` minus anything required at
any level.

:func:`read_layers` reads them from IAM for an account, or — named an agent —
for that agent: the layers of the one entity it is run as, then its own, the
innermost, which only narrows; a refusal there is never a reason to read the
account's. A host reads them when an agent is made and when a session
starts, never on a tool call. **Fail closed:** layers that cannot be read
are :class:`PermissionsUnavailable`, a sentence: the agent is not made, the
session not started.

This module imports the standard library and :mod:`agent_shield.saas.tokens`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .tokens import account_of_token

#: IAM's route for the layers in force for an account.
_ACCOUNT_PATH = "/api/iam/v1/mcp-policies/agent-permissions/accounts/{account_uid}"
#: IAM's route for the layers in force for one agent: its entity's, then its own.
_AGENT_PATH = "/api/iam/v1/mcp-policies/agent-permissions/agents/{agent_uid}"

#: The levels, strictest first: what a level above says, a level below cannot undo.
#: The agent's own layer is the innermost: it only narrows.
LEVELS = ("organization", "team", "personal", "agent")

_SKILLS_FIELDS = ("deny", "allow")
_GUARDS_FIELDS = ("required", "disabled")


class PermissionsUnavailable(RuntimeError):
    """The skills and guards rules cannot be read: nothing is made without them."""


def permissions_path(*, account: str = "", agent: str = "") -> str:
    """IAM's path for the layers of an agent when named, else of an account."""
    if agent:
        return _AGENT_PATH.format(agent_uid=urllib.parse.quote(agent, safe=""))
    return _ACCOUNT_PATH.format(account_uid=urllib.parse.quote(account, safe=""))


def skill_id(ref: Any) -> str:
    """A skill's id without its version (``github:0.0.1`` is ``github``)."""
    if isinstance(ref, Mapping):
        ref = ref.get("id") or ref.get("name") or ""
    elif not isinstance(ref, str):
        ref = getattr(ref, "id", None) or getattr(ref, "name", None) or ""
    base, _, version = str(ref).strip().rpartition(":")
    return base.strip() if base and "." in version else str(ref).strip()


@dataclass(frozen=True)
class Layer:
    """One level's ``skills`` and ``guards`` rules."""

    scope: str
    subject: str
    deny: tuple[str, ...] = ()
    allow: tuple[str, ...] | None = None
    required: tuple[str, ...] = ()
    disabled: tuple[str, ...] = ()

    @property
    def level(self) -> str:
        """How a sentence names it: ``the organization 01H…``, ``the personal policy``."""
        if self.scope == "personal":
            return "the personal policy"
        return f"the {self.scope} {self.subject}"


def _ids(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) and item.strip() for item in value):
        raise PermissionsUnavailable(
            f"IAM served {where} that is not a list of ids: the agent permissions cannot be read"
        )
    return tuple(dict.fromkeys(skill_id(item) if where.startswith("'skills") else item.strip() for item in value))


def _fields(value: Any, name: str, known: tuple[str, ...], scope: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping) or any(key not in known for key in value):
        raise PermissionsUnavailable(
            f"IAM served a {scope}'s {name!r} that cannot be read: the agent permissions cannot be read"
        )
    return value


def layer_of(served: Mapping[str, Any]) -> Layer:
    """One layer as IAM serves it (``scope``, ``subject``, ``skills``, ``guards``)."""
    scope = str(served.get("scope") or "")
    if scope not in LEVELS:
        raise PermissionsUnavailable(
            f"IAM served a layer of no known level ({scope!r}): the agent permissions cannot be read"
        )
    skills = _fields(served.get("skills"), "skills", _SKILLS_FIELDS, scope)
    guards = _fields(served.get("guards"), "guards", _GUARDS_FIELDS, scope)
    allow = skills.get("allow")
    return Layer(
        scope=scope,
        subject=str(served.get("subject") or ""),
        deny=_ids(skills.get("deny") or [], "'skills.deny'"),
        allow=None if allow is None else _ids(allow, "'skills.allow'"),
        required=_ids(guards.get("required") or [], "'guards.required'"),
        disabled=_ids(guards.get("disabled") or [], "'guards.disabled'"),
    )


@dataclass(frozen=True)
class EffectivePermissions:
    """What a host applies, from every level's rules, each with the levels that said it."""

    layers: tuple[Layer, ...] = ()

    def skill_refusal(self, skill: Any) -> str | None:
        """Why a skill is withheld, in a sentence naming the level; ``None`` when it is admitted.

        The strictest level that withholds it: one that denies it, else one
        whose allow list leaves it out.
        """
        name = skill_id(skill)
        if not name:
            return None
        for layer in self.layers:
            if name in layer.deny:
                return f"The skill {name} is withheld: {layer.level} denies it."
            if layer.allow is not None and name not in layer.allow:
                return f"The skill {name} is withheld: it is outside {layer.level}'s allow list."
        return None

    @property
    def denied(self) -> dict[str, list[str]]:
        """Every skill a level denies, with the levels that deny it."""
        found: dict[str, list[str]] = {}
        for layer in self.layers:
            for name in layer.deny:
                found.setdefault(name, []).append(layer.level)
        return found

    @property
    def allow_lists(self) -> list[tuple[str, tuple[str, ...]]]:
        """Each level's allow list: a skill outside any of them is withheld."""
        return [(layer.level, layer.allow) for layer in self.layers if layer.allow is not None]

    @property
    def required(self) -> dict[str, list[str]]:
        """Every guard a level requires, with the levels that require it."""
        found: dict[str, list[str]] = {}
        for layer in self.layers:
            for guard in layer.required:
                found.setdefault(guard, []).append(layer.level)
        return found

    @property
    def disabled(self) -> dict[str, list[str]]:
        """Every guard a level disables and none requires, with the levels that disable it."""
        required = self.required
        found: dict[str, list[str]] = {}
        for layer in self.layers:
            for guard in layer.disabled:
                if guard not in required:
                    found.setdefault(guard, []).append(layer.level)
        return found

    def withhold(self, skills: Iterable[Any]) -> tuple[list[Any], dict[str, str]]:
        """The skills kept, as given, and those withheld by id with their sentence."""
        kept: list[Any] = []
        withheld: dict[str, str] = {}
        for skill in skills:
            sentence = self.skill_refusal(skill)
            if sentence is None:
                kept.append(skill)
            else:
                withheld[skill_id(skill)] = sentence
        return kept, withheld

    def to_json(self) -> dict[str, Any]:
        return {
            "skills": {
                "denied": self.denied,
                "allowLists": [{"level": level, "allow": list(allow)} for level, allow in self.allow_lists],
            },
            "guards": {"required": self.required, "disabled": self.disabled},
            "levels": [layer.level for layer in self.layers],
        }


#: No level says anything: every skill is admitted, no guard is required or disabled.
NO_PERMISSIONS = EffectivePermissions()


def effective_permissions(served: Iterable[Mapping[str, Any]]) -> EffectivePermissions:
    """The effective rules of the layers IAM served, strictest level first."""
    layers = [layer_of(item) for item in served]
    layers.sort(key=lambda layer: LEVELS.index(layer.scope))
    return EffectivePermissions(tuple(layers))


def read_layers(
    iam_url: str,
    credential: str,
    account: str = "",
    *,
    agent: str = "",
    timeout: float = 10.0,
) -> list[Mapping[str, Any]]:
    """The layers IAM serves for an agent when named, else for an account (the credential's when unsaid).

    Raises
    ------
    PermissionsUnavailable
        IAM answered with an error, could not be reached, or answered no layers.
    """
    if not credential:
        raise PermissionsUnavailable("The agent permissions cannot be read: no credential is held to ask IAM with")
    if not agent:
        account = account or account_of_token(credential)
        if not account:
            raise PermissionsUnavailable(
                "The agent permissions cannot be read: the token names no account, so IAM cannot be asked for them"
            )
    path = permissions_path(account=account, agent=agent)
    iam_url = iam_url.strip().rstrip("/")
    if not iam_url.startswith(("https://", "http://")):
        raise PermissionsUnavailable(f"The agent permissions cannot be read: IAM's URL is http(s), not {iam_url!r}")
    request = urllib.request.Request(  # noqa: S310 - http(s) only, checked above
        iam_url + path, headers={"Authorization": f"Bearer {credential}", "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:  # noqa: S310 - http(s) only, checked above
            body = json.loads(answer.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise PermissionsUnavailable(
            f"The agent permissions cannot be read: IAM at {iam_url} answered {error.code} to {path}"
        ) from None
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as error:
        reason = getattr(error, "reason", None) or error
        raise PermissionsUnavailable(
            f"The agent permissions cannot be read: IAM at {iam_url} could not be reached ({reason})"
        ) from None
    layers = body.get("layers") if isinstance(body, Mapping) else None
    if not isinstance(layers, list) or not all(isinstance(item, Mapping) for item in layers):
        raise PermissionsUnavailable(
            f"The agent permissions cannot be read: IAM at {iam_url} answered no list of layers"
        )
    return layers


__all__ = [
    "LEVELS",
    "NO_PERMISSIONS",
    "EffectivePermissions",
    "Layer",
    "PermissionsUnavailable",
    "effective_permissions",
    "layer_of",
    "permissions_path",
    "read_layers",
    "skill_id",
]
