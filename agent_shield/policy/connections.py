# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a connection works on, pinned at layers: one company per team.

A layer may pin a setting of a connection the gateway's toolsets use,
whoever's connection it is. Today one connection and one setting:

    {"connectionSettings": {"odoo": {"company": "Sample Company A"}}}

The company is a name (1 to 128 characters, trimmed) or a positive id. The
rule is an organization's, a team's or an agent's (:data:`CONNECTION_SETTINGS_SCOPES`):
a person's own layer never chooses the company an agent of their organization
works in.

It only narrows: an inner layer names the company its outer layer names, or
none. Two pins are the same when they are one id, or one name with case
aside (:func:`same_setting`); a name and an id are not the same pin, since
only the connection knows whether they meet. :func:`pinned_setting` resolves
the pin across the layers of a session (outermost first): the pin, ``None``
when no layer pins it, or :class:`SettingsDisagree` when two pin it
differently: refused, never picked. A session pinned to a company works in
it alone: listing companies answers only it, a switch is refused, another
company's record is refused like an unknown one.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: The rule's name in a layer.
CONNECTION_SETTINGS_RULE = "connectionSettings"
#: The settings a layer may pin, by connection.
CONNECTION_SETTINGS: Mapping[str, tuple[str, ...]] = {"odoo": ("company",)}
#: The layers that may hold the rule: never a person's own.
CONNECTION_SETTINGS_SCOPES: tuple[str, ...] = ("organization", "team", "agent")
#: The longest company name a pin holds.
SETTING_MAX = 128


class ConnectionSettingsRefused(ValueError):
    """A `connectionSettings` rule that cannot be kept, said in a sentence."""


class SettingsDisagree(ValueError):
    """Two layers pin one connection's setting to different values: nothing is picked."""


def connection_settings_rule(value: Any, scope: str | None = None) -> dict[str, dict[str, Any]]:
    """The rule as it is kept, or :class:`ConnectionSettingsRefused` in a sentence.

    An object of known connections, each an object of its known settings; a
    company is a non-empty name (trimmed, at most :data:`SETTING_MAX`
    characters) or a positive id. Refused on a layer that may not hold it.
    """
    rule = CONNECTION_SETTINGS_RULE
    if scope is not None and scope not in CONNECTION_SETTINGS_SCOPES:
        raise ConnectionSettingsRefused(
            f"'{rule}' is an organization's, a team's or an agent's: "
            "a person's own layer does not choose what a connection works on"
        )
    if not isinstance(value, Mapping) or not value:
        raise ConnectionSettingsRefused(f"'{rule}' must be an object naming a connection, such as odoo")
    kept_rule: dict[str, dict[str, Any]] = {}
    for server, settings in value.items():
        known = CONNECTION_SETTINGS.get(str(server))
        if known is None:
            raise ConnectionSettingsRefused(
                f"'{rule}' names {server!r}; the connections it pins are " + ", ".join(sorted(CONNECTION_SETTINGS))
            )
        if not isinstance(settings, Mapping) or not settings:
            raise ConnectionSettingsRefused(f"'{rule}.{server}' must be an object of its settings: {', '.join(known)}")
        kept: dict[str, Any] = {}
        for key, setting in settings.items():
            if key not in known:
                raise ConnectionSettingsRefused(f"'{rule}.{server}' has no setting {key!r}; it has {', '.join(known)}")
            kept[key] = _setting(setting, f"'{rule}.{server}.{key}'")
        kept_rule[str(server)] = kept
    return kept_rule


def _setting(setting: Any, where: str) -> str | int:
    """A company as it is kept: a positive id, or a name trimmed to 1 to :data:`SETTING_MAX` characters."""
    if isinstance(setting, bool) or not isinstance(setting, (int, str)):
        raise ConnectionSettingsRefused(f"{where} is a company's name or its id")
    if isinstance(setting, int):
        if setting < 1:
            raise ConnectionSettingsRefused(f"{where} as an id is a positive number")
        return setting
    name = setting.strip()
    if not name or len(name) > SETTING_MAX:
        raise ConnectionSettingsRefused(f"{where} as a name is 1 to {SETTING_MAX} characters")
    return name


def is_setting_id(text: str) -> bool:
    """Whether a pin written as text is an id: the digits 0 to 9 and nothing else."""
    return text.isascii() and text.isdigit()


def _setting_key(value: Any) -> tuple[str, Any]:
    # `settingKey` in `src/connections.ts` gives the same for the same text.
    if isinstance(value, int) and not isinstance(value, bool):
        return ("id", value)
    text = str(value).strip()
    return ("id", int(text)) if is_setting_id(text) else ("name", text.casefold())


def same_setting(left: Any, right: Any) -> bool:
    """Whether two pins name the same thing as written: one id, or one name with case aside.

    A name and an id are never the same pin. A name written only of digits is read as an id.
    """
    return _setting_key(left) == _setting_key(right)


def pinned_setting(rules_of_layers: Iterable[Mapping[str, Any] | None], server: str, key: str) -> Any:
    """The value the layers (outermost first) pin one connection's setting to.

    ``None`` when no layer pins it; :class:`SettingsDisagree` when two pin it
    differently. The first layer's spelling is the one returned.
    """
    found: Any = None
    for rules in rules_of_layers:
        settings = (rules or {}).get(CONNECTION_SETTINGS_RULE)
        value = ((settings or {}).get(server) or {}).get(key) if isinstance(settings, Mapping) else None
        if value is None:
            continue
        if found is not None and not same_setting(found, value):
            raise SettingsDisagree(
                f"the policies of this session pin the {server} {key} two different ways, so none is used"
            )
        found = found if found is not None else value
    return found


def pinned_company(rules_of_layers: Iterable[Mapping[str, Any] | None]) -> str | int | None:
    """The Odoo company the layers pin a session to: :func:`pinned_setting` for ``odoo.company``."""
    return pinned_setting(rules_of_layers, "odoo", "company")


def settings_widening(rules: Mapping[str, Any], above: Mapping[str, Any], *, lower: str, level: str) -> list[str]:
    """Every way ``rules`` (the ``lower`` layer) names another setting than ``above`` (its ``level``), in sentences.

    Empty when the lower layer names the same values, or none.
    """
    settings, ceiling_settings = rules.get(CONNECTION_SETTINGS_RULE), above.get(CONNECTION_SETTINGS_RULE)
    if not isinstance(settings, Mapping) or not isinstance(ceiling_settings, Mapping):
        return []
    sentences = []
    for server, values in settings.items():
        for key, value in (values or {}).items():
            ceiling = (ceiling_settings.get(server) or {}).get(key)
            if ceiling is not None and not same_setting(value, ceiling):
                sentences.append(
                    f"'{CONNECTION_SETTINGS_RULE}.{server}.{key}' names another {key} than the {level}'s "
                    f"({ceiling!r}); the {lower} works in the {key} its {level} names, or names none"
                )
    return sentences


__all__ = [
    "CONNECTION_SETTINGS",
    "CONNECTION_SETTINGS_RULE",
    "CONNECTION_SETTINGS_SCOPES",
    "SETTING_MAX",
    "ConnectionSettingsRefused",
    "SettingsDisagree",
    "connection_settings_rule",
    "pinned_company",
    "pinned_setting",
    "same_setting",
    "settings_widening",
]
