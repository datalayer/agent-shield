# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Per tool, per person: *allow*, *ask* or *deny*, said at layers.

An MCP gateway decides each tool call from the layers that govern the
caller, in the order they narrow: the organization's, its team's, the
person's own, then the agent's own when the call is an agent's
(:func:`tool_layers`). An agent runs for one entity (a team, an organization
or a person), and only that entity's layers apply, then the agent's: its
owner's other memberships do not. Each layer is a small document of tool
rules:

    {
      "toolDenylist": ["odoo_accounting_post_journal_entry"],
      "toolAllowlist": ["odoo_accounting_get_invoice", "odoo_accounting_create_draft_journal_entry"],
      "approvalPolicy": {"odoo_accounting_create_draft_journal_entry": "ask", "destructiveHint": "ask"}
    }

- a tool on a layer's ``toolDenylist``, or left out of its non-empty
  ``toolAllowlist``, is **denied** by that layer;
- a tool its ``approvalPolicy`` names is **asked about** (``ask``) or
  **allowed** (``allow``); with no entry of its own, a destructive tool is
  asked about when the layer's ``destructiveHint`` sentinel says ``ask``, and
  a per-tool ``allow`` lifts that layer's own sentinel;
- anything else the layer does not say.

The strictest word of the layers wins (*deny*, then *ask*, then *allow*),
credited to the first layer that said it (:func:`tool_verdict`): a refusal
anywhere is a refusal, and a lower layer can tighten, never loosen. A tool
no layer names falls to the default (*allow* unless the caller says
otherwise). :func:`edited_rules` changes one tool's word in a layer and
nothing else; :func:`layer_tools` lists a layer's words by tool.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .model import Verdict

#: The layers, as :func:`tool_layers` names them.
LEVEL_ORGANIZATION = "organization"
LEVEL_TEAM = "team"
LEVEL_PERSONAL = "personal"
LEVEL_AGENT = "agent"
TOOL_LEVELS: tuple[str, ...] = (LEVEL_PERSONAL, LEVEL_ORGANIZATION, LEVEL_TEAM, LEVEL_AGENT)
#: The levels in the order they narrow: each only tightens what the ones before it say.
LEVELS_STRICTEST_FIRST: tuple[str, ...] = (LEVEL_ORGANIZATION, LEVEL_TEAM, LEVEL_PERSONAL, LEVEL_AGENT)

#: What a layer says of one tool; ``inherit`` clears its word (:func:`edited_rules`).
TOOL_DECISIONS: tuple[Verdict, ...] = ("allow", "ask", "deny")
INHERIT = "inherit"
#: The strictest word wins.
TOOL_STRICTNESS: dict[str, int] = {"allow": 0, "ask": 1, "deny": 2}
TOOL_VERBS: dict[str, str] = {"allow": "allows", "ask": "asks about", "deny": "denies"}

#: The layer and rule a tool no layer names is credited to.
DEFAULT_LAYER = "platform"
RULE_DEFAULT = "default"
#: The ``approvalPolicy`` key that asks about every destructive tool.
DESTRUCTIVE_SENTINEL = "destructiveHint"
#: What an ``approvalPolicy`` entry may say.
APPROVAL_MODES: tuple[str, ...] = ("ask", "allow")

#: The keys of a layer :func:`edited_rules` changes; every other key is kept as it is.
_TOOL_RULES = ("toolDenylist", "toolAllowlist", "approvalPolicy")


@dataclass(frozen=True)
class ToolVerdict:
    """One tool's decision, and the layer, subject and rule it came from."""

    decision: Verdict
    layer: str
    rule: str
    detail: str
    #: The layer's subject: the organization's, the team's, the person's or the agent's uid; empty for the default.
    subject: str = ""

    @property
    def reason(self) -> str:
        """``<layer>: <rule>``, what an audit row says."""
        return f"{self.layer}: {self.rule}"

    def to_json(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "layer": self.layer,
            "rule": self.rule,
            "subject": self.subject or None,
            "detail": self.detail,
        }


def tool_layers(
    person_uid: str, *, organization_uid: str = "", team_uid: str = "", agent_uid: str = ""
) -> list[tuple[str, str]]:
    """The layers a call's tool rules come from, in the order they narrow.

    The organization's and its team's when the call is made for an
    organization (a team only within one), then always the person's own,
    then the agent's own when the call is an agent's: the innermost, it only
    narrows.
    """
    layers: list[tuple[str, str]] = []
    if organization_uid:
        layers.append((LEVEL_ORGANIZATION, organization_uid))
        if team_uid:
            layers.append((LEVEL_TEAM, team_uid))
    layers.append((LEVEL_PERSONAL, str(person_uid or "")))
    if agent_uid:
        layers.append((LEVEL_AGENT, agent_uid))
    return layers


def _strings(value: Any) -> set[str]:
    return {str(entry) for entry in value or ()}


def layer_says(
    tool: str, rules: Mapping[str, Any], *, layer: str, subject: str = "", destructive: bool = False
) -> ToolVerdict | None:
    """What one layer decides of one tool, or ``None`` when it says nothing.

    An ``approvalPolicy`` entry other than ``ask`` or ``allow`` raises
    :class:`ValueError`: a word nobody wrote is never read as *allow*.
    """
    if tool in _strings(rules.get("toolDenylist")):
        return ToolVerdict("deny", layer, "toolDenylist", f"{tool!r} is on this {layer}'s denylist", subject)
    allowlist = {entry for entry in _strings(rules.get("toolAllowlist")) if entry.strip()}
    if allowlist and tool not in allowlist:
        return ToolVerdict(
            "deny",
            layer,
            "toolAllowlist",
            f"this {layer} allows only {', '.join(sorted(allowlist))}, and {tool!r} is not among them",
            subject,
        )
    approvals = rules.get("approvalPolicy") or {}
    for name, mode in approvals.items():
        if mode not in APPROVAL_MODES:
            raise ValueError(
                f"this {layer}'s approvalPolicy says {mode!r} of {name!r}; expected one of {', '.join(APPROVAL_MODES)}"
            )
    mode = approvals.get(tool)
    if mode == "ask":
        return ToolVerdict("ask", layer, "approvalPolicy", f"this {layer} asks a person before {tool!r} runs", subject)
    if mode == "allow":
        return ToolVerdict("allow", layer, "approvalPolicy", f"this {layer} lets {tool!r} run without asking", subject)
    if destructive and approvals.get(DESTRUCTIVE_SENTINEL) == "ask":
        return ToolVerdict(
            "ask",
            layer,
            f"approvalPolicy.{DESTRUCTIVE_SENTINEL}",
            f"this {layer} asks a person before any destructive tool runs, and {tool!r} is one",
            subject,
        )
    return None


def tool_verdict(
    tool: str,
    layers: Iterable[tuple[str, str, Mapping[str, Any]]],
    *,
    destructive: bool = False,
    default: Verdict = "allow",
) -> ToolVerdict:
    """The strictest decision of the layers, each ``(layer, subject, rules)``, credited to the first that gave it.

    No layer names the tool: ``default``, credited to :data:`DEFAULT_LAYER`.
    """
    decided: ToolVerdict | None = None
    for name, subject, rules in layers:
        said = layer_says(tool, rules or {}, layer=name, subject=subject, destructive=destructive)
        if said is None:
            continue
        if decided is None or TOOL_STRICTNESS[said.decision] > TOOL_STRICTNESS[decided.decision]:
            decided = said
    if decided is None:
        return ToolVerdict(
            default, DEFAULT_LAYER, RULE_DEFAULT, f"no layer names {tool!r}: the default {TOOL_VERBS[default]} it"
        )
    return decided


def is_destructive(tool: str, annotations: Mapping[str, Any], destructive_tools: Iterable[str] = ()) -> bool:
    """A tool the ``destructiveHint`` sentinel asks about: its own MCP hint, or a list the gateway keeps."""
    return annotations.get("destructiveHint") is True or tool in set(destructive_tools)


def edited_rules(rules: Mapping[str, Any], tool: str, decision: str) -> dict[str, Any]:
    """A layer's rules with one tool's word changed to ``decision`` (or cleared by ``inherit``), and nothing else.

    A tool the layer now allows or asks about is added to its allowlist when it has one.
    """
    if decision not in (*TOOL_DECISIONS, INHERIT):
        raise ValueError(f"a decision is one of {', '.join((*TOOL_DECISIONS, INHERIT))}, not {decision!r}")
    out = dict(rules)
    denied = [entry for entry in map(str, out.get("toolDenylist") or ()) if entry != tool]
    approvals = {str(name): mode for name, mode in (out.get("approvalPolicy") or {}).items() if name != tool}
    allowlist = out.get("toolAllowlist")
    if decision == "deny":
        denied.append(tool)
    elif decision in ("allow", "ask"):
        approvals[tool] = decision
        if allowlist and tool not in allowlist:
            out["toolAllowlist"] = sorted({*map(str, allowlist), tool})
    if denied:
        out["toolDenylist"] = sorted(set(denied))
    else:
        out.pop("toolDenylist", None)
    if approvals:
        out["approvalPolicy"] = approvals
    else:
        out.pop("approvalPolicy", None)
    return out


def layer_tools(rules: Mapping[str, Any]) -> list[dict[str, str]]:
    """One layer's per-tool words, as its document holds them, by tool (the sentinel left out)."""
    tools: dict[str, dict[str, str]] = {}
    for name, mode in sorted((rules.get("approvalPolicy") or {}).items()):
        if name == DESTRUCTIVE_SENTINEL:
            continue
        tools[str(name)] = {"tool": str(name), "decision": str(mode), "rule": "approvalPolicy"}
    for name in sorted(_strings(rules.get("toolDenylist"))):
        tools[name] = {"tool": name, "decision": "deny", "rule": "toolDenylist"}
    return sorted(tools.values(), key=lambda item: item["tool"])


__all__ = [
    "APPROVAL_MODES",
    "DEFAULT_LAYER",
    "DESTRUCTIVE_SENTINEL",
    "INHERIT",
    "LEVELS_STRICTEST_FIRST",
    "LEVEL_AGENT",
    "LEVEL_ORGANIZATION",
    "LEVEL_PERSONAL",
    "LEVEL_TEAM",
    "RULE_DEFAULT",
    "TOOL_DECISIONS",
    "TOOL_LEVELS",
    "TOOL_STRICTNESS",
    "TOOL_VERBS",
    "ToolVerdict",
    "edited_rules",
    "is_destructive",
    "layer_says",
    "layer_tools",
    "tool_layers",
    "tool_verdict",
]
