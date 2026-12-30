# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A conversation's switches: its MCP tools and its skills, on, off, or asked first, for that conversation alone.

An agent is shared by several conversations, so what one of them switches is
never the agent's state: it is kept with the conversation and read at its
turns. Only what the host offers is switched (:class:`Offered`): an MCP
server that runs and the tools it lists, a skill that is active. Anything
else is refused in a sentence (:class:`SwitchRefused`), and nothing is
half-switched.

What a decision reads of them tightens only: a tool switched off is not
called (:func:`switched_off`), and a tool a person said must ask asks
whatever its class (:func:`must_ask`). A switch never lets a call go on
unasked: that is an approval's, bound and visible
(:mod:`agent_shield.approvals`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

#: The kinds of switch, as a page sends them.
SWITCH_KINDS = (
    "server",
    "tool",
    "tool_approval",
    "skill",
    "skills",
    "skill_approval",
    "codemode",
)


class SwitchRefused(Exception):
    """A switch that is not taken, with its status and its sentence."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Offered:
    """What a conversation may switch: the running servers with their tools, the active skills."""

    servers: Mapping[str, frozenset[str]] = field(default_factory=dict)
    skills: frozenset[str] = frozenset()


def _bare(ref: Any) -> str:
    return str(ref or "").split(":", 1)[0].strip()


def _flag(said: Mapping[str, Any], name: str, kind: str) -> bool:
    value = said.get(name)
    if not isinstance(value, bool):
        article = "An" if kind[0] in "aeiou" else "A"
        raise SwitchRefused(422, f"{article} {kind} switch says {name}, true or false.")
    return value


def _named(said: Mapping[str, Any], name: str, kind: str) -> str:
    value = _bare(said.get(name))
    if not value:
        article = "An" if kind[0] in "aeiou" else "A"
        raise SwitchRefused(422, f"{article} {kind} switch names its {name}.")
    return value


@dataclass
class ConversationSwitches:
    """What one conversation switched: only what it switched, the rest as the agent has it."""

    mcp_tools: dict[str, set[str]] = field(default_factory=dict)
    """The tools on, by server, for the servers it switched."""
    mcp_approved: dict[str, set[str]] = field(default_factory=dict)
    """The tools approved, by server, for the servers whose approvals it switched."""
    mcp_asked: dict[str, set[str]] = field(default_factory=dict)
    """The tools it said must ask, by server: over the read-only default."""
    skills: dict[str, bool] = field(default_factory=dict)
    skills_approved: dict[str, bool] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """What a page is answered: the switches, in lists."""
        return {
            "mcp_tools": {k: sorted(v) for k, v in self.mcp_tools.items()},
            "mcp_approved": {k: sorted(v) for k, v in self.mcp_approved.items()},
            "mcp_asked": {k: sorted(v) for k, v in self.mcp_asked.items() if v},
            "skills": dict(self.skills),
            "skills_approved": dict(self.skills_approved),
        }

    def _server(self, offered: Offered, server: str) -> frozenset[str]:
        tools = offered.servers.get(server)
        if tools is None:
            raise SwitchRefused(
                422,
                f"{server} is not running here: there is nothing of it to switch.",
            )
        return tools

    def _tool(self, offered: Offered, server: str, tool: str) -> None:
        if tool not in self._server(offered, server):
            raise SwitchRefused(422, f"{server} has no tool {tool}.")

    @staticmethod
    def _skill(offered: Offered, skill: str) -> None:
        if skill not in offered.skills:
            raise SwitchRefused(422, f"{skill} is not a skill offered here.")

    def switch(self, said: Mapping[str, Any], offered: Offered) -> None:  # noqa: C901
        """Take one switch, checked whole before anything changes.

        Raises
        ------
        SwitchRefused
            For what is not offered, or a switch that is not one.
        """
        kind = said.get("kind") if isinstance(said, Mapping) else None
        if kind not in SWITCH_KINDS:
            raise SwitchRefused(422, f"A switch is one of {', '.join(SWITCH_KINDS)}.")
        if kind == "codemode":
            raise SwitchRefused(
                422,
                "Codemode is the agent's: it is not switched for one conversation.",
            )
        if kind == "server":
            server = _named(said, "server", kind)
            tools = self._server(offered, server)
            enabled = _flag(said, "enabled", kind)
            self.mcp_tools[server] = set(tools) if enabled else set()
            self._approvals_follow(server)
        elif kind == "tool":
            server = _named(said, "server", kind)
            tool = _named(said, "tool", kind)
            self._tool(offered, server, tool)
            enabled = _flag(said, "enabled", kind)
            on = set(self.mcp_tools.get(server, offered.servers[server]))
            if enabled:
                on.add(tool)
            else:
                on.discard(tool)
            self.mcp_tools[server] = on
            self._approvals_follow(server)
        elif kind == "tool_approval":
            server = _named(said, "server", kind)
            tool = _named(said, "tool", kind)
            self._tool(offered, server, tool)
            approved = _flag(said, "approved", kind)
            approved_here = self.mcp_approved.setdefault(server, set())
            asked_here = self.mcp_asked.setdefault(server, set())
            if approved:
                approved_here.add(tool)
                asked_here.discard(tool)
            else:
                approved_here.discard(tool)
                asked_here.add(tool)
        elif kind == "skill":
            skill = _named(said, "skill", kind)
            self._skill(offered, skill)
            self.skills[skill] = _flag(said, "enabled", kind)
        elif kind == "skills":
            named = said.get("skills")
            if not isinstance(named, list) or not named:
                raise SwitchRefused(422, "A skills switch names its skills.")
            ids = [_bare(each) for each in named]
            for skill in ids:
                self._skill(offered, skill)
            enabled = _flag(said, "enabled", kind)
            for skill in ids:
                self.skills[skill] = enabled
        else:
            skill = _named(said, "skill", kind)
            self._skill(offered, skill)
            self.skills_approved[skill] = _flag(said, "approved", kind)

    def _approvals_follow(self, server: str) -> None:
        """A tool switched off is no longer approved."""
        if server in self.mcp_approved:
            self.mcp_approved[server] &= self.mcp_tools.get(server, set())


def switched_off(switched: ConversationSwitches | None, server: str, tool: str) -> bool:
    """Whether the conversation switched a server's tool off."""
    if switched is None or server not in switched.mcp_tools:
        return False
    return tool not in switched.mcp_tools[server]


def must_ask(switched: ConversationSwitches | None, server: str, tool: str) -> bool:
    """Whether the conversation said a server's tool asks first, whatever its class."""
    return switched is not None and tool in switched.mcp_asked.get(server, ())


def skill_off(switched: ConversationSwitches | None, skill: str) -> bool:
    """Whether the conversation switched a skill off."""
    return switched is not None and switched.skills.get(skill) is False


def enabled_tools(switched: ConversationSwitches | None, by_server: Mapping[str, list[str]]) -> dict[str, list[str]]:
    """An agent's tools on by server, as a conversation switched them.

    A switch only takes away: what comes back is within ``by_server`` — the
    agent's own tools, in their order. A tool or a server the agent was not
    given is never added, whatever the conversation holds.
    """
    result = {server: list(tools) for server, tools in by_server.items()}
    if switched is None:
        return result
    for server, on in switched.mcp_tools.items():
        if server not in result:
            continue
        kept = [tool for tool in result[server] if tool in on]
        if kept:
            result[server] = kept
        else:
            del result[server]
    return result


__all__ = [
    "SWITCH_KINDS",
    "ConversationSwitches",
    "Offered",
    "SwitchRefused",
    "enabled_tools",
    "must_ask",
    "skill_off",
    "switched_off",
]
