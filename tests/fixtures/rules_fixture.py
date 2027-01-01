# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The shared cases of an agent's Rules (``rules_cases.json``), read as the engine's inputs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_shield.rules import ActionTables, Forwarding

CASES = json.loads((Path(__file__).parent / "rules_cases.json").read_text(encoding="utf-8"))


@dataclass
class Cond:
    argument: str
    equals: list[Any] = field(default_factory=list)
    includes: list[Any] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)


@dataclass
class Server:
    default: list[str] = field(default_factory=list)
    tools: dict[str, list[str]] = field(default_factory=dict)
    conditions: dict[str, list[Cond]] = field(default_factory=dict)
    signs: dict[str, str] = field(default_factory=dict)


@dataclass
class Conn:
    server: str
    access: str = "write"
    only: list[str] = field(default_factory=list)


@dataclass
class RuleOf:
    action: str
    applies_to: list[str]
    behaviour: str


@dataclass
class Own:
    does: list[str]


@dataclass
class Spec:
    """An agent, as much of it as the engine reads (``RulesSpec``)."""

    mcp_servers: list[Conn] = field(default_factory=list)
    rules: list[RuleOf] = field(default_factory=list)
    tools: dict[str, list[str]] = field(default_factory=dict)

    def tool(self, name: str) -> Own | None:
        return Own(self.tools[name]) if name in self.tools else None


def tables_of(raw: dict[str, Any]) -> ActionTables:
    servers = {
        name: Server(
            default=list(said.get("default", [])),
            tools=dict(said.get("tools", {})),
            conditions={tool: [Cond(**c) for c in conds] for tool, conds in said.get("conditions", {}).items()},
            signs=dict(said.get("signs", {})),
        )
        for name, said in raw["servers"].items()
    }
    forwarding = {
        (row["server"], row["tool"]): Forwarding(
            message=row["message"], mailbox=row["mailbox"], recipients=tuple(row["recipients"])
        )
        for row in raw.get("forwarding", [])
    }
    return ActionTables(
        servers=servers,
        backend=dict(raw.get("backend", {})),
        forwarding=forwarding,
        asks_first=frozenset(raw.get("asks_first", [])),
    )


def spec_of(raw: dict[str, Any]) -> Spec:
    return Spec(
        mcp_servers=[Conn(**c) for c in raw.get("mcp_servers", [])],
        rules=[RuleOf(**r) for r in raw.get("rules", [])],
        tools=dict(raw.get("tools", {})),
    )


TABLES = tables_of(CASES["tables"])
SPECS = {name: spec_of(raw) for name, raw in CASES["specs"].items()}


def rule(applies_to: list[str], behaviour: str) -> RuleOf:
    return RuleOf(action=f"The rule on {', '.join(applies_to)}", applies_to=applies_to, behaviour=behaviour)


def spec(**changes: Any) -> Spec:
    """A small agent connected to the mail server, with what a test changes."""
    data: dict[str, Any] = {"mcp_servers": [Conn("mail:0.0.1", "write")]}
    data.update(changes)
    return Spec(**data)
