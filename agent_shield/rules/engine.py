# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What an agent does when it calls a tool: its Rules, in four behaviours.

A rule is written in a person's words — *ask me before it sends anything* —
and applies to what a tool does: a class of action (read, write, send, buy,
delete, publish, execute) or named tools. The classes are a catalogue's,
written on every tool by somebody who looked; a tool nobody classed is
unknown, and unknown is the most restricted.

The decision, in order:

1. a tool of a server the agent is not connected to, or that its
   connection leaves out (``only``), is left to the person: an agent
   reaches nothing it does not name;
2. a tool that can act, on a connection that only reads, is left to the
   person — and so is a tool nobody classed: unknown is taken to write;
3. a rule that names the tool decides what the tool does of its own — and what
   the arguments of the call make it do *besides* is still decided by its
   class: *label a message: do it* does not become *trash it: do it*;
4. a tool nobody classed is left to the person;
5. otherwise each of its classes is decided by the rule on that class — the
   strictest, of several — or, with no rule, reading is done and anything
   that acts waits for a person — and the most restricted wins;
6. a tool of the host's own that its catalogue marks to ask first
   (:attr:`ActionTables.asks_first`) asks first where step 5 would do it:
   only a rule that names it lets it go unasked.

Before any call, the first two steps decide what the agent is *given*
(:func:`gives`): a connection's level maps to its tools by their classes, so
a read connection carries no tool that writes, and a tool nobody classed is
taken to write.

The engine is pure and owns no catalogue: the host passes the action tables
(:class:`ActionTables`) and the agent's spec, read through the structural
:class:`RulesSpec` — the Shield imports no host. The same decision is written
in TypeScript; ``tests/fixtures/rules_cases.json`` is what both have to agree
on. A rule that cannot be read (an unknown behaviour) raises
:class:`RuleError`: whoever decides a call refuses it.
"""

from __future__ import annotations

import re
from collections.abc import Container, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from agent_shield.vocabulary import ACTION_CLASSES


class Condition(Protocol):
    """When the arguments of a call make a tool do more than its own classes."""

    argument: str
    equals: Sequence[Any]
    includes: Sequence[Any]
    classes: Sequence[str]


class ServerActions(Protocol):
    """What the tools of one MCP server do, as a catalogue says it."""

    default: Sequence[str]
    tools: Mapping[str, Sequence[str]]
    conditions: Mapping[str, Sequence[Condition]]
    signs: Mapping[str, str]


class Connection(Protocol):
    """An agent's connection to an MCP server."""

    server: str
    access: str
    only: Sequence[str]


class RuleSpec(Protocol):
    """One rule of an agent, in its author's words."""

    action: str
    applies_to: Sequence[str]
    behaviour: str


class OwnTool(Protocol):
    """A tool the agent brings itself, which says what it does."""

    does: Sequence[str]


class RulesSpec(Protocol):
    """What the engine reads of an agent: its rules, its connections, its own tools."""

    rules: Sequence[RuleSpec]
    mcp_servers: Sequence[Connection]

    def tool(self, name: str) -> OwnTool | None: ...


@dataclass(frozen=True)
class PlainConnection:
    """A connection to an MCP server, for a host with no spec model of its own."""

    server: str
    access: str = "write"
    only: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlainRule:
    """A rule, for a host with no spec model of its own."""

    action: str
    applies_to: tuple[str, ...]
    behaviour: str


@dataclass(frozen=True)
class PlainOwnTool:
    does: tuple[str, ...]


@dataclass(frozen=True)
class PlainSpec:
    """An agent as the engine reads it, for a host with no spec model of its own.

    An agent made without Rules is one with ``rules=()``: reading is done,
    anything that acts asks first, and it reaches only the servers named.
    """

    mcp_servers: tuple[PlainConnection, ...] = ()
    rules: tuple[PlainRule, ...] = ()
    own_tools: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def tool(self, name: str) -> PlainOwnTool | None:
        does = self.own_tools.get(name)
        return PlainOwnTool(tuple(does)) if does is not None else None


class RuleError(ValueError):
    """A rule that cannot be read: nothing is decided from it."""


DO_IT = "do_it"
IF_ASKED = "if_asked"
ASK_FIRST = "ask_first"
LEAVE_TO_ME = "leave_to_me"

#: The four behaviours, from the freest to the most restricted.
BEHAVIOURS: tuple[str, ...] = (DO_IT, IF_ASKED, ASK_FIRST, LEAVE_TO_ME)
#: How strict each is.
_RANK = {behaviour: rank for rank, behaviour in enumerate(BEHAVIOURS)}

READ = "read"

#: What an agent does about a class no rule of its own covers. Reading
#: needs no rule; anything that acts waits for a person: never `do_it`.
DEFAULT_BEHAVIOURS: dict[str, str] = {item: DO_IT if item == READ else ASK_FIRST for item in ACTION_CLASSES}

_SERVER = re.compile(r"[A-Za-z0-9_-]+")
#: What stands between a server's id and the dot before its tool, after the `:`.
_NUMBERS = re.compile(r"\d+(?:\.\d+)*")
#: A version at the end of a reference.
_VERSION = re.compile(r":\d+(?:\.\d+)*\Z")


def _id_of(ref: str) -> str:
    """The id of a reference, `id` or `id:version`."""
    base, _, version = str(ref).rpartition(":")
    return base if base and "." in version else str(ref)


def split_ref(ref: str) -> tuple[str | None, str]:
    """A tool reference as (server, tool): `tavily.tavily_search`, or a tool id alone.

    The server, with or without its version, ends at the first dot, or at the
    one after its version; what follows is the tool, whatever it is written with.
    """
    text = str(ref)
    server = _SERVER.match(text)
    if server is not None:
        dot = server.end()
        version = _NUMBERS.match(text, dot + 1) if text.startswith(":", dot) else None
        if version is not None:
            dot = version.end()
            if dot < len(text) and text[dot] != ".":
                # `mail:1.2.3x`: the last number is the start of the tool's name.
                dot = text.rfind(".", version.start(), dot)
        if 0 <= dot < len(text) - 1 and text[dot] == ".":
            return server.group(), text[dot + 1 :]
    return None, _id_of(str(ref))


def _of_no_server(ref: str) -> bool:
    """Whether a reference that reads as no `server.tool` is written as one: its server cannot be checked."""
    return "." in _VERSION.sub("", str(ref))


def is_pattern(name: str) -> bool:
    """Whether a tool name is a pattern: it stands for several."""
    return "*" in name or "?" in name


def matches(name: str, pattern: str) -> bool:
    """Whether a name matches a pattern: `*` is any run of characters, `?` any one.

    Nothing else is special — no bracket expressions — and case counts: the
    same pattern means the same thing here and in TypeScript.
    """
    expression = "".join(
        ".*" if character == "*" else "." if character == "?" else re.escape(character) for character in pattern
    )
    return re.fullmatch(expression, name, flags=re.DOTALL) is not None


#: The largest whole number every reader holds exactly: JavaScript's, 2**53 - 1.
MAX_SAFE_INTEGER = 9007199254740991


def is_comparable(value: Any) -> bool:
    """Whether a value is one every reader compares the same way.

    A word, true or false, or a number that is finite and — when it is whole —
    held exactly by a JavaScript number.
    """
    if isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return abs(value) <= MAX_SAFE_INTEGER
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return False
        return not value.is_integer() or abs(value) <= MAX_SAFE_INTEGER
    return False


def _same(value: Any, wanted: Any) -> bool:
    """Whether an argument's value is the one a condition names; words whatever their case."""
    if isinstance(value, str) and isinstance(wanted, str):
        return value.strip().lower() == wanted.strip().lower()
    if isinstance(value, bool) or isinstance(wanted, bool):
        return isinstance(value, bool) and isinstance(wanted, bool) and value is wanted
    # A number no reader holds exactly is equal to nothing.
    return is_comparable(value) and is_comparable(wanted) and bool(value == wanted)


def condition_holds(condition: Condition, arguments: Mapping[str, Any]) -> bool:
    """Whether the arguments of a call make a condition true."""
    if condition.argument not in arguments:
        return False
    value = arguments[condition.argument]
    if condition.equals and any(_same(value, wanted) for wanted in condition.equals):
        return True
    if condition.includes:
        values = value if isinstance(value, (list, tuple, set)) else [value]
        return any(_same(item, wanted) for item in values for wanted in condition.includes)
    return False


def _entry(tables: ActionTables, server: str, name: str) -> tuple[list[str], list[Condition]]:
    """What answers for a tool of a server: its own classes, and its conditions."""
    actions = tables.servers.get(server)
    if actions is None:
        return [], []
    if name in actions.tools:
        return list(actions.tools[name]), list(actions.conditions.get(name, []))
    for pattern, classes in actions.tools.items():
        if is_pattern(pattern) and matches(name, pattern):
            return list(classes), list(actions.conditions.get(pattern, []))
    return list(actions.default), []


@dataclass(frozen=True)
class Forwarding:
    """Where a call of a tool that forwards mail says what it forwards, from where, and to whom."""

    message: str
    """The argument naming the message forwarded; a call without it does not forward."""

    mailbox: str
    """The argument holding the address of the mailbox it sends from."""

    recipients: tuple[str, ...]
    """The arguments holding its recipients."""


@dataclass(frozen=True)
class ActionTables:
    """The catalogue a host passes in: what every tool it knows does."""

    servers: Mapping[str, ServerActions] = field(default_factory=dict)
    """What the tools of each MCP server do, by server id."""

    backend: Mapping[str, Sequence[str]] = field(default_factory=dict)
    """What each tool of the host's own catalogue does, by id."""

    forwarding: Mapping[tuple[str, str], Forwarding] = field(default_factory=dict)
    """The tools that forward a message, by (server, tool)."""

    asks_first: Container[str] = frozenset()
    """The tools of the host's own catalogue marked to ask first, by id."""


def addresses(value: Any) -> list[str]:
    """The mail addresses an argument holds — one, several separated by commas, or a list — in lower case."""
    from email.utils import getaddresses

    items = value if isinstance(value, (list, tuple)) else [value]
    words = [str(item) for item in items if isinstance(item, str) and item.strip()]
    return [address.strip().lower() for _, address in getaddresses(words) if "@" in address]


_AN_ADDRESS = r"[^\s<>,;:\"()\[\]\\@]+@[^\s<>,;:\"()\[\]\\@]+"
#: One recipient, up to the next: an address, or a name and its address in angle brackets.
_RECIPIENT = re.compile(
    r"[ \t\r\n]*(?:(?:"
    rf"(?:\"[^\"\\]*\"[ \t\r\n]*|[^\"@<>,;()\\ \t\r\n][^\"@<>,;()\\]*)?<(?P<named>{_AN_ADDRESS})>"
    rf"|(?P<alone>{_AN_ADDRESS}))"
    r"[ \t\r\n]*)?(?:[,;]|\Z)"
)


def _all_inside(value: Any, home: str) -> bool:
    """Whether every recipient an argument holds is of the domain `home`.

    False for anything not read for sure: programs read a comment, a bracket
    left open or two addresses side by side each their own way.
    """
    if not value:
        return True
    for item in value if isinstance(value, (list, tuple)) else [value]:
        if not isinstance(item, str):
            return False
        at = 0
        while at < len(item):
            read = _RECIPIENT.match(item, at)
            if read is None:
                return False
            address = read.group("named") or read.group("alone")
            if address is not None and domain_of(address) != home:
                return False
            at = read.end()
    return True


def domain_of(address: str) -> str:
    """The domain of a mail address, in lower case."""
    return address.rpartition("@")[2].strip().lower()


def forwards_outside(server: str, tool_name: str, arguments: Mapping[str, Any], *, tables: ActionTables) -> bool:
    """Whether a call forwards a message to somebody outside the organization.

    The organization is the domain of the mailbox the call sends from. Fails
    closed: a forward that does not say its mailbox is outside, and so is one
    to recipients that cannot be read for sure. A reply is not a forward.
    """
    forwarding = tables.forwarding.get((server, tool_name))
    if forwarding is None or not str(arguments.get(forwarding.message) or "").strip():
        return False
    home = addresses(arguments.get(forwarding.mailbox))
    if not home:
        return True
    domain = domain_of(home[0])
    return not all(_all_inside(arguments.get(name), domain) for name in forwarding.recipients)


def classes_of(ref: str, arguments: Mapping[str, Any] | None = None, *, tables: ActionTables) -> list[str]:
    """The classes of a tool, by reference; empty when nobody classed it.

    With the `arguments` of a call, the classes of that call. Without them,
    everything the tool can do: nobody said what it is asked. A forward
    outside the organization is told from the call (`forwards_outside`): it
    publishes besides sending.
    """
    server, name = split_ref(ref)
    if server is None:
        return list(tables.backend.get(name, []))
    classes, conditions = _entry(tables, server, name)
    for condition in conditions:
        if arguments is None or condition_holds(condition, arguments):
            classes.extend(item for item in condition.classes if item not in classes)
    if (
        arguments is not None
        and classes
        and "publish" not in classes
        and forwards_outside(server, name, arguments, tables=tables)
    ):
        classes.append("publish")
    return classes


def signs_of(ref: str, *, tables: ActionTables) -> str:
    """The argument of a server's tool that carries what it sends, which is
    signed with the agent's byline; ``""`` when the catalogue
    names none — a tool of the host's own, or one that reads.

    Answered by the entry that answers for the tool's classes: its name, else
    the first pattern it matches.
    """
    server, name = split_ref(ref)
    actions = tables.servers.get(server) if server is not None else None
    if actions is None:
        return ""
    if name in actions.tools:
        return actions.signs.get(name, "")
    for pattern in actions.tools:
        if is_pattern(pattern) and matches(name, pattern):
            return actions.signs.get(pattern, "")
    return ""


def is_read_only(classes: Sequence[str]) -> bool:
    """Whether a tool only reads. An unknown tool — no class — does not."""
    return len(classes) > 0 and all(item == READ for item in classes)


def strictest(behaviours: Sequence[str]) -> str:
    """The most restricted of several behaviours."""
    return max(behaviours, key=BEHAVIOURS.index)


def _connection(spec: RulesSpec, server: str) -> Connection | None:
    """The agent's connection to a server, or None."""
    for connection in spec.mcp_servers:
        if _id_of(connection.server) == server:
            return connection
    return None


def _reaches(connection: Connection, tool_name: str) -> bool:
    """Whether a connection lets the agent use a tool of its server."""
    return not connection.only or any(matches(tool_name, pattern) for pattern in connection.only)


def gives(spec: RulesSpec, tool: str, *, tables: ActionTables) -> bool:
    """Whether the agent is given a tool of a server: its connection's level.

    A connection gives the tools of its server it reaches (`only`); one that
    only reads gives only the tools that only read — what a tool does is its
    action class, and a tool nobody classed is taken to write, so a read
    connection does not give it. A tool of a server the agent is not
    connected to is not given.

    Parameters
    ----------
    spec : RulesSpec
        The agent.
    tool : str
        The tool, as `server.tool`.
    tables : ActionTables
        The host's catalogue.

    Returns
    -------
    bool
        True when the agent is given the tool.

    Raises
    ------
    ValueError
        When `tool` names no server: a catalogue tool is given by the spec's
        `tools`, not by a connection.
    """
    server, name = split_ref(tool)
    if server is None:
        raise ValueError(f"`{tool}` is not a tool of a server (`server.tool`).")
    connection = _connection(spec, server)
    if connection is None or not _reaches(connection, name):
        return False
    return connection.access != READ or is_read_only(classes_of(f"{server}.{name}", tables=tables))


def _normal(target: str) -> str:
    """What a rule applies to, versions aside."""
    if target in DEFAULT_BEHAVIOURS:
        return target
    server, name = split_ref(target)
    return f"{server}.{name}" if server is not None else name


def _by_classes(spec: RulesSpec, classes: Sequence[str]) -> list[str]:
    """What the rules on classes decide for each of these classes."""
    ruled = _ruled(spec)
    return [ruled[item][0] if item in ruled else DEFAULT_BEHAVIOURS[item] for item in classes]


#: Why a call was decided as it was.
NOT_CONNECTED = "not_connected"
LEFT_OUT = "left_out"
READ_ONLY = "read_only"
RULE_ON_TOOL = "rule_on_tool"
UNCLASSED = "unclassed"
RULE_ON_CLASS = "rule_on_class"
BY_DEFAULT = "default"
#: The host's catalogue marks the tool to ask first, and no rule names it.
MARKED = "marked"
#: A rule a person added to the running session tightened it.
SESSION_RULE = "session_rule"


@dataclass(frozen=True)
class RuleDecision:
    """What an agent does about a tool call, and why."""

    behaviour: str
    """`do_it`, `if_asked`, `ask_first` or `leave_to_me`."""

    tool: str
    """The tool, as `server.tool` or a catalogue id."""

    classes: tuple[str, ...]
    """What the call does: its classes of action."""

    because: str
    """Which step decided: one of the reasons above."""

    rule: str = ""
    """The rule that decided, in its author's words; empty when none did."""

    @property
    def sentence(self) -> str:
        """The decision as a sentence a person reads."""
        does = " and ".join(_VERBS.get(item, item) for item in self.classes)
        if self.because == NOT_CONNECTED:
            return f"The agent is not connected to what `{self.tool}` belongs to."
        if self.because == LEFT_OUT:
            return f"The agent's connection leaves `{self.tool}` out."
        if self.because == READ_ONLY:
            if not self.classes:
                return f"Nobody has said what `{self.tool}` does, and the connection only reads."
            return f"`{self.tool}` can {does}, and the connection only reads."
        if self.because == UNCLASSED:
            return f"Nobody has said what `{self.tool}` does, so it is left to you."
        if self.because == MARKED:
            return f"`{self.tool}` is marked to ask first, and no rule names it: ask you first."
        said = _SAYS[self.behaviour]
        if self.because == SESSION_RULE and self.rule:
            return f"Your rule for this session “{self.rule}”: {said}."
        if self.rule:
            return f"Your rule “{self.rule}”: {said}."
        return f"`{self.tool}` can {does}, and no rule covers that: {said}."


_VERBS = {
    "read": "read",
    "write": "create or change things",
    "send": "send",
    "buy": "buy",
    "delete": "delete",
    "publish": "share or publish",
    "execute": "run a command or code",
}

_SAYS = {
    DO_IT: "do it",
    IF_ASKED: "do it if you asked",
    ASK_FIRST: "ask you first",
    LEAVE_TO_ME: "leave it to you",
}


def ruling_rules(rules: Sequence[RuleSpec]) -> dict[str, int]:
    """The rule read for each class the rules name, by its place among them; every rule read first.

    Of several rules on one class the **strictest** is the one read, wherever
    it is written, here as in the policy the Rules are read into
    (``rules_policy``); of two as strict, the first.

    Raises
    ------
    RuleError
        A rule whose behaviour is not one of the four.
    """
    ruling: dict[str, int] = {}
    for place, rule in enumerate(rules):
        rank = _RANK.get(rule.behaviour)
        if rank is None:
            raise RuleError(
                f"The rule “{rule.action}” says {rule.behaviour!r}, which is not one of {', '.join(BEHAVIOURS)}."
            )
        for target in rule.applies_to:
            if target in DEFAULT_BEHAVIOURS:
                before = ruling.get(target)
                if before is None or rank > _RANK[rules[before].behaviour]:
                    ruling[target] = place
    return ruling


def _ruled(spec: RulesSpec) -> dict[str, tuple[str, str]]:
    """The behaviour each class is ruled to, with the rule's own words (:func:`ruling_rules`)."""
    rules = spec.rules
    return {item: (rules[at].behaviour, rules[at].action) for item, at in ruling_rules(rules).items()}


def _rule_naming(spec: RulesSpec, wanted: str) -> RuleSpec | None:
    """The rule read for a tool, of those that name it: the strictest, and of two as strict the first."""
    found: RuleSpec | None = None
    for rule in spec.rules:
        if found is not None and _RANK.get(rule.behaviour, -1) <= _RANK.get(found.behaviour, -1):
            continue
        if any(target not in DEFAULT_BEHAVIOURS and _normal(target) == wanted for target in rule.applies_to):
            found = rule
    return found


def _weight(pair: tuple[str, str]) -> tuple[int, bool]:
    """How restricted a class is decided; of two as restricted, the one a rule said: the reason names it."""
    return BEHAVIOURS.index(pair[0]), bool(pair[1])


def decision_for(  # noqa: C901
    spec: RulesSpec,
    tool: str,
    *,
    tables: ActionTables,
    arguments: Mapping[str, Any] | None = None,
    classes: Sequence[str] | None = None,
    besides: Sequence[str] = (),
) -> RuleDecision:
    """What an agent does when it calls a tool, and why.

    `tool` is `server.tool` for a tool of an MCP server, the id of a tool of
    the host's catalogue, or the name of one of the agent's own tools. Its
    classes are the catalogue's — or, for its own, what it says it `does` —
    unless given; a tool met at run time that the catalogue does not know is
    given none, and is left to the person.

    Pass the `arguments` of the call: the decision is then for that call.
    Without them it is for the worst the tool can do.

    With `classes` given, `besides` is what the arguments of this call make
    the tool do more than its own (a post that notifies everyone publishes):
    decided by its class even under a rule that names the tool.

    Raises
    ------
    RuleError
        A rule whose behaviour is not one of the four, or a class that is
        not one of the Shield's: nothing is decided from it.
    """
    server, name = split_ref(tool)
    wanted = f"{server}.{name}" if server is not None else name
    own_tool = spec.tool(name) if server is None else None
    if own_tool is not None and classes is None:
        classes = list(own_tool.does)
    if classes is not None:
        own = list(classes)
        besides = [item for item in besides if item not in own]
        possible = [*own, *besides]
    else:
        possible = classes_of(tool, tables=tables)
        own = classes_of(tool, {}, tables=tables)
        now = possible if arguments is None else classes_of(tool, arguments, tables=tables)
        besides = [item for item in now if item not in own]
    doing = (*own, *besides)
    for item in (*doing, *possible):
        if item not in DEFAULT_BEHAVIOURS:
            raise RuleError(f"`{wanted}` is classed {item!r}, which is not one of {', '.join(ACTION_CLASSES)}.")
    ruled = _ruled(spec)
    if server is not None:
        connection = _connection(spec, server)
        if connection is None:
            return RuleDecision(LEAVE_TO_ME, wanted, doing, NOT_CONNECTED)
        if not _reaches(connection, name):
            return RuleDecision(LEAVE_TO_ME, wanted, doing, LEFT_OUT)
        if connection.access == READ and not is_read_only(possible):
            # A tool nobody classed is taken to write, as `gives` takes it: no rule names it past the ceiling.
            acting = tuple(item for item in possible if item != READ)
            return RuleDecision(LEAVE_TO_ME, wanted, acting, READ_ONLY)
    elif own_tool is None and name not in tables.backend and _of_no_server(tool):
        # It names a server no connection can be looked for.
        return RuleDecision(LEAVE_TO_ME, str(tool), doing, NOT_CONNECTED)

    def decided(items: Sequence[str]) -> list[tuple[str, str]]:
        """The behaviour for each class, with the rule that says it."""
        return [ruled.get(item, (DEFAULT_BEHAVIOURS[item], "")) for item in items]

    rule = _rule_naming(spec, wanted)
    if rule is not None:
        stricter = [pair for pair in decided(besides) if _RANK[pair[0]] > _RANK[rule.behaviour]]
        if stricter:
            behaviour, by = max(stricter, key=_weight)
            return RuleDecision(behaviour, wanted, doing, RULE_ON_CLASS if by else BY_DEFAULT, by)
        return RuleDecision(rule.behaviour, wanted, doing, RULE_ON_TOOL, rule.action)
    if not doing:
        return RuleDecision(LEAVE_TO_ME, wanted, (), UNCLASSED)
    behaviour, by = max(decided(doing), key=_weight)
    if behaviour == DO_IT and server is None and own_tool is None and name in tables.asks_first:
        return RuleDecision(ASK_FIRST, wanted, doing, MARKED)
    return RuleDecision(behaviour, wanted, doing, RULE_ON_CLASS if by else BY_DEFAULT, by)


def rule_on_tool(spec: RulesSpec, tool: str) -> tuple[str, str] | None:
    """The behaviour of the strictest rule that names a tool, with the rule's own words; ``None`` when none does.

    `tool` is `server.tool` or a tool id, whatever the version said with the server.
    """
    rule = _rule_naming(spec, _normal(tool))
    return None if rule is None else (rule.behaviour, rule.action)


def behaviour_for(
    spec: RulesSpec,
    tool: str,
    *,
    tables: ActionTables,
    arguments: Mapping[str, Any] | None = None,
    classes: Sequence[str] | None = None,
    besides: Sequence[str] = (),
) -> str:
    """What an agent does when it calls a tool: see `decision_for`."""
    return decision_for(spec, tool, tables=tables, arguments=arguments, classes=classes, besides=besides).behaviour


def tool_behaviours(spec: RulesSpec, *, tables: ActionTables) -> dict[str, str]:
    """What the agent does about every classed tool of the servers it connects to.

    For each tool in its plain use — no argument that makes it do more; see
    `tool_escalations` for those. A server that classes its tools by a
    pattern is reported by that pattern.
    """
    behaviours: dict[str, str] = {}
    for connection in spec.mcp_servers:
        server = _id_of(connection.server)
        actions = tables.servers.get(server)
        if actions is None:
            continue
        for name, found in actions.tools.items():
            ref = f"{server}.{name}"
            if not is_pattern(name):
                behaviours[ref] = behaviour_for(spec, ref, tables=tables, arguments={})
            elif connection.access == READ and not is_read_only(found):
                behaviours[ref] = LEAVE_TO_ME
            else:
                behaviours[ref] = strictest(_by_classes(spec, found)) if found else LEAVE_TO_ME
    return behaviours


def tool_escalations(spec: RulesSpec, *, tables: ActionTables) -> dict[str, list[dict[str, Any]]]:
    """Where what a tool is asked changes what the agent does about it."""
    escalations: dict[str, list[dict[str, Any]]] = {}
    for connection in spec.mcp_servers:
        server = _id_of(connection.server)
        actions = tables.servers.get(server)
        if actions is None:
            continue
        for name, conditions in actions.conditions.items():
            if is_pattern(name):
                continue
            ref = f"{server}.{name}"
            plain = behaviour_for(spec, ref, tables=tables, arguments={})
            for condition in conditions:
                values = condition.includes or condition.equals
                value = [values[0]] if condition.includes else values[0]
                then = behaviour_for(spec, ref, tables=tables, arguments={condition.argument: value})
                if then != plain:
                    said: dict[str, Any] = {"argument": condition.argument}
                    for key in ("equals", "includes", "classes"):
                        if getattr(condition, key):
                            said[key] = list(getattr(condition, key))
                    escalations.setdefault(ref, []).append({**said, "behaviour": then})
    return escalations


__all__ = [
    "ASK_FIRST",
    "BEHAVIOURS",
    "BY_DEFAULT",
    "DEFAULT_BEHAVIOURS",
    "DO_IT",
    "IF_ASKED",
    "LEAVE_TO_ME",
    "LEFT_OUT",
    "MARKED",
    "NOT_CONNECTED",
    "READ",
    "READ_ONLY",
    "RULE_ON_CLASS",
    "RULE_ON_TOOL",
    "SESSION_RULE",
    "UNCLASSED",
    "ActionTables",
    "Condition",
    "Connection",
    "Forwarding",
    "OwnTool",
    "PlainConnection",
    "PlainOwnTool",
    "PlainRule",
    "PlainSpec",
    "RuleDecision",
    "RuleError",
    "RuleSpec",
    "RulesSpec",
    "ServerActions",
    "addresses",
    "behaviour_for",
    "classes_of",
    "condition_holds",
    "decision_for",
    "domain_of",
    "forwards_outside",
    "gives",
    "is_comparable",
    "is_pattern",
    "is_read_only",
    "matches",
    "rule_on_tool",
    "ruling_rules",
    "signs_of",
    "split_ref",
    "strictest",
    "tool_behaviours",
    "tool_escalations",
]
