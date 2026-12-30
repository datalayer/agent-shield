# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Dogwood's own files: event traces, verdicts, the schemas its CLI reads, and the audit as a trace.

Dogwood's reference CLI (``dogwood replay``) reads a policy set, a Cedar schema,
an optional event schema and a **trace**, one event per line::

    @0 scope(principal: Ns::User::"alice", resource: Ns::Gateway::"gw1") \
request_context(input: { shares: 5 }) Ns::Action::"ApproveSale"::request(input: { shares: 5 }, requestId: "u1")

an ``@<timestamp>`` (whole seconds, strictly increasing), an optional
``scope(…)``, ``entities(…)`` and ``request_context(…)``, then the event's action,
its kind (``request`` is decided; ``response`` and ``error`` are history) and
its logged record. It prints a verdict per request, the time points counting the decisions::

    @0 (time point 0): ALLOW  [rules: 0]

This module reads and writes those files, so the Shield's temporal evaluator
(``temporal.py``) can decide a Dogwood trace (:func:`replay`) and the Shield's
audit can be replayed by Dogwood (:func:`trace_of_audit`). Each request is
decided over the events before it whose principal is the request's: Dogwood's
default event schema pins every event to the requesting principal, and the
Shield keeps one history per session, whose principal is one.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .cedar import CedarCall, Dec, Ext, Uid, number
from .dogwood import DogwoodSet, Pred, _children, normalize_uid
from .temporal import Event, EventLog, evaluate

#: A trace's timestamps are seconds from this moment.
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
#: The event kinds the Shield keeps: the only ones a trace it decides may carry.
KINDS = ("request", "response", "error")
#: The fields the Shield's events carry, beside a call's input and output.
_KEPT = ("eventPrincipal", "callerPrincipal", "eventResource", "callerResource", "requestId")
_ROOTS = ("input", "output")

#: The event schema of the traces the Shield writes: Dogwood's default layout in AgentCore's field names.
AGENTCORE_EVENT_SCHEMA = """\
decision event <A>::request {
    ...inputs(A),
    pin eventPrincipal: principalType(A) = principal,
    eventResource: resourceType(A),
    requestId: String,
}

event <A>::response {
    ...inputs(A),
    ...outputs(A),
    pin eventPrincipal: principalType(A) = principal,
    eventResource: resourceType(A),
    requestId: String,
}

event <A>::error {
    ...inputs(A),
    pin eventPrincipal: principalType(A) = principal,
    eventResource: resourceType(A),
    requestId: String,
}
"""


class TraceRefused(ValueError):
    """A trace, a verdict or a schema that cannot be read or written, said in a sentence."""


# -- values in Dogwood's trace format --------------------------------------------------------


@dataclass(frozen=True)
class EntityRef:
    """An entity value, ``Ns::Type::"id"``, kept as its normalised uid."""

    uid: str


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER = re.compile(r"-?\d+(\.\d+)?")
#: The words that are values; a null is a field that is not there.
_WORDS = {"true": True, "false": False, "null": None}
#: The constructors of Cedar's extension values a trace may write.
_EXTENSIONS = ("decimal", "datetime", "duration", "ip")


class _Reader:
    """A recursive-descent reader of one trace line (Dogwood's ``log_parse.rs``)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0

    def fail(self, said: str) -> TraceRefused:
        return TraceRefused(f"{said} at column {self.at + 1} of {self.text[:80]!r}")

    def ws(self) -> None:
        while self.at < len(self.text) and self.text[self.at].isspace():
            self.at += 1

    def startswith(self, word: str) -> bool:
        self.ws()
        return self.text.startswith(word, self.at)

    def take(self, word: str) -> None:
        if not self.startswith(word):
            raise self.fail(f"expected {word!r}")
        self.at += len(word)

    def ident(self) -> str:
        self.ws()
        found = _IDENT.match(self.text, self.at)
        if not found:
            raise self.fail("expected a name")
        self.at = found.end()
        return found.group()

    def string(self) -> str:
        self.take('"')
        out: list[str] = []
        escapes = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", '"': '"', "\\": "\\", "'": "'"}
        while self.at < len(self.text):
            ch = self.text[self.at]
            self.at += 1
            if ch == '"':
                return "".join(out)
            if ch == "\\" and self.at < len(self.text):
                nxt = self.text[self.at]
                self.at += 1
                if nxt == "u" and self.text.startswith("{", self.at):
                    end = self.text.index("}", self.at)
                    out.append(chr(int(self.text[self.at + 1 : end].replace("_", ""), 16)))
                    self.at = end + 1
                elif nxt == "x" and re.match(r"[0-9a-fA-F]{2}", self.text[self.at :]):
                    out.append(chr(int(self.text[self.at : self.at + 2], 16)))
                    self.at += 2
                else:
                    out.append(escapes.get(nxt, "\\" + nxt))
                continue
            out.append(ch)
        raise self.fail("an unclosed string")

    def key(self) -> str:
        return self.string() if self.startswith('"') else self.ident()

    def entity(self) -> EntityRef:
        parts = [self.ident()]
        while self.startswith("::"):
            self.take("::")
            if self.startswith('"'):
                return EntityRef(normalize_uid("::".join(parts) + "::" + json.dumps(self.string())))
            parts.append(self.ident())
        raise self.fail("expected an entity uid")

    def entity_head(self) -> tuple[str, str]:
        """``Ns::Action::"id"::kind``: the action's uid and the event kind."""
        parts = [self.ident()]
        while self.startswith("::"):
            self.take("::")
            if self.startswith('"'):
                uid = normalize_uid("::".join(parts) + "::" + json.dumps(self.string()))
                self.take("::")
                return uid, self.ident()
            parts.append(self.ident())
        raise self.fail('expected an event head (Ns::Action::"id"::kind)')

    def value(self) -> Any:
        self.ws()
        if self.startswith('"'):
            return self.string()
        if self.startswith("{"):
            self.take("{")
            record: dict[str, Any] = {}
            while not self.startswith("}"):
                name = self.key()
                self.take(":")
                if name in record:
                    raise self.fail(f"the field {name!r} twice")
                record[name] = self.value()
                if not self.startswith("}"):
                    self.take(",")
            self.take("}")
            return record
        if self.startswith("["):
            self.take("[")
            items: list[Any] = []
            while not self.startswith("]"):
                items.append(self.value())
                if not self.startswith("]"):
                    self.take(",")
            self.take("]")
            return items
        number = _NUMBER.match(self.text, self.at)
        if number:
            self.at = number.end()
            return Dec(number.group()) if number.group(1) else int(number.group())
        found = _IDENT.match(self.text, self.at)
        word = found.group() if found else ""
        if found and word in _WORDS:
            self.at = found.end()
            return _WORDS[word]
        if found and word in _EXTENSIONS and self.text.startswith("(", found.end()):
            self.at = found.end() + 1
            arg = self.string()
            self.take(")")
            return Dec(arg) if word == "decimal" else Ext(word, arg)
        return self.entity()

    def args(self, closing: str = ")") -> dict[str, Any]:
        found: dict[str, Any] = {}
        while not self.startswith(closing):
            name = self.key()
            self.take(":")
            if name in found:
                raise self.fail(f"the field {name!r} twice")
            found[name] = self.value()
            if not self.startswith(closing):
                self.take(",")
        self.take(closing)
        return found

    def entities(self) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        while not self.startswith(")"):
            ref = self.entity()
            self.take(":")
            attrs = self.value()
            if not isinstance(attrs, dict):
                raise self.fail(f"the attributes of {ref.uid} are not a record")
            found[ref.uid] = attrs
            if self.startswith("in"):
                self.take("in")
                if self.value():
                    raise self.fail(f"{ref.uid} is given parents, and the Shield knows no entity hierarchy")
            if not self.startswith(")"):
                self.take(",")
        self.take(")")
        return found


@dataclass
class TraceEvent:
    """One timepoint of a trace."""

    ts: int
    action: str
    kind: str
    logged: dict[str, Any]
    scope: dict[str, Any] = field(default_factory=dict)
    request_context: dict[str, Any] = field(default_factory=dict)
    entities: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def principal(self) -> Any:
        """Who the event is about: its logged caller, else its scope's principal."""
        for name in ("callerPrincipal", "eventPrincipal"):
            if name in self.logged:
                return self.logged[name]
        return self.scope.get("principal")

    @property
    def resource(self) -> Any:
        """What the event is on: its logged resource, else its scope's."""
        for name in ("callerResource", "eventResource"):
            if name in self.logged:
                return self.logged[name]
        return self.scope.get("resource")


def _event(line: str) -> TraceEvent:
    """The one event of a trace's line."""
    reader = _Reader(line)
    try:
        reader.take("@")
        head = reader.text[reader.at :].split(None, 1)[0]
        ts = int(head)
    except (TraceRefused, ValueError, IndexError):
        raise TraceRefused("an event starts with @<timestamp>, a whole number") from None
    reader.at += len(head)
    scope: dict[str, Any] = {}
    entities: dict[str, dict[str, Any]] = {}
    request_context: dict[str, Any] = {}
    if reader.startswith("scope("):
        reader.take("scope(")
        scope = reader.args()
    if reader.startswith("entities("):
        reader.take("entities(")
        entities = reader.entities()
    if reader.startswith("request_context("):
        reader.take("request_context(")
        request_context = reader.args()
    action, kind = reader.entity_head()
    reader.take("(")
    logged = reader.args()
    reader.ws()
    if reader.at != len(reader.text):
        # Dogwood reads past it; what it says would then be in no decision.
        raise reader.fail("expected nothing after the event")
    return TraceEvent(ts, action, kind, logged, scope, request_context, entities)


def parse_trace(text: str) -> list[TraceEvent]:
    """A trace, one event per non-blank line; ``TraceRefused`` names the first line that is not one."""
    events: list[TraceEvent] = []
    for at, line in enumerate(text.splitlines(), start=1):
        if line.strip():
            try:
                events.append(_event(line.strip()))
            except TraceRefused as refused:
                raise TraceRefused(f"line {at}: {refused}") from None
    return events


def plain(value: Any) -> Any:
    """A trace value as the Shield reads it: an entity its uid (a ``Uid``); the others as they are."""
    if isinstance(value, EntityRef):
        return Uid(value.uid)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value


def literal(value: Any) -> str:
    """A value in Dogwood's trace format."""
    if isinstance(value, EntityRef):
        return value.uid
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, float):
        return literal(number(value))
    if isinstance(value, (int, Dec, Uid)):
        return str(value)
    if isinstance(value, Ext):
        return f"{value.function}({literal(value.arg)})"
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
        return f'"{escaped}"'
    if isinstance(value, dict):
        for key in value:
            if not _IDENT.fullmatch(key):
                raise TraceRefused(f"the field name {key!r} is not one a trace can carry")
        return "{ " + ", ".join(f"{k}: {literal(v)}" for k, v in value.items()) + " }"
    if isinstance(value, (list, tuple)):
        # A null is a field that is not there; a set holds none.
        return "[" + ", ".join(literal(v) for v in value if v is not None) + "]"
    raise TraceRefused(f"{value!r} is not a value a trace can carry")


def trace_line(
    ts: int,
    kind: str,
    action: str,
    principal: str,
    resource: str,
    key: str,
    inputs: Mapping[str, Any] | None = None,
    output: Mapping[str, Any] | None = None,
) -> str:
    """One event as the Shield writes it, in AgentCore's field names (:data:`AGENTCORE_EVENT_SCHEMA`)."""
    scope = f"scope(principal: {principal}, resource: {resource})"
    logged = []
    if inputs:
        logged.append(f"input: {literal(dict(inputs))}")
    if output and kind == "response":
        logged.append(f"output: {literal(dict(output))}")
    logged += [f"eventPrincipal: {principal}", f"eventResource: {resource}", f"requestId: {literal(key)}"]
    context = f" request_context(input: {literal(dict(inputs))})" if inputs and kind == "request" else ""
    return f"@{ts} {scope}{context} {action}::{kind}({', '.join(logged)})"


# -- the Cedar schema Dogwood validates against ------------------------------------------------


def _split(uid: str) -> tuple[str, str]:
    """``Ns::Type::"id"`` as its namespace and its type."""
    head = uid.partition('::"')[0]
    namespace, _, kind = head.rpartition("::")
    return namespace, kind


@dataclass(frozen=True)
class _SetOf:
    """A set's type: its elements' (``None`` while only empty ones were seen)."""

    element: Any


#: A record's fields: each its type (``None`` while only nulls were seen) and whether every sample has it.
_Fields = dict[str, tuple[Any, bool]]


def _type_of(value: Any, where: str) -> Any:
    """What one value says of its type: a name, a :class:`_SetOf`, a record's fields, or ``None`` for a null."""
    if value is None:
        return None
    if isinstance(value, float):
        value = number(value)
    if isinstance(value, bool):
        return "Bool"
    if isinstance(value, int):
        return "Long"
    if isinstance(value, Dec):
        return "decimal"
    if isinstance(value, Ext):
        return {"ip": "ipaddr"}.get(value.function, value.function)
    if isinstance(value, EntityRef):
        return "::".join(_split(value.uid))
    if isinstance(value, str):
        return "String"
    if isinstance(value, Mapping):
        return {str(k): (_type_of(v, f"{where}.{k}"), v is not None) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        element = None
        for item in value:
            element = _merged(element, _type_of(item, f"{where}[]"), f"{where}[]")
        return _SetOf(element)
    raise TraceRefused(f"{where}: {value!r} has no Cedar type here")


def _merged(one: Any, other: Any, where: str) -> Any:
    """The type two samples share; ``TraceRefused`` when they have none (Cedar has no unions)."""
    if one is None or other is None:
        return other if one is None else one
    if isinstance(one, _SetOf) and isinstance(other, _SetOf):
        return _SetOf(_merged(one.element, other.element, f"{where}[]"))
    if isinstance(one, dict) and isinstance(other, dict):
        fields: _Fields = {}
        for name in {**one, **other}:
            (left, in_left), (right, in_right) = one.get(name, (None, False)), other.get(name, (None, False))
            fields[name] = (_merged(left, right, f"{where}.{name}"), in_left and in_right)
        return fields
    if one != other:
        raise TraceRefused(f"{where}: {_written(one)} in one event, {_written(other)} in another")
    return one


def _written(kind: Any) -> str:
    """A type as a Cedar schema writes it; one no sample told is a ``String``, which an empty set or a null fits."""
    if kind is None:
        return "String"
    if isinstance(kind, _SetOf):
        return f"Set<{_written(kind.element)}>"
    if isinstance(kind, dict):
        fields = (f"{name}{'' if always else '?'}: {_written(one)}" for name, (one, always) in sorted(kind.items()))
        return "{ " + ", ".join(fields) + " }"
    return str(kind)


def cedar_schema(
    policies: str,
    calls: Iterable[tuple[str, Mapping[str, Any] | None, Mapping[str, Any] | None]],
    principals: Iterable[str],
    resources: Iterable[str],
    where: str = "the trace",
) -> str:
    """A Cedar schema for a set and its events: the entity types, and each action's input and output records.

    A field's type is what all of an action's events say of it: one that only
    some carry, or that is null in one, is optional, and so is the input when
    an event has none (the audit's events, for example).

    Parameters
    ----------
    policies : str
        The policy set: every action it names is declared.
    calls : iterable of (str, mapping, mapping)
        Each event's action uid, input and output, as the trace carries them
        (``None`` for one it does not carry).
    principals, resources : iterable of str
        The entity uids the events are by and on.
    where : str
        What the sentences say the events are.
    """
    actions: dict[str, dict[str, _Fields]] = {}
    without_input: set[str] = set()
    for uid in re.findall(r'[A-Za-z_][\w:]*::Action::"[^"]*"', policies):
        actions.setdefault(normalize_uid(uid), {})
    for action, given_input, given_output in calls:
        shape = actions.setdefault(action, {})
        for part, given in (("input", given_input), ("output", given_output)):
            if given is None:
                if part == "input":
                    without_input.add(action)
                continue
            said = f"{where} {action} {part}"
            kind = _type_of(given, said)
            shape[part] = _merged(shape[part], kind, said) if part in shape else kind
    principal_types = sorted({_split(uid) for uid in principals})
    resource_types = sorted({_split(uid) for uid in resources})
    if not principal_types or not resource_types:
        raise TraceRefused(f"{where} names no principal or no resource: a schema needs both")
    entity_types = sorted({*principal_types, *resource_types})
    namespaces = sorted({ns for ns, _ in entity_types} | {_split(a)[0] for a in actions})
    principal_list = ", ".join("::".join(t) for t in principal_types)
    resource_list = ", ".join("::".join(t) for t in resource_types)
    blocks: list[str] = []
    for ns in namespaces:
        lines = [f"  entity {kind};" for space, kind in entity_types if space == ns]
        for uid, shape in sorted(actions.items()):
            if _split(uid)[0] != ns:
                continue
            context = []
            if shape.get("input"):
                context.append(f"input{'?' if uid in without_input else ''}: {_written(shape['input'])}")
            context.append(f"output?: {_written(shape.get('output', {}))}")
            ident = json.dumps(json.loads(uid.partition("::Action::")[2]))
            lines.append(
                f"  action {ident} appliesTo {{\n"
                f"    principal: [{principal_list}],\n"
                f"    resource: [{resource_list}],\n"
                f"    context: {{ {', '.join(context)} }}\n  }};"
            )
        blocks.append(f"namespace {ns} {{\n" + "\n".join(lines) + "\n}\n")
    return "\n".join(blocks)


def trace_schema(policies: str, events: Sequence[TraceEvent]) -> str:
    """The Cedar schema :func:`cedar_schema` gives for a set and a trace's events."""
    calls = [(e.action, e.logged.get("input"), e.logged.get("output")) for e in events]
    principals = [p.uid for p in (e.principal for e in events) if isinstance(p, EntityRef)]
    resources = [r.uid for r in (e.resource for e in events) if isinstance(r, EntityRef)]
    return cedar_schema(policies, calls, principals, resources)


def needs_agentcore_schema(events: Sequence[TraceEvent]) -> bool:
    """Whether the events log AgentCore's field names, so Dogwood needs :data:`AGENTCORE_EVENT_SCHEMA`."""
    return any("eventPrincipal" in e.logged or "eventResource" in e.logged for e in events)


# -- deciding a trace --------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """What was decided at one request of a trace: allowed or not, by which policies, and why it failed closed.

    ``time_point`` counts the decisions from 0, as Dogwood's does: an event that decides nothing has none.
    """

    timestamp: int
    time_point: int
    allowed: bool
    rules: tuple[int, ...] = ()
    errors: tuple[str, ...] = ()

    def lines(self) -> list[str]:
        """The verdict as ``dogwood replay`` prints it."""
        head = f"@{self.timestamp} (time point {self.time_point}): {'ALLOW' if self.allowed else 'DENY'}"
        if self.rules:
            head += f"  [rules: {', '.join(str(rule) for rule in self.rules)}]"
        return [head, *(f"    error: {error}" for error in self.errors)]

    def to_json(self) -> dict[str, Any]:
        """The verdict as ``dogwood replay --format json`` writes it."""
        return {
            "index": self.time_point,
            "timestamp": self.timestamp,
            "verdict": "allow" if self.allowed else "deny",
            "determining_rules": list(self.rules),
            "errors": list(self.errors),
        }


def unkept_fields(parsed: DogwoodSet) -> list[str]:
    """The fields the set's predicates name that no event of the Shield carries, so they never match.

    The Shield's events hold a call's ``input`` and ``output``, its principal, its resource and its
    ``requestId``. Dogwood's event schema may log others (a ``sessionId``: the Shield's history is one session's).
    """
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, Pred):
            found.update(path for path, _ in node.fields if path not in _KEPT and path.partition(".")[0] not in _ROOTS)
        for child in _children(node):
            walk(child)

    for _, condition in parsed.slots():
        walk(condition)
    return sorted(found)


def _indexes(parsed: DogwoodSet, names: Sequence[str]) -> tuple[int, ...]:
    by_name = {policy.name: policy.index for policy in parsed.policies}
    return tuple(sorted({by_name[name] for name in names if name in by_name}))


def replay(parsed: DogwoodSet, events: Sequence[TraceEvent], *, pinned: bool = True) -> list[Verdict]:
    """Decide each ``request`` of a trace with the Shield's evaluator, over the events before it.

    Parameters
    ----------
    parsed : DogwoodSet
        The policy set.
    events : sequence of TraceEvent
        The trace, its timestamps strictly increasing.
    pinned : bool
        Hand each request only the earlier events of its principal (Dogwood's default event schema).

    Returns
    -------
    list of Verdict
        One per request, in order.
    """
    unkept = unkept_fields(parsed)
    if unkept:
        raise TraceRefused(f"the set reads {', '.join(unkept)} of an event, which the Shield's events do not carry")
    verdicts: list[Verdict] = []
    history: list[Event] = []
    last: int | None = None
    for n, event in enumerate(events):
        if last is not None and event.ts <= last:
            raise TraceRefused(f"time point {n}: @{event.ts} is not after @{last}; a trace's timestamps increase")
        last = event.ts
        if event.kind not in KINDS:
            raise TraceRefused(f"time point {n}: the Shield keeps no {event.kind!r} events, only {', '.join(KINDS)}")
        principal = plain(event.principal)
        resource = plain(event.resource)
        at = EPOCH + timedelta(seconds=event.ts)
        if event.kind == "request":
            scope_principal = plain(event.scope.get("principal", principal))
            call = CedarCall(
                principal=str(scope_principal),
                action=event.action,
                resource=str(plain(event.scope.get("resource", resource))),
                context=plain(event.request_context),
                principal_attrs=plain(event.entities.get(str(scope_principal), {})),
            )
            seen = [e for e in history if e.principal == scope_principal] if pinned else history
            answer = evaluate(parsed, call, seen, at)
            failed = not answer.allowed and not answer.decided_by and "deny by default" not in answer.sentence
            verdicts.append(
                Verdict(
                    timestamp=event.ts,
                    time_point=len(verdicts),
                    allowed=answer.allowed,
                    rules=_indexes(parsed, answer.decided_by),
                    errors=(answer.sentence,) if failed else (),
                )
            )
        history.append(
            Event(
                kind=event.kind,  # type: ignore[arg-type]
                action=event.action,
                principal=str(principal),
                resource=str(resource),
                at=at,
                key=str(plain(event.logged.get("requestId", f"e{n}"))),
                input=plain(event.logged.get("input", {})),
                output=plain(event.logged.get("output", {})),
            )
        )
    return verdicts


def verdicts_of_lines(text: str) -> dict[int, bool]:
    """The verdicts a ``dogwood replay`` printed (or an ``expected.out`` holds), by timestamp."""
    found: dict[int, bool] = {}
    for line in text.splitlines():
        hit = re.match(r"@(-?\d+) \(time point \d+\): (ALLOW|DENY)", line.strip())
        if hit:
            found[int(hit.group(1))] = hit.group(2) == "ALLOW"
    return found


# -- the Shield's audit as a trace -------------------------------------------------------------

#: The rows that end a call the Shield answered itself, by event: a read, a write, a terminal started.
_ENDED_BY_SHIELD = {"fs_read": "read", "fs_write": None, "terminal": "create"}


@dataclass(frozen=True)
class AuditTrace:
    """The audit of one session as a Dogwood trace, and what could not be carried."""

    session: str
    text: str
    events: int
    #: The decisions whose row names no Cedar call (an audit written before rows carried ``cedar``).
    unnamed: int = 0
    #: The events placed a second after the one before: a trace's timestamps are whole, increasing seconds.
    moved: int = 0


def _moment(row: Mapping[str, Any]) -> datetime:
    return datetime.fromisoformat(str(row["ts"]))


def _sessions(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    found: list[str] = []
    for row in rows:
        session = row.get("session")
        if isinstance(session, str) and row.get("class") is not None and session not in found:
            found.append(session)
    return found


def trace_of_audit(rows: Sequence[Mapping[str, Any]], session: str | None = None) -> AuditTrace:
    """One session of the audit as a Dogwood trace, the way the run-time history keeps it.

    A decided call is a ``request`` (an ``error`` when it was refused, by the
    policy or by the person); a permitted call that completed is a
    ``response``, one that failed an ``error``. The audit keeps no call's input
    or output (it never keeps content), so the events carry neither.

    Parameters
    ----------
    rows : sequence of mapping
        The audit's rows, oldest first.
    session : str, optional
        The session; needed when the audit holds several.
    """
    sessions = _sessions(rows)
    if session is None:
        if not sessions:
            raise TraceRefused("the audit holds no decided call: there is nothing to trace")
        if len(sessions) > 1:
            raise TraceRefused(
                f"the audit holds {len(sessions)} sessions: name one with --session ({', '.join(sessions)})"
            )
        session = sessions[0]
    elif session not in sessions:
        raise TraceRefused(f"the audit holds no decided call of the session {session!r}")
    log = EventLog(horizon=timedelta(days=36500), limit=sys.maxsize, arguments=sys.maxsize, value=sys.maxsize)
    decided: set[str] = set()
    unnamed = 0
    for row in rows:
        if row.get("session") != session or not isinstance(row.get("tool_call_id"), str):
            continue
        # The Shield's own key of the call: a harness may give one id to several calls.
        key, at, event = str(row.get("call") or row["tool_call_id"]), _moment(row), row.get("event")
        cedar = row.get("cedar") if isinstance(row.get("cedar"), Mapping) else None
        if row.get("class") is not None and row.get("decision") is not None:
            if cedar is None:
                unnamed += 1
                continue
            call = CedarCall(principal=cedar["principal"], action=cedar["action"], resource=cedar["resource"])
            if event == "permission":
                # A person was asked: the call was a request until they refused it.
                if key not in decided:
                    log.decided(key, call, allowed=True, at=at)
                    decided.add(key)
                if row["decision"] == "deny":
                    log.refused(key, at)
                continue
            log.decided(key, call, allowed=row["decision"] != "deny", at=at)
            decided.add(key)
            continue
        if event == "tool_call" and row.get("status") in ("completed", "failed") and row.get("decision") != "deny":
            log.ended(key, at, ok=row["status"] == "completed")
        elif event in _ENDED_BY_SHIELD and row.get("what") == _ENDED_BY_SHIELD[event]:
            log.ended(key, at, ok=True)
    lines: list[str] = []
    moved = 0
    last: int | None = None
    for item in log.events:
        ts = int((item.at - EPOCH).total_seconds())
        if last is not None and ts <= last:
            ts, moved = last + 1, moved + 1
        last = ts
        lines.append(trace_line(ts, item.kind, item.action, item.principal, item.resource, item.key))
    return AuditTrace(
        session=session, text="".join(line + "\n" for line in lines), events=len(lines), unnamed=unnamed, moved=moved
    )


__all__ = [
    "AGENTCORE_EVENT_SCHEMA",
    "EPOCH",
    "KINDS",
    "AuditTrace",
    "Dec",
    "EntityRef",
    "Ext",
    "TraceEvent",
    "TraceRefused",
    "Uid",
    "Verdict",
    "cedar_schema",
    "literal",
    "needs_agentcore_schema",
    "parse_trace",
    "plain",
    "replay",
    "trace_line",
    "trace_of_audit",
    "trace_schema",
    "unkept_fields",
    "verdicts_of_lines",
]
