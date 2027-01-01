# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The temporal evaluator: a Dogwood policy set decided over the session's history.

A policy document's ``dogwood`` section holds a policy set — Cedar, with
``when temporal { … }`` conditions over the session's earlier events, as
AgentCore Policy takes them. Every classed action the Shield decides is put
to it, AgentCore's way:

- **deny by default**: an action no ``permit`` applies to is refused, and a
  ``forbid`` overrides any ``permit``;
- the **history** is the session's :class:`EventLog`: each decided call is a
  ``request`` (an ``error`` when it was refused, by the policy or by the
  person), each permitted call that completed a ``response`` carrying its
  output, each that failed an ``error``;
- the **current request counts** in a self-referential condition: it is
  observed as a ``request`` at the decision timepoint before the conditions
  are read;
- **windows** are closed (a witness exactly ``W`` back is in) and bounded at
  24 hours, held when the set is read (``dogwood.py``).

The Cedar is never interpreted here: each temporal clause is computed from
the history into a boolean slot, and the lowered set is decided by
``cedarpy`` with the slots under ``context.dogwood``. Without ``cedarpy`` the
set cannot decide, and every action is refused in a sentence (fail closed).

In ``log_only`` mode the set decides and its answer is recorded, but the
action is let through to the rules — AgentCore's ``LOG_ONLY``.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Literal

from .cedar import CedarCall, Dec, Ext, Uid, cedar_decide, number, ten_thousandths
from .dogwood import (
    MAX_TEMPORAL_OPERATORS,
    MAX_WINDOW_SECONDS,
    SLOT_RECORD,
    Agg,
    And,
    Arith,
    Arr,
    Compare,
    CtxRef,
    DogwoodSet,
    Entity,
    Exists,
    Formerly,
    Lit,
    Not,
    Pred,
    Previous,
    ScopeRef,
    Since,
    Tp,
    Var,
    Wild,
)

EventKind = Literal["request", "response", "error"]
#: How long the log keeps an event: no set reads further back (its most windows, one in another).
HORIZON = timedelta(seconds=MAX_TEMPORAL_OPERATORS * MAX_WINDOW_SECONDS)
#: How many events a session's log holds: 5,000 calls decided and completed.
EVENTS_HELD = 10_000
#: How large a call's arguments, or what it gave back, may be for the log to hold them whole (in characters:
#: a string its length, a name its length, a number eight). Above it, the log holds their digest.
ARGUMENTS_HELD = 4_096
#: Among arguments too large to hold whole, how long a string may be to stay as it is: a longer one is held
#: as its digest.
VALUE_HELD = 256
_DIGEST_WEIGHT = 72
_I64 = (-(2**63), 2**63 - 1)


class _Missing:
    def __repr__(self) -> str:
        return "MISSING"


MISSING: Any = _Missing()


@dataclass(frozen=True)
class Digest:
    """What the history holds of a value too large to keep: which value it was, and how large."""

    sha256: str
    size: int
    """The value's length in characters: a string's own, anything else's as JSON."""

    def row(self) -> dict[str, Any]:
        return {"sha256": self.sha256, "size": self.size}


class Unreadable(Exception):
    """A condition read a value of which the history holds a digest only: it cannot be decided."""

    def __init__(self, action: str, path: str, size: int) -> None:
        super().__init__(f"{path} of {action} is held as a digest ({size} characters)")
        self.action = action
        self.path = path
        self.size = size


def _weight(item: Any) -> int:
    kind = type(item)
    if kind is str or kind is bytes:
        return len(item)
    if kind is Digest:
        return _DIGEST_WEIGHT
    if isinstance(item, (str, bytes, bytearray)):
        return len(item)
    return 8


def _fits(value: Any, room: int, longest: int) -> bool:
    """Whether a value weighs ``room`` at most with no string over ``longest``; stops at the first that does not."""
    stack = [value]
    while stack:
        item = stack.pop()
        kind = type(item)
        if kind is dict or (kind is not str and isinstance(item, Mapping)):
            for name, inner in item.items():
                room -= len(name) if type(name) is str else 8
                stack.append(inner)
        elif kind is list or kind is tuple:
            stack.extend(item)
        else:
            weight = _weight(item)
            if weight > longest and kind is not Digest:
                return False
            room -= weight
        if room < 0:
            return False
    return True


def _weighs(value: Any) -> int:
    if isinstance(value, Mapping):
        return sum((len(name) if type(name) is str else 8) + _weighs(inner) for name, inner in value.items())
    if isinstance(value, (list, tuple)):
        return sum(_weighs(inner) for inner in value)
    return _weight(value)


def _digest(value: Any) -> Digest:
    if isinstance(value, str):
        return Digest(hashlib.sha256(value.encode("utf-8")).hexdigest(), len(value))
    if isinstance(value, (bytes, bytearray)):
        return Digest(hashlib.sha256(bytes(value)).hexdigest(), len(value))
    text = json.dumps(value, sort_keys=True, default=str)
    return Digest(hashlib.sha256(text.encode("utf-8")).hexdigest(), len(text))


def _shorter(value: Any, longest: int) -> Any:
    """A value with each string too long, and each list holding one, replaced by its digest."""
    if isinstance(value, Mapping):
        return {name: _shorter(inner, longest) for name, inner in value.items()}
    if isinstance(value, (list, tuple)):
        return value if _fits(value, 2**62, longest) else _digest(value)
    return _digest(value) if _weight(value) > longest and not isinstance(value, Digest) else value


def held(value: dict[str, Any], room: int = ARGUMENTS_HELD, longest: int = VALUE_HELD) -> dict[str, Any] | Digest:
    """What the history holds of a call's arguments, or of what it gave back.

    The value itself while it weighs ``room`` at most. Otherwise each
    string over ``longest`` (and each list that holds one) becomes its
    :class:`Digest`, the rest staying as it is; and when that still weighs
    over ``room`` — many values, none long — the whole becomes one digest.
    A condition that reads a digest cannot be decided (:class:`Unreadable`).
    """
    if _fits(value, room, room):
        return value
    shorter = _shorter(value, longest)
    return shorter if _weighs(shorter) <= room else _digest(value)


def _holds_digest(value: Any) -> bool:
    if isinstance(value, Digest):
        return True
    if isinstance(value, Mapping):
        return any(_holds_digest(inner) for inner in value.values())
    return False


def _plain(value: Any) -> Any:
    if isinstance(value, Digest):
        return value.row()
    if isinstance(value, Mapping):
        return {name: _plain(inner) for name, inner in value.items()}
    return value


@dataclass(frozen=True)
class Event:
    """One event of a session: a request, a response or an error, on one call."""

    kind: EventKind
    action: str
    principal: str
    resource: str
    at: datetime
    key: str
    input: dict[str, Any] | Digest = field(default_factory=dict)
    output: dict[str, Any] | Digest = field(default_factory=dict)
    shortened: bool = False
    """Whether a digest stands for some of the input or the output (:func:`held`)."""

    def get(self, path: str) -> Any:
        """A field of the event as a predicate names it; ``MISSING`` when it carries none."""
        if path in ("eventPrincipal", "callerPrincipal"):
            return Uid(self.principal)
        if path in ("eventResource", "callerResource"):
            return Uid(self.resource)
        if path == "requestId":
            return self.key
        head, _, rest = path.partition(".")
        if head not in ("input", "output") or not rest:
            return MISSING
        if self.shortened:
            return self._read(head, rest.split("."))
        return _walk(self.input if head == "input" else self.output, rest.split("."))

    def _read(self, head: str, path: Sequence[str]) -> Any:
        """A field of an event that holds a digest: the field when it is held, :class:`Unreadable` when it is not."""
        value: Any = self.input if head == "input" else self.output
        said = head
        for part in path:
            if isinstance(value, Digest):
                raise Unreadable(self.action, said, value.size)
            if not isinstance(value, Mapping) or part not in value:
                return MISSING
            value = value[part]
            said = f"{said}.{part}"
        if isinstance(value, Digest):
            raise Unreadable(self.action, said, value.size)
        if _holds_digest(value):
            raise Unreadable(self.action, said, _digest(_plain(value)).size)
        if value is None:
            return MISSING
        return number(value) if isinstance(value, float) else value

    def row(self) -> dict[str, Any]:
        """The event as the audit and the tests read it."""
        return {
            "kind": self.kind,
            "action": self.action,
            "principal": self.principal,
            "resource": self.resource,
            "input": _plain(self.input) if self.shortened else self.input,
            "output": _plain(self.output) if self.shortened else self.output,
            "at": self.at.isoformat(),
            "key": self.key,
        }


def _walk(value: Any, path: Sequence[str]) -> Any:
    for part in path:
        if not isinstance(value, Mapping) or part not in value:
            return MISSING
        value = value[part]
    if value is None:
        return MISSING  # a null is a field that is not there
    return number(value) if isinstance(value, float) else value


class EventLog:
    """A session's history: what the Shield decided and what completed, oldest first.

    Timestamps are kept strictly increasing (a clock that steps back is
    read as the last moment plus a microsecond).

    The log is bounded twice. Events older than the horizon — the furthest
    a set may read — are dropped as new ones arrive. And it holds ``limit``
    events at most: one more, and the oldest goes. ``lost`` is the moment
    of the latest event that left: a set whose windows read back to that
    moment or before it no longer has the whole of what it reads, and
    refuses (:func:`evaluate`). A set that reads a shorter time back
    decides as before.

    What an event holds is bounded too (``arguments``, ``value``): a call's
    arguments, and what it gave back, are held whole while they fit, and
    as digests above that (:func:`held`).

    A call's decision and its end are found by the call's key, in one
    lookup, and the oldest event leaves in one step: recording an event
    costs the same at the session's first call and at its hundred-thousandth.
    """

    def __init__(
        self,
        horizon: timedelta = HORIZON,
        limit: int = EVENTS_HELD,
        *,
        arguments: int = ARGUMENTS_HELD,
        value: int = VALUE_HELD,
    ) -> None:
        if limit < 2:
            raise ValueError("a history holds at least two events: a call and its end")
        self.horizon = horizon
        self.limit = limit
        self.arguments = arguments
        self.value = value
        self.events: deque[Event] = deque()
        self.lost: datetime | None = None
        """The moment of the latest event no longer held; ``None`` while nothing left."""
        # By key: the call's decisions (its request or its error, and the error it ended with), and its end.
        self._decisions: dict[str, list[Event]] = {}
        self._ended: dict[str, Event] = {}

    def __len__(self) -> int:
        return len(self.events)

    def holds_since(self, moment: datetime) -> bool:
        """Whether every event from ``moment`` on is still held."""
        return self.lost is None or self.lost < moment

    def without(self, key: str) -> EventLog:
        """What the session did beside one call: to read the rules in time again for a call that waited."""
        beside = EventLog(self.horizon, self.limit, arguments=self.arguments, value=self.value)
        beside.events = deque(each for each in self.events if each.key != key)
        beside.lost = self.lost
        return beside

    def _moment(self, at: datetime) -> datetime:
        if self.events and at <= self.events[-1].at:
            return self.events[-1].at + timedelta(microseconds=1)
        return at

    def _append(self, event: Event) -> Event:
        """Add an event whose moment is the log's (``_moment``); what is too old or one too many leaves."""
        events = self.events
        events.append(event)
        cut = event.at - self.horizon
        while len(events) > self.limit or events[0].at < cut:
            gone = events.popleft()
            self.lost = gone.at if self.lost is None else max(self.lost, gone.at)
            decisions = self._decisions.get(gone.key)
            if decisions is not None:
                kept = [each for each in decisions if each is not gone]
                if kept:
                    self._decisions[gone.key] = kept
                else:
                    del self._decisions[gone.key]
            if self._ended.get(gone.key) is gone:
                del self._ended[gone.key]
        return event

    def _drop(self, event: Event) -> None:
        """Take one event out, looked for from the latest: what is replaced was said a moment ago."""
        for index in range(len(self.events) - 1, -1, -1):
            if self.events[index] is event:
                del self.events[index]
                return

    def _decision(self, key: str) -> Event | None:
        found = self._decisions.get(key)
        return found[-1] if found else None

    def decided(self, key: str, call: CedarCall, *, allowed: bool, at: datetime) -> Event:
        """A call decided: a ``request`` when it may go on, an ``error`` when it was refused.

        A call decided again (its input completed by a later update) replaces
        its earlier decision.
        """
        for earlier in self._decisions.pop(key, ()):
            self._drop(earlier)
        given = call.input
        kept = held(given, self.arguments, self.value)
        event = self._append(
            Event(
                kind="request" if allowed else "error",
                action=call.action,
                principal=call.principal,
                resource=call.resource,
                at=self._moment(at),
                key=key,
                input=kept,
                shortened=kept is not given,
            )
        )
        self._decisions[key] = [event]
        return event

    def refused(self, key: str, at: datetime) -> Event | None:
        """The person refused a call that was asked: its ``request`` becomes an ``error``."""
        kept = self._decision(key)
        if kept is None or kept.kind == "error":
            return kept
        self._drop(kept)
        event = self._append(replace(kept, kind="error", at=self._moment(at)))
        self._decisions[key] = [event]
        return event

    def ended(self, key: str, at: datetime, *, ok: bool, output: Any = None) -> Event | None:
        """A call that ran ended: a ``response`` with its output, or an ``error`` when it failed."""
        kept = self._decision(key)
        if kept is None or kept.kind == "error" or key in self._ended:
            return None
        given = dict(output) if ok and isinstance(output, Mapping) else {}
        gave = held(given, self.arguments, self.value)
        event = self._append(
            Event(
                kind="response" if ok else "error",
                action=kept.action,
                principal=kept.principal,
                resource=kept.resource,
                at=self._moment(at),
                key=key,
                input=kept.input,
                output=gave,
                shortened=kept.shortened or gave is not given,
            )
        )
        self._ended[key] = event
        if not ok:
            # A call that failed is an error from now on: it ends once, and is not refused again.
            self._decisions.setdefault(key, []).append(event)
        return event

    def rows(self) -> list[dict[str, Any]]:
        return [event.row() for event in self.events]


# -- evaluating one temporal condition -------------------------------------------------------


def _canonical(value: Any) -> Any:
    """A value in a form that is the same for any two values Dogwood finds equal, and for no others.

    Values of different types are never equal. A decimal is its number, an array a set (its order and its
    repetitions aside), and a record's null member is absent.
    """
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["long", value]
    if isinstance(value, float):
        return _canonical(number(value))
    if isinstance(value, Dec):
        units = ten_thousandths(value)
        return ["decimal", str(value) if units is None else units]
    if isinstance(value, Uid):
        return ["entity", str(value)]
    if isinstance(value, Ext):
        # As written: Dogwood's validator refuses these types in a temporal clause, and its interpreter reads the text.
        return ["extension", value.function, value.arg]
    if isinstance(value, Mapping):
        return ["record", [[str(k), _canonical(v)] for k, v in sorted(value.items()) if v is not None]]
    if isinstance(value, (list, tuple)):
        return ["set", sorted({_key(item) for item in value if item is not None})]
    return ["string", str(value)]


def _same(left: Any, right: Any) -> bool:
    if type(left) is type(right) and isinstance(left, (str, bool, int)) and not isinstance(left, Dec):
        return bool(left == right)
    return bool(_canonical(left) == _canonical(right))


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _clamp(value: int) -> int:
    return max(_I64[0], min(_I64[1], value))


def _key(value: Any) -> str:
    return json.dumps(_canonical(value))


class Evaluator:
    """One condition at one decision: the events up to and including the current request."""

    def __init__(self, events: Sequence[Event], call: CedarCall) -> None:
        self.events = events if isinstance(events, list) else list(events)
        self.call = call

    def holds(self, cond: Any) -> bool:
        """Whether the condition holds at the last event (the current request)."""
        return bool(self.rows(cond, len(self.events) - 1, {}))

    def _within(self, i: int, window_seconds: int) -> range:
        events = self.events
        since = events[i].at - timedelta(seconds=window_seconds)
        j = i
        while j > 0 and events[j - 1].at >= since:
            j -= 1
        return range(i, j - 1, -1)

    def rows(self, cond: Any, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        """The assignments under which ``cond`` holds at timepoint ``i``, extending ``env``."""
        handler = _CONDITIONS.get(type(cond))
        if handler is None:
            raise TypeError(f"{type(cond).__name__} is not a temporal condition")
        return handler(self, cond, i, env)

    def _pred(self, cond: Pred, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        event = self.events[i]
        if event.action != cond.action or event.kind != cond.kind:
            return []
        bound = dict(env)
        for path, term in cond.fields:
            if isinstance(term, Wild):
                continue
            value = event.get(path)
            if value is MISSING:
                return []
            if isinstance(term, Var) and term.name not in bound:
                bound[term.name] = value
                continue
            wanted = self.value(term, i, bound)
            if wanted is MISSING or not _same(value, wanted):
                return []
        return [bound]

    def _tp(self, cond: Tp, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        if cond.var in env:
            return [env] if env[cond.var] == i else []
        return [{**env, cond.var: i}]

    def _formerly(self, cond: Formerly, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        return [row for j in self._within(i, cond.window.seconds) for row in self.rows(cond.body, j, env)]

    def _previous(self, cond: Previous, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        if i == 0 or (self.events[i].at - self.events[i - 1].at).total_seconds() > cond.window.seconds:
            return []
        return self.rows(cond.body, i - 1, env)

    def _since(self, cond: Since, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for j in self._within(i, cond.window.seconds):
            for anchor in self.rows(cond.right, j, env):
                if all(self.rows(cond.left, k, anchor) for k in range(j + 1, i + 1)):
                    found.append(anchor)
        return found

    def _not(self, cond: Not, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        return [] if self.rows(cond.body, i, env) else [env]

    def _and(self, cond: And, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        return [right for left in self.rows(cond.left, i, env) for right in self.rows(cond.right, i, left)]

    def _exists(self, cond: Exists, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        inner = {k: v for k, v in env.items() if k != cond.var}
        seen: dict[str, dict[str, Any]] = {}
        for row in self.rows(cond.body, i, inner):
            kept = {k: v for k, v in row.items() if k != cond.var}
            if cond.var in env:
                kept[cond.var] = env[cond.var]
            seen.setdefault(_key(kept), kept)
        return list(seen.values())

    def _compare(self, cond: Compare, i: int, env: dict[str, Any]) -> list[dict[str, Any]]:
        if cond.op == "==":
            for var, other in ((cond.left, cond.right), (cond.right, cond.left)):
                if isinstance(var, Var) and var.name not in env:
                    value = self.value(other, i, env)
                    return [] if value is MISSING else [{**env, var.name: value}]
        left, right = self.value(cond.left, i, env), self.value(cond.right, i, env)
        if left is MISSING or right is MISSING:
            return []
        if cond.op in ("==", "!="):
            return [env] if _same(left, right) == (cond.op == "==") else []
        a, b = _int(left), _int(right)
        if a is None or b is None:
            return []
        holds = {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[cond.op]
        return [env] if holds else []

    def value(self, term: Any, i: int, env: dict[str, Any]) -> Any:
        """A term's value at timepoint ``i``; ``MISSING`` when it does not resolve."""
        if isinstance(term, Lit):
            return Dec(term.value) if term.decimal else term.value
        if isinstance(term, Var):
            return env.get(term.name, MISSING)
        if isinstance(term, Wild):
            return MISSING
        if isinstance(term, Entity):
            return Uid(term.uid)
        if isinstance(term, (CtxRef, ScopeRef)):
            return self._reference(term)
        if isinstance(term, Arr):
            items = [self.value(item, i, env) for item in term.items]
            return MISSING if any(item is MISSING for item in items) else items
        if isinstance(term, Agg):
            return self._aggregate(term, i, env)
        if isinstance(term, Arith):
            a, b = _int(self.value(term.left, i, env)), _int(self.value(term.right, i, env))
            if a is None or b is None:
                return MISSING
            return _clamp({"+": a + b, "-": a - b, "*": a * b}[term.op])
        raise TypeError(f"{type(term).__name__} is not a term")

    def _reference(self, term: CtxRef | ScopeRef) -> Any:
        if isinstance(term, CtxRef):
            return _walk(self.call.context, term.path)
        if term.name == "principal":
            return _walk(self.call.principal_attrs, term.attrs) if term.attrs else Uid(self.call.principal)
        return MISSING if term.attrs else Uid(self.call.resource)

    def _aggregate(self, agg: Agg, i: int, env: dict[str, Any]) -> int:
        names = [name for name, _ in agg.domain]
        inner = {k: v for k, v in env.items() if k not in names}
        tuples: dict[str, tuple[Any, ...]] = {}
        for row in self.rows(agg.where, i, inner):
            if all(name in row for name in names):
                values = tuple(row[name] for name in names)
                tuples.setdefault(json.dumps([_canonical(value) for value in values]), values)
        if agg.kind == "count":
            return len(tuples)
        column = names.index(agg.value or "")
        return _clamp(sum(_int(values[column]) or 0 for values in tuples.values()))


#: How each kind of condition is read.
_CONDITIONS: dict[type, Any] = {
    Pred: Evaluator._pred,
    Tp: Evaluator._tp,
    Formerly: Evaluator._formerly,
    Previous: Evaluator._previous,
    Since: Evaluator._since,
    Not: Evaluator._not,
    And: Evaluator._and,
    Exists: Evaluator._exists,
    Compare: Evaluator._compare,
}


# -- deciding a call against a set -----------------------------------------------------------


@dataclass(frozen=True)
class TemporalAnswer:
    """What a set decided for one call, and why, in a sentence."""

    allowed: bool
    sentence: str
    decided_by: tuple[str, ...] = ()
    slots: dict[str, bool] = field(default_factory=dict)


def current_request(call: CedarCall, at: datetime, key: str = "current") -> Event:
    """The call being decided, observed as a ``request`` at the decision timepoint."""
    return Event(
        kind="request",
        action=call.action,
        principal=call.principal,
        resource=call.resource,
        at=at,
        key=key,
        input=call.input,
    )


def _names(parsed: DogwoodSet, reasons: Sequence[str]) -> tuple[str, ...]:
    names: list[str] = []
    for reason in reasons:
        digits = reason.removeprefix("policy")
        names.append(
            parsed.policies[int(digits)].name if digits.isdigit() and int(digits) < len(parsed.policies) else reason
        )
    return tuple(names)


def _span(seconds: int) -> str:
    for unit, name in ((3600, "hour"), (60, "minute")):
        if seconds % unit == 0:
            count = seconds // unit
            return f"{count} {name}{'' if count == 1 else 's'}"
    return f"{seconds} seconds"


def evaluate(
    parsed: DogwoodSet,
    call: CedarCall,
    history: Sequence[Event],
    at: datetime,
    *,
    lost: datetime | None = None,
) -> TemporalAnswer:
    """Decide one call: the temporal slots from the history and the current request, then Cedar.

    Only the events the set's windows reach are read (``parsed.reach``), from
    the latest back: deciding costs what the windows hold, whatever the
    session holds.

    Parameters
    ----------
    parsed : DogwoodSet
        The policy set, parsed and lowered.
    call : CedarCall
        The call being decided.
    history : sequence of Event
        The session's events before it, oldest first.
    at : datetime
        The decision's moment.
    lost : datetime, optional
        The moment of the latest event the history no longer holds
        (``EventLog.lost``). A set that reads back to it or before cannot
        decide, and the call is refused: a history that is short of what a
        condition reads may permit what the whole would forbid.

    Returns
    -------
    TemporalAnswer
        Allowed or not, with the policies that decided and the slots computed.
    """
    last = history[-1].at if history else None
    moment = at if last is None or at > last else last + timedelta(microseconds=1)
    since = moment - timedelta(seconds=parsed.reach)
    if lost is not None and lost >= since:
        return TemporalAnswer(
            allowed=False,
            sentence=(
                f"the dogwood policies read the last {_span(parsed.reach)} of the session and its history holds "
                f"its last {len(history)} events, which is less: they cannot decide {call.action} by "
                f"{call.principal}, so it is denied"
            ),
        )
    events = [current_request(call, moment)]
    for event in reversed(history):
        if event.at < since:
            break
        events.append(event)
    events.reverse()
    evaluator = Evaluator(events, call)
    try:
        slots = {slot: evaluator.holds(cond) for slot, cond in parsed.slots()}
    except Unreadable as unread:
        return TemporalAnswer(
            allowed=False,
            sentence=(
                f"the dogwood policies read {unread.path} of an earlier {unread.action} call, and the session's "
                f"history holds only a digest of it ({unread.size} characters, too large to hold): they cannot "
                f"decide {call.action} by {call.principal}, so it is denied"
            ),
        )
    answer = cedar_decide(parsed.lowered, call, {SLOT_RECORD: slots})
    who = f"{call.action} by {call.principal}"
    if answer.unavailable:
        return TemporalAnswer(
            allowed=False,
            slots=slots,
            sentence=(
                "the dogwood policies cannot decide: cedarpy is not installed (pip install "
                "'datalayer-agent-shield[cedar]'), and nothing is permitted unsaid"
            ),
        )
    if answer.errors:
        return TemporalAnswer(
            allowed=False,
            slots=slots,
            sentence=f"the dogwood policies could not decide {who} ({'; '.join(answer.errors)}), so it is denied",
        )
    names = _names(parsed, answer.reasons)
    if answer.allowed:
        return TemporalAnswer(
            allowed=True, slots=slots, decided_by=names, sentence=f"the dogwood policy {', '.join(names)} permits {who}"
        )
    if names:
        return TemporalAnswer(
            allowed=False,
            slots=slots,
            decided_by=names,
            sentence=f"the dogwood policy {', '.join(names)} forbids {who} (a forbid overrides any permit)",
        )
    return TemporalAnswer(
        allowed=False,
        slots=slots,
        sentence=f"no dogwood policy permits {who} as the session stands (deny by default)",
    )


__all__ = [
    "ARGUMENTS_HELD",
    "EVENTS_HELD",
    "HORIZON",
    "MISSING",
    "VALUE_HELD",
    "Digest",
    "Evaluator",
    "Event",
    "EventKind",
    "EventLog",
    "TemporalAnswer",
    "Unreadable",
    "current_request",
    "evaluate",
    "held",
]
