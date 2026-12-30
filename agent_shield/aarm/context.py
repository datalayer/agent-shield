# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a session accumulates: its actions, the labels of what it touched, its intent (AARM R2, R7).

Every action put to the Shield is noted here, decided or refused, in a
hash chain: an entry carries the hash of the one before, so an entry changed
or removed afterwards is found (:meth:`SessionContext.verify`). The labels
of the actions that went on stay on the session — ``sensitive`` once a
secret was read, ``external`` once content came from outside — and a
policy's context rules read them at the next action.

The intent is what the session was asked, in the person's words. The
distance of an action from it is a number between 0 and 1 given by a
:data:`Distance`; :func:`lexical_distance` is the one that needs nothing
(shared words), and a host with a model gives its own.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Any

from agent_shield.audit import redact
from agent_shield.policy.model import Action

from .receipts import GENESIS, canonical, digest

#: File names that hold secrets: a read of one labels the session ``sensitive``.
SENSITIVE_NAMES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "*credentials*",
    "*secret*",
    "*.tfvars",
    "kubeconfig*",
)

#: The labels the Shield itself gives; a host may add its own (``confirmed:<what>``).
BUILT_IN_LABELS = ("sensitive", "external", "outside", "destructive", "open_world")

#: An MCP tool's annotations (``tools/list``) and the label each gives when true.
ANNOTATION_LABELS = {"destructiveHint": "destructive", "openWorldHint": "open_world"}


def tool_of(action: Action) -> str:
    """The action's tool as a rule names it: the tool called, or the Shield's own kind."""
    return action.tool or f"shield___{action.kind}"


def _texts(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _texts(item)


def carries_secret(*values: Any) -> bool:
    """Whether any string of the values holds what the audit would redact."""
    return any(redact(text, environment={}) != text for value in values for text in _texts(value))


def labels_of(action: Action, annotations: Mapping[str, Any] | None = None) -> frozenset[str]:  # noqa: C901
    """The labels one action gives the session once it goes on."""
    found: set[str] = set()
    if action.action_class:
        found.add(f"did:{action.action_class}")
    found.add(f"tool:{tool_of(action)}")
    if action.inside is False:
        found.add("outside")
    if action.path:
        name = PurePosixPath(action.path.replace("\\", "/")).name.lower()
        if any(fnmatchcase(name, pattern) for pattern in SENSITIVE_NAMES):
            found.add("sensitive")
    if carries_secret(action.command, action.input):
        found.add("sensitive")
    if action.kind == "fetch" or action.url:
        found.add("external")
    if action.action_class == "delete":
        found.add("destructive")
    for hint, label in ANNOTATION_LABELS.items():
        if annotations and annotations.get(hint) is True:
            found.add(label)
    if annotations and annotations.get("openWorldHint") is True:
        found.add("external")
    return frozenset(found)


def result_labels(result: Any) -> frozenset[str]:
    """The labels an action's result gives: ``sensitive`` when it holds a credential."""
    return frozenset({"sensitive"}) if carries_secret(result) else frozenset()


def action_digest(action: Action) -> str:
    """What binds a decision to its action: the digest of everything that would execute."""
    return digest(
        {
            "kind": action.kind,
            "class": action.action_class,
            "tool": action.tool,
            "path": action.path,
            "command": action.command,
            "url": action.url,
            "bytes": action.bytes,
            "input": action.input,
        }
    )


@dataclass(frozen=True)
class Entry:
    """One action of the session, as the context keeps it."""

    seq: int
    at: str
    action: str
    tool: str
    action_class: str | None
    labels: tuple[str, ...]
    decision: str
    prev: str
    hash: str
    #: ``action`` for an action put to the Shield, ``result`` for what one that went on gave back.
    kind: str = "action"
    #: A result's digest: the output itself is not kept, what proves which output it was is.
    output: str | None = None

    def body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "seq": self.seq,
            "at": self.at,
            "kind": self.kind,
            "action": self.action,
            "tool": self.tool,
            "class": self.action_class,
            "labels": list(self.labels),
            "decision": self.decision,
            "prev": self.prev,
        }
        if self.output is not None:
            body["output"] = self.output
        return body

    def to_json(self) -> dict[str, Any]:
        return {**self.body(), "hash": self.hash}


def output_digest(result: Any) -> str:
    """The digest of what an action gave back, whatever its type: the proof of which output it was."""
    return hashlib.sha256(json.dumps(result, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _entry_hash(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(dict(body))).hexdigest()


@dataclass
class SessionContext:
    """The session's accumulated context: what the policy engine is given at every action."""

    session_id: str | None = None
    intent: str | None = None
    labels: set[str] = field(default_factory=set)
    entries: list[Entry] = field(default_factory=list)
    distances: list[float] = field(default_factory=list)
    #: (entries counted, actions, results): what `summary` has counted so far.
    _counted: tuple[int, int, int] = field(default=(0, 0, 0), repr=False, compare=False)

    @property
    def head(self) -> str:
        return self.entries[-1].hash if self.entries else GENESIS

    def note(self, action: Action, decision: str, labels: Iterable[str], at: datetime | None = None) -> Entry:
        """An action put to the Shield, with what was decided; its labels stay only if it goes on."""
        moment = (at or datetime.now(timezone.utc)).isoformat(timespec="milliseconds")
        body = {
            "seq": len(self.entries) + 1,
            "at": moment,
            "kind": "action",
            "action": action_digest(action),
            "tool": tool_of(action),
            "class": action.action_class,
            "labels": sorted(labels),
            "decision": decision,
            "prev": self.head,
        }
        entry = Entry(
            seq=body["seq"],
            at=moment,
            action=body["action"],
            tool=body["tool"],
            action_class=action.action_class,
            labels=tuple(body["labels"]),
            decision=decision,
            prev=body["prev"],
            hash=_entry_hash(body),
        )
        self.entries.append(entry)
        return entry

    def observe(
        self, action: Action, result: Any, decision: str, labels: Iterable[str], at: datetime | None = None
    ) -> Entry:
        """What an action that went on gave back: its digest and the labels found in it, in the same chain."""
        moment = (at or datetime.now(timezone.utc)).isoformat(timespec="milliseconds")
        body = {
            "seq": len(self.entries) + 1,
            "at": moment,
            "kind": "result",
            "action": action_digest(action),
            "tool": tool_of(action),
            "class": action.action_class,
            "labels": sorted(labels),
            "decision": decision,
            "prev": self.head,
            "output": output_digest(result),
        }
        entry = Entry(
            seq=body["seq"],
            at=moment,
            action=body["action"],
            tool=body["tool"],
            action_class=action.action_class,
            labels=tuple(body["labels"]),
            decision=decision,
            prev=body["prev"],
            hash=_entry_hash(body),
            kind="result",
            output=body["output"],
        )
        self.entries.append(entry)
        return entry

    def carry(self, labels: Iterable[str]) -> None:
        """Labels the session keeps from now on."""
        self.labels.update(labels)

    def verify(self) -> list[str]:
        """What is wrong with the chain; empty when no entry was changed, removed or reordered."""
        problems: list[str] = []
        prev = GENESIS
        for position, entry in enumerate(self.entries, start=1):
            if entry.prev != prev or entry.seq != position:
                problems.append(f"entry {position} does not follow the entry before it")
            if _entry_hash(entry.body()) != entry.hash:
                problems.append(f"entry {position} was changed after it was noted")
            prev = entry.hash
        return problems

    def _counts(self) -> tuple[int, int]:
        """How many actions and results the chain holds, counted once per entry: a receipt is written at
        every decision, and a session of thousands of calls is not walked again each time."""
        seen, actions, results = self._counted
        if seen > len(self.entries):
            seen, actions, results = 0, 0, 0
        for entry in self.entries[seen:]:
            actions += entry.kind == "action"
            results += entry.kind == "result"
        self._counted = (len(self.entries), actions, results)
        return actions, results

    def summary(self) -> dict[str, Any]:
        """What a receipt says of the context: how much, which labels, and the chain's head."""
        actions, results = self._counts()
        return {
            "entries": len(self.entries),
            "actions": actions,
            "results": results,
            "labels": sorted(self.labels),
            "head": self.head,
        }

    def view(self) -> dict[str, Any]:
        """Everything the policy engine receives: every prior action and the data classifications."""
        return {
            "session": self.session_id,
            "intent": self.intent,
            "labels": sorted(self.labels),
            "actions": [entry.to_json() for entry in self.entries],
            "head": self.head,
        }


#: A distance between the stated intent and an action's text: 0 the same, 1 unrelated.
Distance = Callable[[str, str], float]

_WORD = re.compile(r"[a-z0-9]{3,}")
_STOP = frozenset(
    "the and for with from that this into over your you are was has have not all any can its out per via".split()
)


def words(text: str) -> frozenset[str]:
    return frozenset(w for w in _WORD.findall(text.lower()) if w not in _STOP)


def lexical_distance(intent: str, text: str) -> float:
    """One minus the share of the action's words the intent also says; needs no model."""
    said = words(text)
    if not said:
        return 0.0
    return 1.0 - len(said & words(intent)) / len(said)


def action_text(action: Action) -> str:
    """An action in words, for a distance: its title, tool, path, command, address and arguments."""
    parts = [action.title, action.tool or action.kind, action.path, action.command, action.url]
    parts.extend(_texts(action.input or {}))
    return " ".join(part for part in parts if part)


def drift_of(distances: list[float], window: int) -> float:
    """The session's drift: the mean distance of its latest ``window`` actions."""
    latest = distances[-window:]
    return sum(latest) / len(latest) if latest else 0.0


__all__ = [
    "ANNOTATION_LABELS",
    "BUILT_IN_LABELS",
    "SENSITIVE_NAMES",
    "Distance",
    "Entry",
    "SessionContext",
    "action_digest",
    "action_text",
    "carries_secret",
    "drift_of",
    "labels_of",
    "lexical_distance",
    "output_digest",
    "result_labels",
    "tool_of",
    "words",
]
