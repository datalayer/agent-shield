# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What each session did so far: what the limits and the rules in time of every level read.

A host keeps one :class:`SessionUses`, and decides every call of a session
with the :class:`SessionUse` it finds there — by session and by agent, so
that an agent made again while a session runs goes on from what was done. It
is counters, the soft limits a person said yes to, the labels of the
session's context, how far it drifted from what it was asked, and its events.
None of it starts again from nothing:

- **the counters, the yeses, the labels and the drift** (a few kilobytes) stay until
  the host forgets the session (:meth:`SessionUses.forget`): nothing else lets
  them go, since a counter dropped is a limit reset. A host that never
  forgets a session keeps them all; ``len`` says how many. They go with a
  session when it is paused, and are given back when it is resumed, here or
  elsewhere (:meth:`SessionUses.carried`, :meth:`SessionUses.restore`);
- **the events** are the ``SESSIONS_HELD`` latest sessions'. One session's are
  bounded by :class:`~agent_shield.policy.temporal.EventLog`: 10,000 events,
  each call's arguments and result at most 4,096 characters, or their digest.
  A session whose events are let go, or that is resumed, is refused by the
  rules in time that read back to then, in a sentence, until their window has
  passed.

Finding a session's costs the same however many are kept, and asks nothing.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agent_shield.aarm.context import BUILT_IN_LABELS, DISTANCES_HELD, SessionContext
from agent_shield.guardrails.budget import CREDITS_PER_USD, BudgetState
from agent_shield.policy.decide import LimitState
from agent_shield.policy.temporal import EventLog

#: How many sessions keep their events and their mediator: the latest used.
SESSIONS_HELD = 1024

#: The labels the Shield itself gives for what a session did, beside
#: ``BUILT_IN_LABELS``. A host's own can open something (``confirmed:<what>``).
_DID = ("did:", "tool:")

#: How much of what a session was asked first it carries: the drift is read against its words.
_INTENT_HELD = 4096

#: The counters a session carries when it is paused; a terminal does not outlive it.
_COUNTERS = ("tool_calls", "bytes_written", "model_tokens", "spend")


@dataclass
class SessionUse:
    """What one agent did in one session."""

    limits: LimitState = field(default_factory=LimitState)
    """The counters, and in ``soft_asked`` the limits a person said yes to
    (``LimitState.said_yes``)."""

    history: EventLog = field(default_factory=EventLog)
    labels: set[str] = field(default_factory=set)
    claimed: set[str] = field(default_factory=set)
    """The labels an imported file says it has: they make a decision stricter,
    never looser (:attr:`~agent_shield.aarm.context.SessionContext.claimed`)."""

    distances: deque[float] = field(default_factory=lambda: deque(maxlen=DISTANCES_HELD))
    """How far its latest actions were from what it was asked first: what the documents read the drift over."""

    intent: str | None = None
    """What it was asked first, in the person's words."""

    model: BudgetState = field(init=False)
    mediator: tuple[Any, Any] | None = None
    """The session's mediator, and who made it: the host's to keep here, let go with the events."""

    _read_by: SessionContext | None = field(default=None, repr=False, compare=False)
    """The context that reads it: the intent is stated there."""

    def __post_init__(self) -> None:
        """Count the model's requests in the same counters."""
        self.model = BudgetState(limits=self.limits)

    def share(self, context: SessionContext) -> None:
        """Have a mediator's context read and keep this session's labels, done and claimed, its intent and its drift."""
        if self._read_by is not context:
            self._keep_intent()
            self._read_by = context
        context.intent = self.intent = self.intent or context.intent
        if context.distances is not self.distances:
            self.distances.extend(context.distances)
            context.distances = self.distances
        if context.labels is not self.labels:
            self.labels.update(context.labels)
            context.labels = self.labels
            # Which action gave a label was said of the labels it had.
            context.alone.clear()
        if context.claimed is not self.claimed:
            self.claimed.update(context.claimed)
            context.claimed = self.claimed

    def _keep_intent(self) -> None:
        if self.intent is None and self._read_by is not None:
            self.intent = self._read_by.intent

    def until(self) -> datetime | None:
        """The moment of its latest event, held or let go; ``None`` while it did nothing.

        The later of the two: an event let go may be newer than those held
        (a session resumed where the clock is behind).
        """
        latest, lost = self.history.events[-1].at if self.history.events else None, self.history.lost
        return latest if lost is None else lost if latest is None else max(latest, lost)

    def let_events_go(self, until: datetime | None = None) -> None:
        """Hold no event up to ``until``, its latest unsaid: rules in time that read back to it refuse."""
        lost = until or self.until()
        self.history = EventLog()
        self.history.lost = lost
        self._keep_intent()
        self.mediator = self._read_by = None

    def as_value(self) -> dict[str, Any]:
        """Give what it carries when its session is paused; ``{}`` for nothing done."""
        self._keep_intent()
        until = self.until()
        found = {
            **{name: getattr(self.limits, name) for name in _COUNTERS},
            "asked": sorted(list(each) for each in self.limits.soft_asked),
            "labels": sorted(self.labels),
            "claimed": sorted(self.claimed - self.labels),
            "last_tokens": self.model.last_tokens,
            "last_credits": self.model.last_credits,
            "usd_pending": self.model.usd_pending,
            "unpriced": self.model.unpriced,
            "intent": (self.intent or "")[:_INTENT_HELD],
            "distances": list(self.distances),
            "until": until.isoformat() if until is not None else "",
        }
        return {name: value for name, value in found.items() if value}

    def take(self, value: Mapping[str, Any]) -> None:
        """Take what a session carried: never less than what is known of it here."""
        for name in _COUNTERS:
            if name != "spend":
                setattr(self.limits, name, max(getattr(self.limits, name), int(value.get(name) or 0)))
        self._take_spend(int(value.get("spend") or 0), float(value.get("usd_pending") or 0.0))
        self.limits.soft_asked.update((str(document), str(name)) for document, name in value.get("asked") or ())
        self.labels.update(str(label) for label in value.get("labels") or ())
        self.claimed.update(str(label) for label in value.get("claimed") or ())
        self._keep_intent()
        if not self.distances:
            # Its own are as late as these, or later.
            self.distances.extend(max(0.0, min(1.0, float(each))) for each in value.get("distances") or ())
        if self.intent is None and value.get("intent"):
            self.intent = str(value["intent"])
            if self._read_by is not None:
                self._read_by.intent = self.intent
        model = self.model
        model.last_tokens = max(model.last_tokens, int(value.get("last_tokens") or 0))
        model.last_credits = max(model.last_credits, int(value.get("last_credits") or 0))
        model.unpriced = model.unpriced or str(value.get("unpriced") or "")
        if value.get("until"):
            until, known = datetime.fromisoformat(str(value["until"])), self.until()
            if known is None or known < until:
                self.let_events_go(until)
            elif value.get("incomplete") or all(each.at != until for each in self.history.events):
                # What it did up to then is not held here, whatever it did since.
                lost = self.history.lost
                self.history.lost = until if lost is None else max(lost, until)

    def _take_spend(self, credits: int, usd: float) -> None:
        """Take a spend carried, its credits and its dollars toward the next, read as one sum."""
        # A hair above, as where a response is counted (``BudgetState.spent``); the credits stay whole numbers.
        whole = int(usd * CREDITS_PER_USD + 1e-9)
        carried = (credits + whole, max(0.0, usd - whole / CREDITS_PER_USD))
        if carried > (self.limits.spend, self.model.usd_pending):
            self.limits.spend, self.model.usd_pending = carried


#: What a name that would read as another is carried behind (:func:`_carried_as`).
_APART = "/"


def _carried_as(name: str, agent: str) -> str:
    """The key an agent of a session is carried under, one for each: ``""`` is the session's own, ``agent``.

    Another is carried by its name, behind a ``/`` when that is empty (the
    unnamed agent's) or starts with one.
    """
    if name == agent:
        return ""
    return _APART + name if not name or name.startswith(_APART) else name


def _carried_by(key: str, agent: str) -> str:
    """The agent a key is of, ``agent`` being the session's own: :func:`_carried_as` read back."""
    return key.removeprefix(_APART) if key else agent


class SessionUses:
    """What every session did, by session then by agent.

    Parameters
    ----------
    held : int, optional
        How many sessions are known at most: past it, the one used the
        longest ago is forgotten. For what nothing tells the end of, as a run
        outside a session. Without it each is known until it is forgotten by
        name.
    """

    def __init__(self, held: int | None = None) -> None:
        self._held = held
        self._uses: dict[str, dict[str, SessionUse]] = {}
        #: Those with their events, the latest used last.
        self._whole: OrderedDict[tuple[str, str], SessionUse] = OrderedDict()

    def __len__(self) -> int:
        """How many sessions something is kept of."""
        return len(self._uses)

    def __contains__(self, session: str) -> bool:
        """Whether anything is known of a session."""
        return session in self._uses

    def of(self, session: str, agent: str = "") -> SessionUse:
        """What an agent did in a session so far."""
        agents = self._uses.setdefault(session, {})
        if self._held is not None:
            # The latest used last.
            self._uses[session] = self._uses.pop(session)
            while len(self._uses) > self._held:
                self.forget(next(iter(self._uses)))
        use = agents.get(agent)
        if use is None:
            use = agents[agent] = SessionUse()
        self._whole[(session, agent)] = use
        self._whole.move_to_end((session, agent))
        while len(self._whole) > SESSIONS_HELD:
            self._whole.popitem(last=False)[1].let_events_go()
        return use

    def forget(self, session: str) -> None:
        """Keep nothing of a session: it ended, or was deleted."""
        for agent in self._uses.pop(session, {}):
            self._whole.pop((session, agent), None)

    def clear(self) -> None:
        """Keep nothing of any session (a test)."""
        self._uses.clear()
        self._whole.clear()

    def carried(self, session: str, agent: str) -> dict[str, Any]:
        """Give what a session carries when it is paused, by agent, each under a key of its own.

        The session's own ``agent`` is ``""``, and the unnamed one, when it is another, ``/``.
        """
        found = {_carried_as(name, agent): use.as_value() for name, use in self._uses.get(session, {}).items()}
        return {name: value for name, value in found.items() if value}

    def restore(self, session: str, agent: str, carried: Mapping[str, Mapping[str, Any]]) -> None:
        """Give a session resumed what it carried; ``agent`` is its own agent here.

        Two that are one agent here (the session's own, and another of the
        name its own now has) are counted together, not the larger of the two.
        """
        together: dict[str, dict[str, Any]] = {}
        for key, value in carried.items():
            name = _carried_by(key, agent)
            counted = together.setdefault(name, {**dict.fromkeys(_COUNTERS, 0), "usd_pending": 0.0})
            for counter in _COUNTERS:
                counted[counter] += int(value.get(counter) or 0)
            counted["usd_pending"] += float(value.get("usd_pending") or 0.0)
            self.of(session, name).take({**value, **counted})


#: The most dollars counted toward a credit a session carries: a file that says more, or no number, says nothing.
_USD_HELD = 1_000_000


def _counted(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    found: dict[str, Any] = {
        name: value[name]
        for name in (*_COUNTERS, "last_tokens", "last_credits")
        if type(value.get(name)) is int and value[name] > 0
    }
    pending = value.get("usd_pending")
    if type(pending) in (int, float) and 0 < pending < _USD_HELD:
        found["usd_pending"] = pending
    did = {
        label
        for name in ("labels", "claimed")
        if isinstance(value.get(name), (list, tuple))
        for label in value[name]
        if isinstance(label, str) and (label in BUILT_IN_LABELS or label.startswith(_DID))
    }
    if did:
        found["claimed"] = sorted(did)
    return found


def counted_by(carried: Any, *, at: datetime | None = None) -> dict[str, Any]:
    """What a session carried, of an export: its counts and what it says it did, never a yes nor a whole history.

    The one rule for every import. An export is a file its person can write,
    and the credential a whole host's sessions are imported with may be one
    the agent's own code can read. The counters are taken: they only hold it to
    more. What it did is not known for all that, whatever the file says or
    leaves out, the moment of its latest event included: its history is
    incomplete up to the import (``at``, now unsaid), and the rules in time
    that read back to then refuse until their window has passed. The labels of what the session
    did are taken as said, not as done (:attr:`SessionUse.claimed`). A yes to a soft
    limit, and a host's own label, which can stand for one (``confirmed:<what>``), are not: the person is asked again.
    Nor is what it says it was asked, nor how far it was from it: the drift is read from what the session is asked here.
    """
    until = (at or datetime.now(timezone.utc)).isoformat()
    said = carried if isinstance(carried, Mapping) else {}
    # The session's own agent is there whatever the file says of it.
    return {
        str(agent): {**_counted(value), "until": until, "incomplete": True} for agent, value in {"": {}, **said}.items()
    }


__all__ = ["SESSIONS_HELD", "SessionUse", "SessionUses", "counted_by"]
