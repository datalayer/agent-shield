# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

from typing import Literal, final

__version__: str
DOGWOOD_VERSION: str
DOGWOOD_REVISION: str
MAX_POLICY_BYTES: int
MAX_SCHEMA_BYTES: int
MAX_TRACE_BYTES: int
MAX_TRACE_EVENTS: int

class DogwoodError(ValueError):
    """Dogwood refuses a text it was given."""

    diagnostics: tuple[Diagnostic, ...]

class InputTooLarge(ValueError):
    """A text is larger than the binding reads; Dogwood was not run."""

class EnginePanic(RuntimeError):
    """The interpreter panicked: a bug in Dogwood or in the binding, never an answer."""

@final
class Diagnostic:
    """One finding. ``line`` and ``column`` count from 1; ``start`` and ``end`` slice ``source``'s text."""

    severity: Literal["error", "warning", "advice"]
    message: str
    code: str | None
    help: str | None
    label: str | None
    source: Literal["policies", "policy_schema", "event_schema", "macros", "trace"] | None
    line: int | None
    column: int | None
    start: int | None
    end: int | None

@final
class Check:
    """What ``check`` found. ``validated`` says the set was also typed against a schema."""

    ok: bool
    validated: bool
    policies: int
    temporal_policies: int
    temporal_blocks: int
    diagnostics: tuple[Diagnostic, ...]

@final
class Lowered:
    """A set as Cedar. Not ``self_contained``: ``temporal_fields`` need Dogwood to be computed."""

    cedar_policies: str
    cedar_schema: str
    cedar_schema_json: str
    self_contained: bool
    temporal_fields: tuple[str, ...]
    decision_kinds: tuple[str, ...]

@final
class Verdict:
    """One decision: ``index`` among the decisions, ``position`` among the trace's events.

    ``rules`` are the positions in the set of the policies that decided; empty for a
    deny by default. A decision with ``errors`` is a deny.
    """

    index: int
    position: int
    timestamp: int
    allowed: bool
    rules: tuple[int, ...]
    errors: tuple[str, ...]

@final
class Rejected:
    """A history event the event schema does not admit: no decision saw it."""

    position: int
    timestamp: int
    reason: str

@final
class Replay:
    """The verdicts of a trace, in order, and the history events left out."""

    verdicts: tuple[Verdict, ...]
    rejected: tuple[Rejected, ...]

def check(
    policies: str,
    *,
    policy_schema: str | None = None,
    event_schema: str | None = None,
    macros: str | None = None,
) -> Check:
    """Read a set: its syntax and its macros, and its types when ``policy_schema`` is given.

    A refusal is a diagnostic of the answer, not an exception.
    """

def format(policies: str, /) -> str:  # noqa: A001
    """The set laid out as ``dogwood format`` does; unchanged when it does not parse."""

def lower(
    policies: str,
    policy_schema: str,
    *,
    event_schema: str | None = None,
    macros: str | None = None,
) -> Lowered:
    """The set as Cedar, with the schema its temporal fields are added to.

    Raises ``DogwoodError`` when Dogwood refuses a text.
    """

def replay(
    policies: str,
    trace: str,
    policy_schema: str,
    *,
    event_schema: str | None = None,
    macros: str | None = None,
) -> Replay:
    """Decide each decision event of a trace, over the events before it.

    Raises ``DogwoodError`` when Dogwood refuses a text.
    """

def _panic(said: str) -> None:
    """Panic on the interpreter's thread (the tests)."""
