# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A policy document's ``aarm`` section: what AARM asks beyond allow, ask and deny.

The Rules of a document decide one action on its own. This section decides
it *in the session it happens in* (https://aarm.dev, requirements R3, R4 and
R7):

- ``context``: rules that read what the session has accumulated — the labels
  of the data it touched and the actions it took — and decide **allow**,
  **step_up**, **defer** or **deny**. *No send after a secret was read* is
  one; *a delete goes on once a person confirmed the ticket* is another;
- ``modify``: transformations applied to an action that goes on — arguments
  redacted, set or removed — so that what executes is the modified action;
- ``intent``: how far a session may drift from what it was asked before a
  person is asked (``soft``) or the action is suspended (``hard``);
- ``timeouts`` and ``resolvers``: how long a step-up and a deferral wait
  before they become a deny, and who may resolve a deferral.

The section is pure data: :mod:`agent_shield.aarm` reads it.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent_shield.vocabulary import ActionClass

#: AARM's five decisions (R4), as a receipt says them.
AarmDecision = Literal["ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER"]
AARM_DECISIONS: tuple[str, ...] = ("ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER")

#: What a context rule may decide.
ContextDecision = Literal["allow", "step_up", "defer", "deny"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ContextRule(_Strict):
    """One context-dependent decision: it matches an action *after* the session carries its labels."""

    name: str = Field(min_length=1, description="A short name; every sentence quotes it.")
    decision: ContextDecision = Field(
        title="Context decision",
        description="What the rule decides once the session carries the labels: allow, step_up, defer or deny.",
    )
    after: list[str] = Field(
        min_length=1,
        description=(
            "The labels the session must already carry, all of them: sensitive, external, outside, "
            "destructive, open_world, did:<class>, tool:<name>, or a label a host adds (confirmed:<what>)."
        ),
    )
    classes: list[ActionClass] = Field(
        default_factory=list, description="The classes the rule names; empty names every class."
    )
    tools: list[str] = Field(
        default_factory=list, description="Globs on the tool's name (fnmatch); empty names every tool."
    )
    reason: str | None = Field(default=None, description="Why; shown in the sentence.")


class Modify(_Strict):
    """One transformation of an action that goes on (AARM's MODIFY)."""

    name: str = Field(min_length=1, description="A short name; every sentence quotes it.")
    classes: list[ActionClass] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list, description="Globs on the tool's name; empty names every tool.")
    redact: bool = Field(default=False, description="Every credential-looking span of the arguments is replaced.")
    set: dict[str, Any] = Field(default_factory=dict, description="Arguments written over the tool's own.")
    remove: list[str] = Field(default_factory=list, description="Arguments taken away.")
    reason: str | None = None

    @model_validator(mode="after")
    def _changes_something(self) -> Modify:
        if not (self.redact or self.set or self.remove):
            raise ValueError(f"the modification {self.name!r} changes nothing: say redact, set or remove")
        both = sorted(set(self.set) & set(self.remove))
        if both:
            raise ValueError(f"the modification {self.name!r} both sets and removes {', '.join(both)}")
        return self


def names_call(row: ContextRule | Modify, action_class: str | None, tool: str) -> bool:
    """Whether a context rule or a modification names a call: its class, and its tool by glob."""
    if row.classes and action_class not in row.classes:
        return False
    return not row.tools or any(fnmatchcase(tool, pattern) for pattern in row.tools)


class Drift(_Strict):
    """How far from its stated intent a session may go, between 0 (the same) and 1 (unrelated)."""

    soft: float = Field(ge=0, le=1, description="At or above it a person is asked (STEP_UP).")
    hard: float = Field(ge=0, le=1, description="At or above it the action is suspended (DEFER).")

    @model_validator(mode="after")
    def _soft_before_hard(self) -> Drift:
        if self.soft > self.hard:
            raise ValueError(f"a soft drift ({self.soft}) cannot be above the hard one ({self.hard})")
        return self


class Intent(_Strict):
    drift: Drift
    window: int = Field(default=5, ge=1, le=100, description="How many of the latest actions the drift is read over.")


class Timeouts(_Strict):
    """How long a suspended action waits; after it, the action is denied."""

    step_up_seconds: int = Field(default=300, ge=1, le=86_400)
    defer_seconds: int = Field(default=900, ge=1, le=604_800)


class Aarm(_Strict):
    """The ``aarm`` section of a policy document."""

    context: list[ContextRule] = Field(default_factory=list)
    modify: list[Modify] = Field(default_factory=list)
    intent: Intent | None = None
    timeouts: Timeouts | None = None
    resolvers: list[str] = Field(
        default_factory=list, description="Who may resolve a deferral: roles or accounts, as the host names them."
    )

    @model_validator(mode="after")
    def _names_unique(self) -> Aarm:
        for kind, rows in (("context rule", self.context), ("modification", self.modify)):
            seen: set[str] = set()
            for row in rows:
                if row.name in seen:
                    raise ValueError(f"the {kind} {row.name!r} is named twice")
                seen.add(row.name)
        return self


__all__ = [
    "AARM_DECISIONS",
    "Aarm",
    "AarmDecision",
    "ContextDecision",
    "ContextRule",
    "Drift",
    "Intent",
    "Modify",
    "Timeouts",
]
