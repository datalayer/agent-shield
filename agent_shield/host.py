# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a host implements for the Shield: four Protocols, and nothing of the host's comes in.

The Shield decides (:mod:`agent_shield.decision`); a host — a runtime, a
gateway, a coding agent's proxy — knows who the turn is for, where approvals
are answered and how a tool is really called. It says so through these, and
the Shield imports no host, no agent framework and no web framework.

:class:`Host`           who and what the turn under way is, as snapshots;
:class:`Approver`       asks a person and brings back their answer;
:class:`ApprovalStore`  keeps approvals where the host's people answer them
                        (:mod:`agent_shield.approvals.store`);
:class:`ToolGate`       the seam every tool call passes, wherever it is made
                        from — a model's call, code, a skill.

This module imports the approvals model alone (the standard library): a
host can name the Protocols without loading the policy engine.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from agent_shield.approvals.model import Answer, ApprovalRequest, Principal
from agent_shield.approvals.store import ApprovalStore

if TYPE_CHECKING:
    from agent_shield.decision import AgentSnapshot, Decision, SessionSnapshot


@runtime_checkable
class Host(Protocol):
    """The turn under way, as the host knows it. Every answer is read from memory: none waits."""

    def principal(self) -> Principal:
        """Who the turn is for, from a credential the host verified: a person, a visitor, a channel, an agent."""
        ...

    def run_as(self) -> str:
        """The account the agent is run as: a person's own uid, or an organization's."""
        ...

    def agent(self) -> AgentSnapshot:
        """The agent: its uid, its Rules, the action tables."""
        ...

    def session(self) -> SessionSnapshot:
        """The session: its uid, its rules, its switches, the documents in force, what was approved in advance."""
        ...

    def classes_of(self, server: str | None, tool: str) -> Sequence[str] | None:
        """What a tool the catalogue does not know says it does, or ``None``: then the tables answer."""
        ...

    def definition_of(self, server: str | None, tool: str) -> str:
        """The hash of a tool's definition as the host lists it
        (:func:`~agent_shield.approvals.model.definition_hash`); empty when it lists none —
        such a tool cannot be approved, so a call of it that asks is refused."""
        ...

    def notify(self, decision: Decision) -> None:
        """Tell whoever watches the session what was decided (a page, a channel)."""
        ...

    def record(self, row: Mapping[str, Any]) -> None:
        """Keep a decision's audit record. Raising refuses the call: nothing goes on unrecorded."""
        ...


@runtime_checkable
class Approver(Protocol):
    """Asks a person. It is never the agent's own voice: the answer names who gave it."""

    async def ask(self, request: ApprovalRequest) -> Answer | None:
        """The answer of somebody the request waits on, or ``None`` when nobody answered before it expired."""
        ...


@runtime_checkable
class ToolGate(Protocol):
    """Where a tool call is checked before it is made, whoever makes it.

    A host's executor of code, of skills, of a proxy calls it for every tool
    call it is about to make; one that has no gate makes no call.
    """

    async def before_tool_call(
        self, server: str | None, tool: str, arguments: Mapping[str, Any], run: Any
    ) -> Mapping[str, Any]:
        """The arguments as the call must be made, or a :class:`~agent_shield.decision.CallRefused` raised."""
        ...


__all__ = ["ApprovalStore", "Approver", "Host", "ToolGate"]
