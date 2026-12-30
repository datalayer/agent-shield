# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""*Do it if I asked*, decided from what the person approved in advance.

A rule that says *do it if I asked* acts only on what the person approved
before — *send replies to my team, until Friday* — and asks otherwise. Never
from a model's reading of the conversation: from an approval the person gave,
can read back and can revoke.

**What covers a call.** An approval of the agent, standing (not ended), for
an action the call does — and every class the call has is that action or
reading, so an approval to send never covers a tool that sends and deletes.
When it names recipients, every recipient the call's arguments name is one
of them — an address, everyone at a domain (``@example.com``) or a channel
(``#support``) — and a call naming none is not covered: *to my team* is not
*to anyone*.

This module is the model and the test. Where the approvals are kept and how
they are read is the host's: it passes a snapshot to the decision, and one it
could not read is no approval — the person is asked.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .engine import READ, RuleDecision

#: The arguments a call names its recipients in.
RECIPIENT_KEYS: tuple[str, ...] = (
    "to",
    "cc",
    "bcc",
    "recipient",
    "recipients",
    "email",
    "emails",
    "address",
    "addresses",
    "attendees",
    "channel",
    "channels",
)


@dataclass(frozen=True)
class AdvanceApproval:
    """One approval a person gave in advance: an agent, an action, to whom, until when, in their words."""

    uid: str
    agent: str
    action: str
    to: tuple[str, ...]
    words: str
    until: str

    @classmethod
    def of(cls, raw: Mapping[str, Any]) -> AdvanceApproval:
        """Read one approval from a mapping; a missing field is empty, and an empty ``until`` never stands."""
        return cls(
            uid=str(raw.get("uid") or ""),
            agent=str(raw.get("agent") or ""),
            action=str(raw.get("action") or ""),
            to=tuple(str(item).lower() for item in raw.get("to") or ()),
            words=str(raw.get("words") or ""),
            until=str(raw.get("until") or ""),
        )

    @property
    def sentence(self) -> str:
        """What the person approved, in their words, and until when."""
        return f"You approved in advance: “{self.words}”, until {self.until[:10]}."


def _values(value: Any) -> list[str]:
    """The addresses one argument names: a list, a comma-separated text, objects with an email."""
    if isinstance(value, str):
        return [part.strip() for part in value.replace(";", ",").split(",")]
    if isinstance(value, (list, tuple)):
        found: list[str] = []
        for item in value:
            if isinstance(item, Mapping):
                found += _values(item.get("email") or item.get("address") or "")
            else:
                found += _values(item)
        return found
    if isinstance(value, Mapping):
        return _values(value.get("email") or value.get("address") or "")
    return []


def recipients_of(arguments: Mapping[str, Any] | None) -> list[str]:
    """The recipients a call's arguments name, lower-cased; `Ana <ana@example.com>` is read as the address."""
    found: list[str] = []
    for key, value in (arguments or {}).items():
        if str(key).lower() not in RECIPIENT_KEYS:
            continue
        for item in _values(value):
            item = item.strip().lower()
            if "<" in item and item.endswith(">"):
                item = item[item.rindex("<") + 1 : -1].strip()
            if item and item not in found:
                found.append(item)
    return found


def reaches(recipient: str, allowed: str) -> bool:
    """Whether one recipient is one an approval names: itself, its domain, or its channel."""
    recipient = recipient.lower()
    if allowed.startswith("#"):
        return recipient.lstrip("#") == allowed[1:]
    if allowed.startswith("@"):
        return "@" in recipient and recipient.rsplit("@", 1)[1] == allowed[1:]
    return recipient == allowed


def stands(approval: AdvanceApproval, now: datetime | None = None) -> bool:
    """Whether an approval has not ended; one with no end, or an end nobody can read, does not stand."""
    if not approval.until:
        return False
    try:
        until = datetime.fromisoformat(approval.until.replace("Z", "+00:00"))
    except ValueError:
        return False
    until = until if until.tzinfo else until.replace(tzinfo=timezone.utc)
    return until > (now or datetime.now(timezone.utc))


def covers(
    approval: AdvanceApproval,
    decision: RuleDecision,
    arguments: Mapping[str, Any] | None = None,
    *,
    now: datetime | None = None,
) -> bool:
    """Whether an approval given in advance covers one call, as decided."""
    if not stands(approval, now):
        return False
    classes = set(decision.classes)
    if approval.action not in classes or not classes <= {approval.action, READ}:
        return False
    if not approval.to:
        return True
    named = recipients_of(arguments)
    return bool(named) and all(any(reaches(recipient, allowed) for allowed in approval.to) for recipient in named)


def covering(
    approvals: Sequence[AdvanceApproval],
    agent: str,
    decision: RuleDecision,
    arguments: Mapping[str, Any] | None = None,
    *,
    now: datetime | None = None,
) -> AdvanceApproval | None:
    """The approval of ``agent`` covering a call, or ``None``: then the person is asked."""
    for approval in approvals:
        if agent and approval.agent == agent and covers(approval, decision, arguments, now=now):
            return approval
    return None


__all__ = ["RECIPIENT_KEYS", "AdvanceApproval", "covering", "covers", "reaches", "recipients_of", "stands"]
