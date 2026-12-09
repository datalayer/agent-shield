# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Deferrals: an action suspended until somebody with the standing to decide resolves it (AARM R4).

A step-up asks the person in the session. A deferral is for what that
person cannot settle on the spot: the context is ambiguous or conflicting,
or the session has drifted far from what it was asked. The action has no
effect while it waits; a resolver named by the policy answers it from
outside the session (``agent-shield aarm resolve``, the API, the page), and
with no answer within the policy's time it is denied.

A store keeps the pending ones. :class:`FileDeferrals` is a directory of
JSON files, which a local agent and the CLI share; a host gives its own
(:class:`Deferrals`) to keep them where its people answer.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

from .receipts import shield_home

RESOLUTIONS = ("allow", "deny")


class DeferralError(ValueError):
    """A deferral that cannot be made or resolved."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Deferrals(Protocol):
    """Where pending deferrals are kept."""

    def create(self, deferral: Mapping[str, Any]) -> dict[str, Any]: ...

    def get(self, deferral_id: str) -> dict[str, Any] | None: ...

    def pending(self) -> list[dict[str, Any]]: ...

    def resolve(
        self, deferral_id: str, outcome: str, *, by: str, method: str, note: str | None = None
    ) -> dict[str, Any]: ...


def _resolved(
    deferral: Mapping[str, Any], outcome: str, by: str, method: str, note: str | None, at: datetime
) -> dict[str, Any]:
    if outcome not in RESOLUTIONS:
        raise DeferralError(f"a deferral is resolved allow or deny, not {outcome!r}")
    if deferral.get("resolution"):
        raise DeferralError(f"the deferral {deferral.get('id')} was already resolved")
    resolvers = list(deferral.get("resolvers") or [])
    if resolvers and by not in resolvers and method != "timeout":
        raise DeferralError(
            f"{by} may not resolve the deferral {deferral.get('id')}: its policy names {', '.join(resolvers)}"
        )
    resolution = {"outcome": outcome, "by": by, "method": method, "at": at.isoformat(timespec="milliseconds")}
    if note:
        resolution["note"] = note
    return {**deferral, "resolution": resolution}


def expired(deferral: Mapping[str, Any], now: datetime | None = None) -> bool:
    return (now or _now()) >= datetime.fromisoformat(str(deferral["expires_at"]))


def new_deferral(
    deferral_id: str,
    *,
    session: str | None,
    receipt: str,
    reason: str,
    title: str,
    tool: str,
    action_class: str | None,
    action: str,
    requester: Mapping[str, Any] | None,
    agent: Mapping[str, Any],
    resolvers: list[str],
    timeout_seconds: int,
    now: datetime | None = None,
) -> dict[str, Any]:
    """A pending deferral: what a resolver reads, with no argument of the action."""
    at = now or _now()
    return {
        "id": deferral_id,
        "session": session,
        "receipt": receipt,
        "reason": reason,
        "title": title,
        "tool": tool,
        "class": action_class,
        "action": action,
        "requester": dict(requester) if requester else None,
        "agent": dict(agent),
        "resolvers": resolvers,
        "created_at": at.isoformat(timespec="milliseconds"),
        "expires_at": (at + timedelta(seconds=timeout_seconds)).isoformat(timespec="milliseconds"),
        "resolution": None,
    }


class MemoryDeferrals:
    """Deferrals kept in the process."""

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}

    def create(self, deferral: Mapping[str, Any]) -> dict[str, Any]:
        self._rows[str(deferral["id"])] = dict(deferral)
        return dict(deferral)

    def get(self, deferral_id: str) -> dict[str, Any] | None:
        row = self._rows.get(deferral_id)
        return dict(row) if row else None

    def pending(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._rows.values() if not row.get("resolution")]

    def resolve(
        self, deferral_id: str, outcome: str, *, by: str, method: str, note: str | None = None
    ) -> dict[str, Any]:
        row = self._rows.get(deferral_id)
        if row is None:
            raise DeferralError(f"there is no deferral {deferral_id}")
        self._rows[deferral_id] = _resolved(row, outcome, by, method, note, _now())
        return dict(self._rows[deferral_id])


def default_deferrals_path() -> Path:
    return shield_home() / "deferrals"


class FileDeferrals:
    """Deferrals as JSON files in a directory: the agent writes one, the CLI resolves it."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or default_deferrals_path()

    def _path(self, deferral_id: str) -> Path:
        if not deferral_id or any(c in deferral_id for c in "/\\.") or deferral_id != deferral_id.strip():
            raise DeferralError(f"{deferral_id!r} is not a deferral's id")
        return self.directory / f"{deferral_id}.json"

    def _write(self, row: Mapping[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self._path(str(row["id"]))
        scratch = target.with_suffix(".json.tmp")
        scratch.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(scratch, target)

    def create(self, deferral: Mapping[str, Any]) -> dict[str, Any]:
        self._write(deferral)
        return dict(deferral)

    def get(self, deferral_id: str) -> dict[str, Any] | None:
        target = self._path(deferral_id)
        return json.loads(target.read_text("utf-8")) if target.is_file() else None

    def pending(self) -> list[dict[str, Any]]:
        if not self.directory.is_dir():
            return []
        rows = [json.loads(path.read_text("utf-8")) for path in sorted(self.directory.glob("*.json"))]
        return [row for row in rows if not row.get("resolution")]

    def resolve(
        self, deferral_id: str, outcome: str, *, by: str, method: str, note: str | None = None
    ) -> dict[str, Any]:
        row = self.get(deferral_id)
        if row is None:
            raise DeferralError(f"there is no deferral {deferral_id}")
        resolved = _resolved(row, outcome, by, method, note, _now())
        self._write(resolved)
        return resolved


async def wait_for(store: Deferrals, deferral_id: str, *, poll_seconds: float = 0.5) -> dict[str, Any]:
    """The deferral once it is resolved; resolved *deny* by the Shield when its time runs out."""
    while True:
        row = store.get(deferral_id)
        if row is None:
            raise DeferralError(f"there is no deferral {deferral_id}")
        if row.get("resolution"):
            return row
        if expired(row):
            return store.resolve(deferral_id, "deny", by="shield", method="timeout", note="nobody resolved it in time")
        await asyncio.sleep(poll_seconds)


__all__ = [
    "RESOLUTIONS",
    "DeferralError",
    "Deferrals",
    "FileDeferrals",
    "MemoryDeferrals",
    "default_deferrals_path",
    "expired",
    "new_deferral",
    "wait_for",
]
