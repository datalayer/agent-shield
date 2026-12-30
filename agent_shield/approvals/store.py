# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Where approvals are kept: found by their binding, answered once, used once.

:class:`ApprovalStore` is what a host or a service implements to keep them
where its people answer. Two are here: :class:`MemoryApprovals` for one
process, and :class:`FileApprovals`, a directory that an agent and a command
line share on one machine.

Every lookup a decision makes is by key — an approval's id or its binding —
never a scan; :meth:`ApprovalStore.pending` and
:meth:`ApprovalStore.standing_of` list, for a page, and are bounded by one
session. Filing is one step per binding: of two filings of one call the
second is handed the first's request. An answer, a use and an expiry are
compare-and-set: of two people answering one approval the first is kept and
the second is told; an approved call is made once; a reader that saw an
approval before it was answered never writes over the answer.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol, runtime_checkable

from .model import (
    APPROVED,
    CALL,
    EXPIRED,
    PENDING,
    TOOL,
    USED,
    AlreadyAnswered,
    Answer,
    AnswerRefused,
    ApprovalError,
    ApprovalRecord,
    ApprovalRequest,
    Principal,
    StandingApproval,
    answer_refusal,
    answered,
    checked,
    standing_from,
)

#: How many finished approvals a process keeps to be read back; the oldest goes first.
FINISHED_HELD = 4096


def _now() -> datetime:
    return datetime.now(timezone.utc)


@runtime_checkable
class ApprovalStore(Protocol):
    """Where approvals are kept. Every method is in memory or one read: none waits on a person."""

    def create(self, request: ApprovalRequest) -> ApprovalRecord:
        """File a request, checked (:func:`~agent_shield.approvals.model.checked`); one still pending
        with the same binding is answered instead: a call is filed once."""
        ...

    def get(self, approval_id: str) -> ApprovalRecord | None: ...

    def by_binding(self, binding: str) -> ApprovalRecord | None:
        """The latest approval filed under a binding."""
        ...

    def pending(self, session: str) -> list[ApprovalRecord]:
        """The approvals of one session still waiting, oldest first."""
        ...

    def decide(self, approval_id: str, answer: Answer, *, now: datetime | None = None) -> ApprovalRecord:
        """Answer a pending approval, once: refused for who may not, a second answer, or one too late.
        An approved request for a ``tool`` writes its standing approval in the same step."""
        ...

    def consume(self, binding: str, *, now: datetime | None = None) -> ApprovalRecord | None:
        """Use the approved single call filed under a binding, once; ``None`` when there is none to use."""
        ...

    def standing(self, binding: str, *, now: datetime | None = None) -> StandingApproval | None:
        """The standing approval under a binding, while it stands."""
        ...

    def standing_of(self, session: str, *, now: datetime | None = None) -> list[StandingApproval]:
        """The standing approvals of one session, for the person to read and revoke."""
        ...

    def revoke(self, standing_id: str, by: Principal, *, now: datetime | None = None) -> StandingApproval:
        """End a standing approval; by anybody who could have answered its request."""
        ...

    def end_session(self, session: str) -> None:
        """Gone with the session: its pending requests and its standing approvals."""
        ...


def _revoked(standing: StandingApproval, by: Principal, now: datetime) -> StandingApproval:
    refusal = answer_refusal(standing.request, by)
    if refusal is not None:
        raise AnswerRefused(refusal)
    return standing if standing.revoked_at is not None else replace(standing, revoked_at=now, revoked_by=by)


class MemoryApprovals:
    """Approvals kept in one process: dictionaries by id, by binding and by session."""

    def __init__(self) -> None:
        self._records: OrderedDict[str, ApprovalRecord] = OrderedDict()
        self._by_binding: dict[str, str] = {}
        self._standing: dict[str, StandingApproval] = {}
        self._standing_ids: dict[str, str] = {}
        self._sessions: dict[str, set[str]] = {}
        # Held for a dictionary write, never across a wait.
        self._lock = threading.Lock()

    def _keep(self, record: ApprovalRecord) -> None:
        self._records[record.id] = record
        self._records.move_to_end(record.id)
        while len(self._records) > FINISHED_HELD:
            oldest = next(iter(self._records))
            if self._records[oldest].status == PENDING and not self._records[oldest].expired():
                break
            self._forget(oldest)

    def _forget(self, approval_id: str) -> None:
        gone = self._records.pop(approval_id, None)
        if gone is None:
            return
        if self._by_binding.get(gone.request.binding) == approval_id:
            del self._by_binding[gone.request.binding]
        self._sessions.get(gone.request.session, set()).discard(approval_id)

    def create(self, request: ApprovalRequest) -> ApprovalRecord:
        checked(request)
        with self._lock:
            held = self._records.get(self._by_binding.get(request.binding, ""))
            if held is not None and held.status == PENDING and not held.expired(request.created_at):
                return held
            record = ApprovalRecord(request=request)
            self._keep(record)
            self._by_binding[request.binding] = record.id
            self._sessions.setdefault(request.session, set()).add(record.id)
            return record

    def get(self, approval_id: str) -> ApprovalRecord | None:
        return self._records.get(approval_id)

    def by_binding(self, binding: str) -> ApprovalRecord | None:
        return self._records.get(self._by_binding.get(binding, ""))

    def pending(self, session: str) -> list[ApprovalRecord]:
        now = _now()
        found = [self._records[uid] for uid in self._sessions.get(session, ()) if uid in self._records]
        return sorted(
            (record for record in found if record.status == PENDING and not record.expired(now)),
            key=lambda record: record.request.created_at,
        )

    def decide(self, approval_id: str, answer: Answer, *, now: datetime | None = None) -> ApprovalRecord:
        at = now or _now()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalError(f"There is no approval {approval_id}.")
            try:
                decided = answered(record, answer, at)
            except ApprovalError:
                if record.status == PENDING and record.expired(at):
                    self._records[approval_id] = replace(record, status=EXPIRED)
                raise
            if decided.status == APPROVED and decided.request.scope == TOOL:
                standing = standing_from(decided)
                self._standing[standing.binding] = standing
                self._standing_ids[standing.id] = standing.binding
                decided = replace(decided, standing=standing.id)
            self._records[approval_id] = decided
            return decided

    def consume(self, binding: str, *, now: datetime | None = None) -> ApprovalRecord | None:
        at = now or _now()
        with self._lock:
            record = self._records.get(self._by_binding.get(binding, ""))
            if record is None or record.status != APPROVED or record.request.scope != CALL:
                return None
            if record.expired(at):
                self._records[record.id] = replace(record, status=EXPIRED)
                return None
            used = replace(record, status=USED, used_at=at)
            self._records[record.id] = used
            return used

    def standing(self, binding: str, *, now: datetime | None = None) -> StandingApproval | None:
        held = self._standing.get(binding)
        return held if held is not None and held.stands(now) else None

    def standing_of(self, session: str, *, now: datetime | None = None) -> list[StandingApproval]:
        return [held for held in self._standing.values() if held.request.session == session and held.stands(now)]

    def revoke(self, standing_id: str, by: Principal, *, now: datetime | None = None) -> StandingApproval:
        with self._lock:
            held = self._standing.get(self._standing_ids.get(standing_id, ""))
            if held is None:
                raise ApprovalError(f"There is no standing approval {standing_id}.")
            revoked = _revoked(held, by, now or _now())
            self._standing[held.binding] = revoked
            return revoked

    def end_session(self, session: str) -> None:
        with self._lock:
            for approval_id in list(self._sessions.pop(session, ())):
                self._forget(approval_id)
            for binding, held in list(self._standing.items()):
                if held.request.session == session:
                    del self._standing[binding]
                    self._standing_ids.pop(held.id, None)


def default_approvals_path() -> Path:
    from agent_shield.aarm.receipts import shield_home

    return shield_home() / "approvals"


def _lock(descriptor: int) -> None:
    """Take the exclusive lock of an open file, waiting for whoever holds it; released when the file is closed."""
    try:
        import fcntl
    except ImportError:  # Windows
        import msvcrt

        msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]
    else:
        fcntl.flock(descriptor, fcntl.LOCK_EX)


def _safe(name: str) -> str:
    if not name or not name.isalnum():
        raise ApprovalError(f"{name!r} is not an approval's id or binding.")
    return name


class FileApprovals:
    """Approvals as JSON files in a directory only its owner reads: an agent files one, a command line answers it.

    ``records/<id>.json``, ``bindings/<binding>`` naming the latest id,
    ``standing/<binding>.json`` and ``sessions/<session>/<id>``. Filing is
    serialized per binding by a lock file (``locks/<binding>``), so that of
    two processes filing one call the second is handed the first's request.
    An answer, a use and an expiry are each claimed by creating a marker file
    exclusively (``claims/<id>.answered``, ``claims/<id>.used``): of two
    processes one wins, and what the other read before is never written over it.
    """

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or default_approvals_path()

    def _dir(self, name: str) -> Path:
        path = self.directory / name
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return path

    def _write(self, target: Path, text: str) -> None:
        scratch = target.with_name(f"{target.name}.{os.getpid()}.tmp")
        descriptor = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(scratch, target)

    @contextlib.contextmanager
    def _locked(self, name: str) -> Iterator[None]:
        """Hold ``locks/<name>`` for one short step: one process at a time, whichever opened the directory."""
        descriptor = os.open(self._dir("locks") / _safe(name), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            _lock(descriptor)
            yield
        finally:
            os.close(descriptor)  # closing releases the lock

    def _claim(self, name: str) -> bool:
        try:
            os.close(os.open(self._dir("claims") / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            return False
        return True

    def _session(self, session: str) -> Path:
        return self._dir("sessions") / hashlib.sha256(session.encode("utf-8")).hexdigest()

    def _save(self, record: ApprovalRecord) -> None:
        self._write(self._dir("records") / f"{_safe(record.id)}.json", json.dumps(record.to_json(), sort_keys=True))

    def _save_standing(self, standing: StandingApproval) -> None:
        self._write(
            self._dir("standing") / f"{_safe(standing.binding)}.json", json.dumps(standing.to_json(), sort_keys=True)
        )

    def create(self, request: ApprovalRequest) -> ApprovalRecord:
        checked(request)
        # Looked up and filed in one step per binding: two processes never both find nothing and both file.
        with self._locked(request.binding):
            held = self.by_binding(request.binding)
            if held is not None and held.status == PENDING and not held.expired(request.created_at):
                return held
            record = ApprovalRecord(request=request)
            self._save(record)
            listed = self._session(request.session)
            listed.mkdir(parents=True, exist_ok=True, mode=0o700)
            (listed / record.id).touch(mode=0o600)
            self._write(self._dir("bindings") / _safe(request.binding), record.id)
            return record

    def get(self, approval_id: str) -> ApprovalRecord | None:
        target = self.directory / "records" / f"{_safe(approval_id)}.json"
        return ApprovalRecord.from_json(json.loads(target.read_text("utf-8"))) if target.is_file() else None

    def by_binding(self, binding: str) -> ApprovalRecord | None:
        target = self.directory / "bindings" / _safe(binding)
        return self.get(target.read_text("utf-8").strip()) if target.is_file() else None

    def pending(self, session: str) -> list[ApprovalRecord]:
        listed = self._session(session)
        if not listed.is_dir():
            return []
        now = _now()
        found = [self.get(path.name) for path in listed.iterdir()]
        return sorted(
            (record for record in found if record and record.status == PENDING and not record.expired(now)),
            key=lambda record: record.request.created_at,
        )

    def decide(self, approval_id: str, answer: Answer, *, now: datetime | None = None) -> ApprovalRecord:
        at = now or _now()
        record = self.get(approval_id)
        if record is None:
            raise ApprovalError(f"There is no approval {approval_id}.")
        try:
            decided = answered(record, answer, at)
        except ApprovalError:
            # Expiry is a transition as an answer is: whoever claims it writes it, and nobody writes over the winner.
            if record.status == PENDING and record.expired(at) and self._claim(f"{record.id}.answered"):
                self._save(replace(record, status=EXPIRED))
            raise
        if not self._claim(f"{record.id}.answered"):
            raise AlreadyAnswered(f"The approval {record.id} was already answered: the first answer stands.")
        if decided.status == APPROVED and decided.request.scope == TOOL:
            standing = standing_from(decided)
            self._save_standing(standing)
            decided = replace(decided, standing=standing.id)
        self._save(decided)
        return decided

    def consume(self, binding: str, *, now: datetime | None = None) -> ApprovalRecord | None:
        at = now or _now()
        record = self.by_binding(binding)
        if record is None or record.status != APPROVED or record.request.scope != CALL:
            return None
        if record.expired(at):
            if self._claim(f"{record.id}.used"):
                self._save(replace(record, status=EXPIRED))
            return None
        if not self._claim(f"{record.id}.used"):
            return None
        used = replace(record, status=USED, used_at=at)
        self._save(used)
        return used

    def _standing(self, binding: str) -> StandingApproval | None:
        target = self.directory / "standing" / f"{_safe(binding)}.json"
        return StandingApproval.from_json(json.loads(target.read_text("utf-8"))) if target.is_file() else None

    def standing(self, binding: str, *, now: datetime | None = None) -> StandingApproval | None:
        held = self._standing(binding)
        return held if held is not None and held.stands(now) else None

    def _all_standing(self) -> list[StandingApproval]:
        directory = self.directory / "standing"
        if not directory.is_dir():
            return []
        return [StandingApproval.from_json(json.loads(path.read_text("utf-8"))) for path in directory.glob("*.json")]

    def standing_of(self, session: str, *, now: datetime | None = None) -> list[StandingApproval]:
        return [held for held in self._all_standing() if held.request.session == session and held.stands(now)]

    def revoke(self, standing_id: str, by: Principal, *, now: datetime | None = None) -> StandingApproval:
        held = next((item for item in self._all_standing() if item.id == standing_id), None)
        if held is None:
            raise ApprovalError(f"There is no standing approval {standing_id}.")
        revoked = _revoked(held, by, now or _now())
        self._save_standing(revoked)
        return revoked

    def end_session(self, session: str) -> None:
        listed = self._session(session)
        if listed.is_dir():
            for path in listed.iterdir():
                record = self.get(path.name)
                if record is not None:
                    (self.directory / "records" / f"{record.id}.json").unlink(missing_ok=True)
                    binding = self.directory / "bindings" / record.request.binding
                    if binding.is_file() and binding.read_text("utf-8").strip() == record.id:
                        binding.unlink()
                    # A binding names its session: nothing is filed under it again.
                    (self.directory / "locks" / record.request.binding).unlink(missing_ok=True)
                    for claim in ("answered", "used"):
                        (self.directory / "claims" / f"{record.id}.{claim}").unlink(missing_ok=True)
                path.unlink()
            listed.rmdir()
        for held in self._all_standing():
            if held.request.session == session:
                (self.directory / "standing" / f"{held.binding}.json").unlink(missing_ok=True)


__all__ = ["FINISHED_HELD", "ApprovalStore", "FileApprovals", "MemoryApprovals", "default_approvals_path"]
