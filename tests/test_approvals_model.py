# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Approvals in a store: filed once, answered once, used once, ended in time — in memory and in files."""

from __future__ import annotations

import subprocess
import sys
from datetime import timedelta

import pytest

from agent_shield.approvals import (
    MAX_STANDING_SECONDS,
    MAX_WAIT_SECONDS,
    USE_SECONDS,
    AlreadyAnswered,
    Answer,
    AnswerRefused,
    ApprovalError,
    ApprovalExpired,
    ApprovalRecord,
    FileApprovals,
    MemoryApprovals,
    StandingApproval,
    binding_of,
)

from .fixtures.approvals_fixture import AGENT_TOKEN, ANA, BO, MEMBER, MINTED_FOR_AGENT, NOW, OWNER, SEND, request

SOON = NOW + timedelta(seconds=10)


@pytest.fixture(params=["memory", "files"])
def store(request, tmp_path):
    return MemoryApprovals() if request.param == "memory" else FileApprovals(tmp_path / "approvals")


def test_a_call_is_filed_once_and_found_by_its_binding(store) -> None:
    asked = request()
    record = store.create(asked)
    assert record.status == "pending" and store.get(asked.id) == record
    assert store.by_binding(asked.binding) == record
    # Asked again while it waits: the same approval, not a second one.
    again = request()
    assert again.id != asked.id and store.create(again).id == asked.id
    assert [r.id for r in store.pending("agent-1:s-1")] == [asked.id]
    assert store.pending("agent-1:s-2") == [] and store.get("0" * 32) is None
    assert store.by_binding("f" * 64) is None


def test_an_approved_call_passes_once(store) -> None:
    asked = request()
    store.create(asked)
    assert store.consume(asked.binding, now=SOON) is None
    decided = store.decide(asked.id, Answer(approved=True, by=ANA, note="go"), now=SOON)
    assert decided.status == "approved" and decided.answered_by == ANA and decided.note == "go"
    used = store.consume(asked.binding, now=SOON)
    assert used is not None and used.status == "used" and used.used_at == SOON
    assert store.consume(asked.binding, now=SOON) is None
    assert store.get(asked.id).status == "used"
    assert store.standing_of("agent-1:s-1", now=SOON) == []


def test_an_approval_for_one_call_passes_no_other(store) -> None:
    asked = request(arguments={"to": "bo@example.com", "body": "y" * 600})
    store.create(asked)
    store.decide(asked.id, Answer(approved=True, by=ANA), now=SOON)

    def other(**changes) -> str:
        said = {
            "asker": ANA,
            "run_as": "ana",
            "agent": "agent-1",
            "session": "agent-1:s-1",
            "tool": SEND,
            "arguments": {"to": "bo@example.com", "body": "y" * 600},
        }
        return binding_of("call", **{**said, **changes})

    assert other() == asked.binding
    for binding in (
        other(arguments={"to": "bo@example.com", "body": "y" * 599 + "z"}),
        other(tool=SEND.__class__(name="send_message", server="chat", definition=SEND.definition)),
        other(asker=BO),
        other(session="agent-1:s-2"),
        other(agent="agent-2"),
        other(run_as="acme"),
    ):
        assert store.consume(binding, now=SOON) is None
    assert store.consume(asked.binding, now=SOON) is not None


def test_a_rejected_call_passes_never(store) -> None:
    asked = request()
    store.create(asked)
    assert store.decide(asked.id, Answer(approved=False, by=ANA), now=SOON).status == "rejected"
    assert store.consume(asked.binding, now=SOON) is None
    # Asked again after a refusal: a new approval, the refusal is not reused.
    assert store.create(request(now=SOON)).id != asked.id


@pytest.mark.parametrize(
    "caller", [BO, AGENT_TOKEN, MINTED_FOR_AGENT, OWNER], ids=["other", "agent", "minted", "owner"]
)
def test_who_may_not_answer_is_refused_and_the_approval_still_waits(store, caller) -> None:
    asked = request()
    store.create(asked)
    with pytest.raises(AnswerRefused):
        store.decide(asked.id, Answer(approved=True, by=caller), now=SOON)
    assert store.get(asked.id).status == "pending"
    assert store.consume(asked.binding, now=SOON) is None
    assert store.decide(asked.id, Answer(approved=True, by=ANA), now=SOON).status == "approved"


def test_the_first_answer_stands(store) -> None:
    asked = request(asker=MEMBER, run_as="acme")
    store.create(asked)
    second = OWNER.__class__(uid="omar", kind="person", account_uid="acme", roles=("organization_owner",))
    assert store.decide(asked.id, Answer(approved=False, by=OWNER), now=SOON).status == "rejected"
    with pytest.raises(AlreadyAnswered, match="first answer stands"):
        store.decide(asked.id, Answer(approved=True, by=second), now=SOON)
    assert store.get(asked.id).status == "rejected" and store.get(asked.id).answered_by == OWNER
    with pytest.raises(ApprovalError, match="There is no approval"):
        store.decide("0" * 32, Answer(approved=True, by=OWNER), now=SOON)


def test_an_answer_too_late_is_refused_and_an_approved_call_is_made_in_time(store) -> None:
    late = request(wait_seconds=60)
    store.create(late)
    with pytest.raises(ApprovalExpired):
        store.decide(late.id, Answer(approved=True, by=ANA), now=NOW + timedelta(seconds=60))
    assert store.get(late.id).status == "expired"
    assert store.pending("agent-1:s-1") == []
    with pytest.raises(AlreadyAnswered):
        store.decide(late.id, Answer(approved=True, by=ANA), now=NOW + timedelta(seconds=1))
    slow = request(arguments={"n": 1})
    store.create(slow)
    store.decide(slow.id, Answer(approved=True, by=ANA), now=SOON)
    assert store.consume(slow.binding, now=SOON + timedelta(seconds=USE_SECONDS)) is None
    assert store.get(slow.id).status == "expired"


def test_times_are_bounded() -> None:
    for seconds in (0, -1, MAX_WAIT_SECONDS + 1):
        with pytest.raises(ApprovalError, match="waits between"):
            request(wait_seconds=seconds)
    for seconds in (0, MAX_STANDING_SECONDS + 1):
        with pytest.raises(ApprovalError, match="lasts between"):
            request("tool", standing_seconds=seconds)


def test_approving_a_tool_writes_a_standing_approval_one_can_see_and_revoke(store) -> None:
    asked = request("tool", standing_seconds=600)
    store.create(asked)
    assert store.standing(asked.binding, now=SOON) is None
    decided = store.decide(asked.id, Answer(approved=True, by=ANA), now=SOON)
    standing = store.standing(asked.binding, now=SOON)
    assert standing is not None and decided.standing == standing.id
    assert standing.granted_by == ANA and standing.expires_at == SOON + timedelta(seconds=600)
    assert standing.request.tool == SEND and "for this conversation by ana" in standing.sentence
    # It stands for the next calls, and is not consumed by them.
    assert store.standing(asked.binding, now=SOON + timedelta(seconds=599)) == standing
    assert [s.id for s in store.standing_of("agent-1:s-1", now=SOON)] == [standing.id]
    assert store.standing_of("agent-1:s-2", now=SOON) == []
    # A single call's approval is not a standing one, and a standing one is not a call's.
    assert store.consume(asked.binding, now=SOON) is None
    with pytest.raises(AnswerRefused):
        store.revoke(standing.id, BO, now=SOON)
    with pytest.raises(AnswerRefused):
        store.revoke(standing.id, MINTED_FOR_AGENT, now=SOON)
    revoked = store.revoke(standing.id, ANA, now=SOON + timedelta(seconds=5))
    assert revoked.revoked_by == ANA and not revoked.stands(SOON + timedelta(seconds=5))
    assert store.standing(asked.binding, now=SOON + timedelta(seconds=6)) is None
    with pytest.raises(ApprovalError, match="no standing approval"):
        store.revoke("0" * 32, ANA)


def test_a_standing_approval_ends_and_covers_nothing_else(store) -> None:
    asked = request("tool", standing_seconds=600)
    store.create(asked)
    store.decide(asked.id, Answer(approved=True, by=ANA), now=SOON)

    def other(**changes) -> str:
        said = {
            "asker": ANA,
            "run_as": "ana",
            "agent": "agent-1",
            "session": "agent-1:s-1",
            "tool": SEND,
            "classes": ("send",),
        }
        return binding_of("tool", **{**said, **changes})

    assert store.standing(other(), now=SOON) is not None
    for binding in (
        other(session="agent-1:s-2"),
        other(agent="agent-2"),
        other(asker=BO),
        other(run_as="acme"),
        other(tool=SEND.__class__(name="send_message", server="chat", definition=SEND.definition)),
        other(tool=SEND.__class__(name="send_message", server="mail", definition="changed")),
        other(classes=("send", "delete")),
    ):
        assert store.standing(binding, now=SOON) is None
    assert store.standing(other(), now=SOON + timedelta(seconds=600)) is None
    assert store.standing_of("agent-1:s-1", now=SOON + timedelta(seconds=600)) == []


def test_rejecting_a_tool_writes_nothing(store) -> None:
    asked = request("tool")
    store.create(asked)
    assert store.decide(asked.id, Answer(approved=False, by=ANA), now=SOON).standing == ""
    assert store.standing(asked.binding, now=SOON) is None


def test_everything_of_a_session_is_gone_with_it(store) -> None:
    waiting, standing = request(), request("tool")
    elsewhere = request(session="agent-1:s-2")
    for asked in (waiting, standing, elsewhere):
        store.create(asked)
    store.decide(standing.id, Answer(approved=True, by=ANA), now=SOON)
    store.end_session("agent-1:s-1")
    assert store.get(waiting.id) is None and store.by_binding(waiting.binding) is None
    assert store.standing(standing.binding, now=SOON) is None
    assert store.pending("agent-1:s-1") == []
    assert store.get(elsewhere.id) is not None
    store.end_session("never-opened")


def test_a_forged_request_is_not_kept(store) -> None:
    from dataclasses import replace

    forged = replace(request(), asker=BO)
    with pytest.raises(ApprovalError, match="binding"):
        store.create(forged)
    assert store.get(forged.id) is None


def test_records_survive_a_round_trip() -> None:
    record = ApprovalRecord(request=request("tool", asker=MEMBER, run_as="acme"))
    assert ApprovalRecord.from_json(record.to_json()) == record
    store = MemoryApprovals()
    store.create(record.request)
    store.decide(record.id, Answer(approved=True, by=OWNER, note="fine"), now=SOON)
    held = store.standing(record.request.binding, now=SOON)
    assert held is not None and StandingApproval.from_json(held.to_json()) == held
    assert ApprovalRecord.from_json(store.get(record.id).to_json()) == store.get(record.id)
    with pytest.raises(ApprovalError, match="one of"):
        ApprovalRecord.from_json({**record.to_json(), "status": "maybe"})


def test_two_processes_share_the_files_and_one_answer_wins(tmp_path) -> None:
    ours, theirs = FileApprovals(tmp_path / "a"), FileApprovals(tmp_path / "a")
    asked = request()
    ours.create(asked)
    assert theirs.decide(asked.id, Answer(approved=True, by=ANA), now=SOON).status == "approved"
    with pytest.raises(AlreadyAnswered):
        ours.decide(asked.id, Answer(approved=False, by=ANA), now=SOON)
    assert ours.consume(asked.binding, now=SOON) is not None
    assert theirs.consume(asked.binding, now=SOON) is None
    with pytest.raises(ApprovalError, match="not an approval's id"):
        ours.get("../../etc/passwd")
    assert (tmp_path / "a" / "records" / f"{asked.id}.json").stat().st_mode & 0o077 == 0


def test_two_processes_filing_one_call_file_it_once(tmp_path) -> None:
    import threading

    ours, theirs = FileApprovals(tmp_path / "a"), FileApprovals(tmp_path / "a")
    looked, go = threading.Event(), threading.Event()
    read = ours.by_binding

    def slow(binding: str):
        found = read(binding)
        looked.set()
        go.wait(0.5)  # The other process files the same call while this one has only looked.
        return found

    ours.by_binding = slow  # type: ignore[method-assign]
    filed: dict[str, str] = {}

    def other() -> None:
        looked.wait(2)
        filed["theirs"] = theirs.create(request()).id
        go.set()

    thread = threading.Thread(target=other)
    thread.start()
    filed["ours"] = ours.create(request()).id
    thread.join(5)
    # One request is kept for the call: both are handed it, and its answer releases the call.
    assert filed["ours"] == filed["theirs"]
    assert theirs.by_binding(request().binding).id == filed["ours"]
    assert [record.id for record in theirs.pending("agent-1:s-1")] == [filed["ours"]]
    theirs.decide(filed["ours"], Answer(approved=True, by=ANA), now=SOON)
    assert theirs.consume(request().binding, now=SOON) is not None


def test_a_memory_store_files_one_call_once_from_many_threads() -> None:
    import threading

    store = MemoryApprovals()
    start = threading.Barrier(8)
    filed: list[str] = []

    def file() -> None:
        start.wait(2)
        filed.append(store.create(request()).id)

    threads = [threading.Thread(target=file) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert len(filed) == 8 and len(set(filed)) == 1


def test_a_late_reader_does_not_write_expired_over_the_answer_that_won(tmp_path) -> None:
    ours, theirs = FileApprovals(tmp_path / "a"), FileApprovals(tmp_path / "a")
    asked = request(wait_seconds=60)
    ours.create(asked)
    stale = theirs.get(asked.id)  # read while it still waits
    assert ours.decide(asked.id, Answer(approved=True, by=ANA), now=SOON).status == "approved"
    theirs.get = lambda approval_id: stale  # type: ignore[method-assign]
    with pytest.raises(ApprovalExpired):
        theirs.decide(asked.id, Answer(approved=False, by=ANA), now=NOW + timedelta(seconds=61))
    assert ours.get(asked.id).status == "approved" and ours.get(asked.id).answered_by == ANA
    assert ours.consume(asked.binding, now=SOON) is not None
    # The same for a use: a reader that still sees it approved, past its time, does not undo the use.
    again = request(arguments={"n": 2})
    ours.create(again)
    ours.decide(again.id, Answer(approved=True, by=ANA), now=SOON)
    approved = ours.get(again.id)
    assert ours.consume(again.binding, now=SOON).status == "used"
    theirs.by_binding = lambda binding: approved  # type: ignore[method-assign]
    assert theirs.consume(again.binding, now=SOON + timedelta(seconds=USE_SECONDS)) is None
    assert ours.get(again.id).status == "used"


def test_the_package_imports_the_standard_library_only() -> None:
    code = (
        "import sys, agent_shield.approvals\n"
        "heavy = [m for m in ('agent_shield.policy', 'agent_shield.aarm', 'agent_shield.audit', 'pydantic', "
        "'cryptography', 'yaml', 'typer') if m in sys.modules]\n"
        "print(heavy)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"
