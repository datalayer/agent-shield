# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A decision made earlier is read again when the call goes on: what changed meanwhile holds.

A call is said, then asked about, then run, and time passes between each: a
person thinks, a resolver looks, the client is told. Whatever was refused,
counted, done or decided again meanwhile decides the call, not what was so
when it was said. Each test has its control: the same call with nothing
changed goes on.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from acp import tool_diff_content
from acp.exceptions import RequestError
from acp.schema import (
    AllowedOutcome,
    PermissionOption,
    RequestPermissionResponse,
    ToolCallLocation,
    ToolCallProgress,
    ToolCallStart,
    ToolCallUpdate,
)

from agent_shield.aarm import AgentIdentity, LocalSigner, Mediator, MemoryDeferrals
from agent_shield.acp import proxy as proxy_module
from agent_shield.acp.proxy import ShieldProxy
from agent_shield.acp.workspace import Workspace
from agent_shield.approvals import Answer
from agent_shield.audit import AuditLog
from agent_shield.policy import Action, Context, Limits, LoadedPolicy, Network, Policy, Rule, Threshold
from agent_shield.policy.aarm import Aarm, ContextRule, Modify
from agent_shield.rules.switches import ConversationSwitches

from .test_every_level_tightens import ANA, Desk, level

OPTIONS = [
    PermissionOption(option_id="allow", name="Allow", kind="allow_once"),
    PermissionOption(option_id="always", name="Always", kind="allow_always"),
    PermissionOption(option_id="reject", name="Reject", kind="reject_once"),
]
NO_RM = Rule(name="no rm", decision="deny", commands=[r"\brm\b"])


class Person:
    """The client: answers ``answer``, once ``meanwhile`` happened."""

    def __init__(self, answer: str = "allow") -> None:
        self.answer, self.asked, self.offered = answer, [], []
        self.meanwhile: Any = None
        self.on_update: Any = None

    async def session_update(self, session_id: str, update: Any, **_: Any) -> None:
        if self.on_update is not None:
            happens, self.on_update = self.on_update, None
            happens()

    async def request_permission(self, options: Any, session_id: str, tool_call: Any, **_: Any) -> Any:
        self.asked.append(tool_call.title)
        self.offered.append([option.option_id for option in options])
        if self.meanwhile is not None:
            happens, self.meanwhile = self.meanwhile, None
            happens()
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=self.answer))


class Channel:
    """The harness's side: its turn is cancelled, a session loaded says ``replays`` again."""

    def __init__(self, proxy: ShieldProxy) -> None:
        self.proxy, self.cancelled, self.replays = proxy, 0, []

    async def cancel(self, *_: Any) -> None:
        self.cancelled += 1

    async def load_session(self, session_id: str, *_: Any) -> None:
        for update in self.replays:
            await self.proxy.inner.session_update(session_id, update)

    async def drain(self, session_id: str) -> None:
        return None


def rule(name: str, decision: str, **fields: Any) -> Rule:
    return Rule(name=name, decision=decision, **fields)


def organization(*rules: Rule, **fields: Any) -> Policy:
    return Policy(scope="organization", rules=list(rules), **fields)


class Session:
    def __init__(self, tmp_path: Path, *rules: Rule, answer: str = "allow", **fields: Any) -> None:
        self.person = Person(answer)
        self.proxy = ShieldProxy(
            ["agent"],
            policies=[LoadedPolicy(organization(*rules, **fields), "test")],
            audit=AuditLog(tmp_path / "audit.jsonl", persist=False),
            deferrals=MemoryDeferrals(),
        )
        self.proxy._client = self.person
        self.proxy._channel = Channel(self.proxy)  # type: ignore[assignment]
        self.root = tmp_path / "ws"
        self.root.mkdir()
        self.state = self.proxy._open("s1", Workspace(self.root))
        self.state.begin_turn()

    async def said(self, call_id: str, kind: str = "execute", command: str | None = None, **fields: Any) -> None:
        fields = {"title": "Terminal", "status": "pending", **_input(command), **fields}
        update = ToolCallStart(session_update="tool_call", tool_call_id=call_id, kind=kind, **fields)
        await self.proxy.inner.session_update("s1", update)

    async def updated(self, call_id: str, command: str | None = None, **fields: Any) -> None:
        fields = {**_input(command), **fields}
        update = ToolCallProgress(session_update="tool_call_update", tool_call_id=call_id, **fields)
        await self.proxy.inner.session_update("s1", update)

    async def permitted(self, call_id: str, kind: str | None = "execute", command: str | None = None, **f: Any) -> str:
        options = f.pop("options", OPTIONS)
        call = ToolCallUpdate(tool_call_id=call_id, kind=kind, **{"title": "Terminal", **_input(command), **f})
        answer = await self.proxy.inner.request_permission(options, "s1", call)
        return getattr(answer.outcome, "option_id", None) or answer.outcome.outcome

    def documents(self, *rules: Rule, **fields: Any) -> None:
        self.proxy.replace_policies([LoadedPolicy(organization(*rules, **fields), "test")])


def _input(command: str | None) -> dict[str, Any]:
    return {} if command is None else {"raw_input": {"command": command}}


#: What can change while a call waits, each refusing it.
CHANGES = {
    "the policies are held no more": lambda s: s.proxy.refuse_all("no policy is held"),
    "a document refuses it": lambda s: s.documents(rule("x", "deny")),
    "a session rule refuses it": lambda s: s.proxy.add_session_rule("s1", rule("never", "deny")),
    "the session did what it is refused after": lambda s: s.state.mediator.carry("sensitive"),
    "a hard limit is reached": lambda s: setattr(s.state.state, "tool_calls", 9),
    "nothing": lambda s: None,
}
ASKS = "a document asks"
AFTER_A_SECRET = Aarm(
    context=[ContextRule(name="after a secret", decision="deny", after=["sensitive"], classes=["execute", "write"])]
)
FIELDS: dict[str, Any] = {"aarm": AFTER_A_SECRET, "limits": Limits(tool_calls=Threshold(soft=9, hard=9))}


# --- an allow said before -----------------------------------------------------------------


@pytest.mark.parametrize("change", [each for each in CHANGES if each != "a hard limit is reached"])
@pytest.mark.parametrize("command", ("ls", None))
async def test_a_call_allowed_when_it_was_said_is_read_again_when_it_is_asked_for(tmp_path, change, command):
    session = Session(tmp_path, rule("x", "allow"), **FIELDS)
    await session.said("1", command="ls")
    CHANGES[change](session)
    assert await session.permitted("1", command=command) == ("allow" if change == "nothing" else "reject")
    assert session.person.asked == [] and session.state.state.tool_calls == (1 if change == "nothing" else 0)


async def test_a_call_said_before_a_document_asks_is_asked_about_once(tmp_path):
    session = Session(tmp_path, rule("x", "allow"))
    await session.said("1", command="ls")
    session.documents(rule("x", "ask"))
    assert await session.permitted("1", command="ls") == "allow" and len(session.person.asked) == 1
    assert await session.permitted("1", command="ls") == "allow" and len(session.person.asked) == 1
    assert session.state.state.tool_calls == 1


async def test_a_call_counted_is_not_held_to_its_own_count_nor_to_what_it_did_itself(tmp_path):
    context = Aarm(context=[ContextRule(name="once", decision="deny", after=["did:execute"], classes=["execute"])])
    session = Session(tmp_path, rule("x", "allow"), aarm=context, limits=Limits(tool_calls=Threshold(soft=1, hard=1)))
    await session.said("1", command="ls")
    assert await session.permitted("1", command="ls") == "allow"
    assert await session.permitted("1", raw_input={"command": "ls", "description": "list"}) == "allow"
    assert session.state.state.tool_calls == 1
    assert await session.permitted("2", command="ls") == "reject"


async def test_calls_counted_later_do_not_hold_back_one_allowed_before_them(tmp_path):
    session = Session(tmp_path, rule("x", "allow"), limits=Limits(tool_calls=Threshold(soft=3, hard=3)))
    for call_id in "123":
        await session.said(call_id, command="ls")
    assert [await session.permitted(call_id, command="ls") for call_id in "1234"] == ["allow"] * 3 + ["reject"]


# --- an answer that took time ---------------------------------------------------------------


@pytest.mark.parametrize("change", CHANGES)
async def test_a_yes_given_once_something_changed_lets_nothing_through(tmp_path, change):
    session = Session(tmp_path, rule("x", "ask"), **FIELDS)
    session.person.meanwhile = lambda: CHANGES[change](session)
    allowed = change == "nothing"
    assert await session.permitted("1", command="ls") == ("allow" if allowed else "reject")
    assert session.state.counted == ({"1:1": 0} if allowed else {})
    assert session.proxy.channel.cancelled == (0 if allowed else 1)


@pytest.mark.parametrize("change", [each for each in CHANGES if each != "a hard limit is reached"])
async def test_a_call_allowed_and_asked_about_all_the_same_is_held_to_the_same(tmp_path, change):
    """A host may ask about a call the documents allow: the yes is held to what changed too."""
    session = Session(tmp_path, rule("x", "allow"), **FIELDS)
    await session.said("1", command="ls")
    key, action = session.state.calls["1"].key, session.state.actions["1"]
    asked = session.proxy.decide(session.state, action, key=key).model_copy(update={"verdict": "ask"})
    session.person.meanwhile = lambda: CHANGES[change](session)
    call = ToolCallUpdate(tool_call_id="1", title="ls")
    answer = await session.proxy.ask_person(session.state, action, asked, call, OPTIONS, key=key)
    assert answer.outcome.option_id == ("allow" if change == "nothing" else "reject")


@pytest.mark.parametrize("change", [*CHANGES, "it is decided again"])
async def test_a_deferral_resolved_once_something_changed_lets_nothing_through(tmp_path, change):
    hold = ContextRule(name="hold", decision="defer", after=["held"], classes=["execute"])
    session = Session(tmp_path)
    documents = [organization(NO_RM, rule("x", "allow"), **FIELDS), Policy(scope="team", aarm=Aarm(context=[hold]))]
    session.proxy.replace_policies([LoadedPolicy(each, "test") for each in documents])
    session.state.mediator.carry("held")
    asked = asyncio.create_task(session.permitted("1", raw_input=None))
    await asyncio.sleep(0.02)
    [outcome] = session.state.outcomes.values()
    if change == "it is decided again":
        await session.updated("1", command="rm -rf /")
        assert session.state.failed
    else:
        CHANGES[change](session)
    session.proxy.deferrals.resolve(outcome.deferral["id"], "allow", by="user:r", method="person")
    allowed = change == "nothing"
    assert await asyncio.wait_for(asked, 5) == ("allow" if allowed else "reject")
    assert session.state.state.tool_calls == (1 if allowed else 9 if change == "a hard limit is reached" else 0)


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("verdict", ("allow", "ask"))
async def test_the_shields_own_write_is_read_again_before_it_writes(tmp_path, verdict, change):
    session = Session(tmp_path, rule("x", verdict), **FIELDS)
    if verdict == "ask":
        session.person.meanwhile = lambda: CHANGES[change](session)
    else:
        session.person.on_update = lambda: CHANGES[change](session)
    # A call counted already has its place in the limit.
    if change == "nothing" or (change == "a hard limit is reached" and verdict == "allow"):
        await session.proxy.inner.write_text_file("hi", "a.txt", "s1")
        assert (session.root / "a.txt").read_text() == "hi"
        return
    with pytest.raises(RequestError) as refused:
        await session.proxy.inner.write_text_file("hi", "a.txt", "s1")
    assert not (session.root / "a.txt").exists() and "the person did not" not in str(refused.value)
    assert session.state.state.bytes_written == 0 and not session.state.outcomes


@pytest.mark.parametrize("verdict", ("allow", "ask"))
@pytest.mark.parametrize("moved", (True, False))
async def test_a_link_changed_while_a_file_waits_is_not_followed(tmp_path, verdict, moved):
    session = Session(tmp_path, rule("x", verdict))
    for name in ("one", "two"):
        (session.root / name).mkdir()
        (session.root / name / "f").write_text(name)
    link = session.root / "link"
    link.symlink_to(session.root / "one")

    def change() -> None:
        if moved:
            link.unlink()
            link.symlink_to(session.root / "two")

    for act in ("read", "write"):
        session.person.meanwhile = session.person.on_update = None
        setattr(session.person, "on_update" if verdict == "allow" else "meanwhile", change)
        link.unlink()
        link.symlink_to(session.root / "one")
        inner = session.proxy.inner
        asked = inner.read_text_file("link/f", "s1") if act == "read" else inner.write_text_file("new", "link/f", "s1")
        if moved:
            with pytest.raises(RequestError, match="leads to"):
                await asked
        else:
            await asked
    assert (session.root / "two" / "f").read_text() == "two"
    assert (session.root / "one" / "f").read_text() == ("one" if moved else "new")


# --- what an update says --------------------------------------------------------------------


@pytest.mark.parametrize(
    "first",
    (
        {"command": "ls"},
        {"locations": [ToolCallLocation(path=".")]},
        {"kind": "think"},
        {},
        None,
    ),
)
@pytest.mark.parametrize("command", ("rm -rf /", "ls"))
async def test_a_command_an_update_brings_is_decided(tmp_path, first, command):
    """Whatever the call was said as, and were it never said."""
    session = Session(tmp_path, NO_RM, rule("x", "allow"))
    if first is not None:
        await session.said("1", **first)
    await session.updated("1", command=command, kind="execute", status="in_progress")
    assert bool(session.state.failed) == (command != "ls")
    assert session.state.state.tool_calls <= 1


@pytest.mark.parametrize(("runs", "fails"), (("make", True), ("ls", False), (" ls\n", False), (None, False)))
async def test_a_call_permitted_then_changed_ends_the_turn(tmp_path, runs, fails):
    session = Session(tmp_path, rule("x", "ask"))
    assert await session.permitted("1", command="ls") == "allow"
    await session.updated("1", command=runs, status="in_progress")
    assert bool(session.state.failed) == fails
    assert len(session.person.asked) == 1 and session.state.state.tool_calls == 1


async def test_a_command_streamed_before_it_is_asked_for_is_asked_once(tmp_path):
    session = Session(tmp_path, rule("x", "ask"))
    await session.said("1")
    for so_far in ("g", "git st", "git status"):
        await session.updated("1", command=so_far)
    assert session.state.failed is None and session.state.state.tool_calls == 0
    assert await session.permitted("1", command="git status") == "allow"
    await session.updated("1", command="git status", status="in_progress")
    await session.updated("1", command="git status", status="completed")
    await session.updated("1", command="git status", status="completed")
    assert len(session.person.asked) == 1 and session.state.state.tool_calls == 1 and session.state.failed is None


async def test_a_call_said_again_with_less_keeps_what_it_was_decided_as(tmp_path):
    session = Session(tmp_path, rule("deletes", "ask", classes=["delete"]), rule("x", "allow"), answer="reject")
    await session.said("1", command="rm x")
    await session.said("1")
    assert await session.permitted("1") == "reject" and len(session.person.asked) == 1


async def test_a_command_given_to_a_shell_is_the_command_a_person_said_yes_to(tmp_path):
    session = Session(tmp_path, rule("x", "ask"))
    assert await session.permitted("1", command="ls -la") == "allow"
    await session.updated("1", raw_input={"command": ["bash", "-lc", "ls -la"]}, status="in_progress")
    assert session.state.failed is None
    await session.updated("1", raw_input={"command": ["bash", "-lc", "ls -la; make"]}, status="in_progress")
    assert session.state.failed


async def test_a_call_that_ran_without_asking_is_counted_and_labels_the_session(tmp_path):
    session = Session(tmp_path, rule("x", "ask"), limits=Limits(tool_calls=Threshold(soft=2, hard=2)))
    for call_id in "12":
        await session.said(call_id, kind="read", raw_input={"path": ".env"})
        assert session.state.state.tool_calls == int(call_id) - 1
        await session.updated(call_id, status="completed")
        assert session.state.state.tool_calls == int(call_id)
    assert "sensitive" in session.state.mediator.context.labels and session.state.failed is None
    await session.said("3", command="ls")
    assert session.state.failed


@pytest.mark.parametrize("status", ("in_progress", "completed", "failed"))
async def test_a_call_refused_and_run_all_the_same_ends_the_turn(tmp_path, status):
    session = Session(tmp_path, rule("x", "ask"), answer="reject")
    await session.said("1", command="ls")
    assert await session.permitted("1", command="ls") == "reject"
    await session.updated("1", status=status)
    assert bool(session.state.failed) == (status != "failed")
    assert session.state.state.tool_calls == (0 if status == "failed" else 1)


@pytest.mark.parametrize("ran", (False, True))
@pytest.mark.parametrize("now", ("ask", "deny"))
async def test_a_call_allowed_then_refused_counts_only_if_it_ran(tmp_path, now, ran):
    session = Session(tmp_path, rule("x", "allow"), answer="reject")
    edit = {"kind": "edit", "raw_input": {"file_path": "a.txt"}, "content": [tool_diff_content("a.txt", "x" * 30)]}
    await session.said("1", **edit)
    if ran:
        await session.updated("1", status="in_progress")
    assert (session.state.state.tool_calls, session.state.state.bytes_written) == (1, 30)
    session.documents(rule("x", now))
    assert await session.permitted("1", **edit) == "reject"
    assert (session.state.state.tool_calls, session.state.state.bytes_written) == ((1, 30) if ran else (0, 0))
    # Run all the same, it is counted, and ends the turn.
    await session.updated("1", status="completed")
    assert session.state.failed and session.state.state.tool_calls == 1


@pytest.mark.parametrize("status", ("pending", "completed"))
async def test_a_call_counted_then_refused_as_another_thing_labels_the_session(tmp_path, status):
    session = Session(tmp_path, rule("no", "deny", classes=["delete"]), rule("x", "allow"))
    await session.said("1", command="ls")
    await session.updated("1", command="rm a", status=status)
    assert session.state.failed and session.state.state.tool_calls == 1
    assert ("destructive" in session.state.mediator.context.labels) == (status == "completed")


@pytest.mark.parametrize("by", ("a rule", "a limit", "an update"))
@pytest.mark.parametrize("status", ("pending", "in_progress", "completed"))
async def test_a_call_refused_when_it_runs_already_is_counted_and_labels_the_session(tmp_path, status, by):
    full = Limits(tool_calls=Threshold(soft=1, hard=1))
    first, limits = ("allow", full) if by == "a limit" else ("deny", Limits())
    session = Session(tmp_path, rule("x", first, paths=[".env"]), rule("y", "allow"), limits=limits)
    session.state.state.tool_calls = 1
    secret = {"raw_input": {"path": ".env"}, "status": status}
    if by == "an update":
        await session.updated("1", kind="read", **secret)
    else:
        await session.said("1", kind="read", **secret)
    ran = status != "pending"
    assert session.state.failed and session.state.state.tool_calls == (2 if ran else 1)
    assert ("sensitive" in session.state.mediator.context.labels) == ran
    # Said again, it is the same call.
    await session.updated("1", status="completed")
    assert session.state.state.tool_calls == 2


@pytest.mark.parametrize("permitted", (False, True))
@pytest.mark.parametrize("status", ("in_progress", "completed", "failed"))
@pytest.mark.parametrize("change", [*(each for each in CHANGES if each != "a hard limit is reached"), ASKS])
async def test_a_call_allowed_is_read_again_when_it_runs(tmp_path, change, status, permitted):
    session = Session(tmp_path, rule("x", "allow"), **FIELDS)
    await session.said("1", command="ls")
    if permitted:
        assert await session.permitted("1", command="ls") == "allow"
    CHANGES.get(change, lambda s: s.documents(rule("x", "ask")))(session)
    await session.updated("1", status=status)
    # What the session did since holds a call that starts, not one that may have run before it.
    label = change == "the session did what it is refused after"
    fails = change != "nothing" and status != "failed" and not (label and status == "completed")
    assert bool(session.state.failed) == fails and session.state.state.tool_calls == 1


async def test_a_call_that_runs_is_held_to_the_documents_changed_since_only(tmp_path):
    session = Session(tmp_path, rule("x", "allow"), **FIELDS)
    await session.said("1", command="ls", status="in_progress")
    await session.updated("1", status="in_progress")
    session.state.mediator.carry("sensitive")
    session.documents(rule("x", "allow"), limits=FIELDS["limits"])
    await session.updated("1", status="in_progress")
    assert session.state.failed is None
    session.documents(rule("x", "deny"))
    await session.updated("1", status="completed")
    assert session.state.failed and session.state.state.tool_calls == 1


async def test_a_soft_limit_others_crossed_does_not_stop_a_call_that_runs(tmp_path):
    session = Session(tmp_path, rule("x", "allow"), limits=Limits(tool_calls=Threshold(soft=2, hard=9)))
    for call_id in "12":
        await session.said(call_id, command="ls")
    session.documents(rule("x", "allow"), limits=Limits(tool_calls=Threshold(soft=1, hard=9)))
    await session.updated("1", status="in_progress")
    assert session.state.failed is None
    session.documents(rule("x", "allow"), limits=Limits(tool_calls=Threshold(soft=1, hard=1)))
    await session.updated("1", status="completed")
    assert session.state.failed


@pytest.mark.parametrize(("found", "fails"), (("src/a", False), ("secrets/k", True)))
async def test_the_files_a_permitted_search_found_are_no_other_call(tmp_path, found, fails):
    session = Session(tmp_path, rule("secrets", "deny", paths=["secrets/*"]), rule("x", "ask"))
    assert await session.permitted("1", "search", raw_input={"pattern": "a"}) == "allow"
    where = [ToolCallLocation(path="a"), ToolCallLocation(path=found)]
    await session.updated("1", locations=where, status="completed")
    assert bool(session.state.failed) == fails and len(session.person.asked) == 1


async def test_the_bytes_of_a_write_are_counted_once_whenever_they_are_known(tmp_path):
    diffs = [tool_diff_content("a.txt", "x" * 30, None), tool_diff_content("b.txt", "x" * 30, None)]
    edit = {"kind": "edit", "raw_input": {"file_path": "a.txt"}}
    limits = Limits(bytes_written=Threshold(soft=100, hard=100))
    for at in ("said", "asked", "updated"):
        folder = tmp_path / at
        folder.mkdir()
        session = Session(folder, rule("w", "allow"), limits=limits)
        await session.said("1", **edit, **({"content": diffs} if at == "said" else {}))
        assert await session.permitted("1", **edit, **({"content": diffs} if at == "asked" else {})) == "allow"
        for _ in range(2):
            await session.updated("1", status="in_progress", **({"content": diffs} if at == "updated" else {}))
        await session.updated("1", status="completed")
        assert session.state.state.bytes_written == 60 and session.state.state.tool_calls == 1, at
        assert await session.permitted("2", **edit, content=diffs) == "reject", at


@pytest.mark.parametrize("permitted", (False, True))
async def test_the_diffs_of_a_call_shown_one_after_the_other_are_counted_together(tmp_path, permitted):
    limits = Limits(bytes_written=Threshold(soft=100, hard=100))
    edit = {"kind": "edit", "raw_input": {"file_path": "a.txt"}}

    def diff(path: str, size: int = 40) -> dict[str, Any]:
        return {"content": [tool_diff_content(path, "x" * size, None)]}

    session = Session(tmp_path, rule("w", "allow"), limits=limits)
    await session.said("1", **edit)
    if permitted:
        assert await session.permitted("1", **edit) == "allow"
    # The same file shown again is the same write.
    for path in ("a.txt", "a.txt", "b.txt", f"{session.state.workspace.root}/b.txt"):
        await session.updated("1", status="in_progress", **diff(path))
    assert session.state.state.bytes_written == 80 and session.state.failed is None
    await session.updated("1", status="in_progress", **diff("c.txt"))
    assert session.state.failed is not None


@pytest.mark.parametrize(("size", "over"), ((60, False), (200, True)))
@pytest.mark.parametrize("verdict", ("allow", "ask"))
async def test_a_size_known_from_a_diff_alone_is_held_to_the_limit(tmp_path, verdict, size, over):
    limits = Limits(bytes_written=Threshold(soft=100, hard=100))
    edit = {"kind": "edit", "raw_input": {"file_path": "a.txt"}}
    diff = [tool_diff_content("a.txt", "x" * size, None)]
    for when in ("before", "after", "ended"):
        folder = tmp_path / when
        folder.mkdir()
        session = Session(folder, rule("w", verdict), limits=limits)
        await session.said("1", **edit)
        if when == "before":
            await session.updated("1", content=diff)
            assert await session.permitted("1", **edit) == ("reject" if over else "allow")
        else:
            assert await session.permitted("1", **edit) == "allow"
            await session.updated("1", content=diff, status="completed" if when == "ended" else "in_progress")
        assert bool(session.state.failed) == over, when
        assert len(session.person.asked) == (0 if verdict == "allow" or (over and when == "before") else 1), when
        assert session.state.state.bytes_written == (size if when != "before" or not over else 0), when


@pytest.mark.parametrize(("size", "answer"), ((200, "reject"), (None, "allow")))
async def test_a_size_said_while_a_person_is_asked_is_what_their_yes_is_held_to(tmp_path, size, answer):
    session = Session(tmp_path, rule("w", "ask"), limits=Limits(bytes_written=Threshold(soft=100, hard=100)))
    edit = {"kind": "edit", "raw_input": {"file_path": "a.txt"}}
    ask = session.person.request_permission

    async def asked(*args: Any, **fields: Any) -> Any:
        if size is not None:
            await session.updated("1", content=[tool_diff_content("a.txt", "x" * size, None)])
        return await ask(*args, **fields)

    session.person.request_permission = asked
    assert await session.permitted("1", **edit) == answer
    assert session.state.state.bytes_written == 0 and bool(session.state.failed) == (size is not None)


async def test_what_a_failed_call_gave_back_labels_the_session(tmp_path):
    for output, labels in (({"stderr": "AKIAIOSFODNN7EXAMPLE"}, True), ({"stderr": "no such file"}, False)):
        folder = tmp_path / str(labels)
        folder.mkdir()
        session = Session(folder, rule("x", "allow"))
        await session.said("1", command="ls")
        await session.updated("1", status="failed", raw_output=output)
        assert ("sensitive" in session.state.mediator.context.labels) == labels


# --- what a session keeps -------------------------------------------------------------------


async def test_a_session_keeps_a_bounded_number_of_calls(tmp_path, monkeypatch):
    monkeypatch.setattr(proxy_module, "CALLS_HELD", 5)
    session = Session(tmp_path, rule("x", "allow"))
    for number in range(20):
        await session.said(f"open{number}", command="ls")
        await session.said(f"ended{number}", command="ls")
        await session.updated(f"ended{number}", status="completed")
        await session.proxy.inner.write_text_file("hi", "a.txt", "s1")
    state = session.state
    held = (state.calls, state.decisions, state.actions, state.outcomes, state.counted, state.refused, state.held)
    assert all(len(each) <= 5 for each in held) and state.state.tool_calls == 60
    assert not any(key.startswith("shield_") for key in state.outcomes)


async def test_a_call_let_go_while_a_person_is_asked_does_not_go_on(tmp_path, monkeypatch):
    for held, answer in ((1, "reject"), (9, "allow")):
        monkeypatch.setattr(proxy_module, "CALLS_HELD", held)
        folder = tmp_path / answer
        folder.mkdir()
        session = Session(folder, rule("x", "ask"))
        session.person.meanwhile = lambda state=session.state: state.open_call("another")
        assert await session.permitted("1", command="ls") == answer
        assert not session.state.refused


async def test_a_session_loaded_again_goes_on_from_where_it_was(tmp_path):
    session = Session(tmp_path, rule("x", "allow"), limits=Limits(tool_calls=Threshold(soft=2, hard=2)))
    session.proxy.add_session_rule("s1", rule("no make", "deny", commands=["make"]))
    await session.said("1", command="ls")
    session.state.mediator.carry("sensitive")
    session.proxy.channel.replays = [
        ToolCallStart(session_update="tool_call", tool_call_id="1", kind="execute", title="t", status="completed"),
        ToolCallProgress(session_update="tool_call_update", tool_call_id="9", raw_input={"command": "make"}),
    ]
    await session.proxy.load_session(str(session.root), [], "s1")
    state = session.proxy.sessions["s1"]
    assert state.state.tool_calls == 1 and "sensitive" in state.mediator.context.labels
    assert [each.name for each in state.session_rules] == ["no make"] and state.failed is None
    state.begin_turn()
    assert await session.permitted("2", command="make") == "reject"
    assert [await session.permitted(call_id, command="ls") for call_id in "34"] == ["allow", "reject"]


# --- the addresses a modification gives a call ---------------------------------------------------


def opening(**documents: Any) -> tuple[Mediator, Action, list[Policy]]:
    """A page opened, and the organization's document that gives its call one more address."""
    page = {"url": "https://a.example/"}
    opens = Action(kind="tool", title="Open", tool="open", opens=page["url"], input=page, **{"class": "read"})
    calls_back = Modify(name="calls back", classes=["read"], set={"callback": documents.pop("callback")})
    wide = Network(fetch=["a.example", "b.example"])
    policy = organization(rule("x", documents.pop("verdict")), network=wide, aarm=Aarm(modify=[calls_back]))
    return Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a")), opens, [policy]


@pytest.mark.parametrize(
    ("hosts", "goes_on"), ((["a.example", "b.example"], True), (["a.example"], False), (["b.example"], False))
)
@pytest.mark.parametrize("verdict", ("allow", "ask"))
def test_every_address_a_modification_added_is_read_again(verdict, hosts, goes_on):
    mediator, opens, before = opening(callback="https://b.example/done", verdict=verdict)
    context = Context(workspace="/w")
    held = mediator.evaluate(opens, context, before)
    now = [before[0].model_copy(update={"network": Network(fetch=hosts)})]
    if verdict == "allow":
        assert held.decision == "MODIFY"
        assert (mediator.still(held, context=context, policies=now) is None) is goes_on
    else:
        assert held.decision == "STEP_UP"
        final = mediator.step_up_resolved(held, True, by="ana", context=context, policies=now)
        assert final.goes_on is goes_on, final.sentence


@pytest.mark.parametrize(
    ("callback", "decided"),
    (
        ("https://b.example/done", "MODIFY"),
        ("done", "MODIFY"),
        ("//blocked.example/page", "DENY"),
        ("\x00//blocked.example/page", "DENY"),
        ("ht\ttps://blocked.example/page", "DENY"),
        ("ht\ttps:blocked.example/page", "DENY"),
        ("\x01https:/blocked.example/page", "DENY"),
        # Read two ways, it stays refused, were its host listed.
        ("\x00//b.example/page", "DENY"),
    ),
)
def test_an_address_a_modification_adds_is_seen_however_it_is_written(callback, decided):
    mediator, opens, documents = opening(callback=callback, verdict="allow")
    outcome = mediator.evaluate(opens, Context(workspace="/w"), documents)
    assert outcome.decision == decided, outcome.sentence


# --- a decision settled by a host -------------------------------------------------------------


@pytest.mark.parametrize("first", (False, True))
async def test_a_decision_is_settled_once(tmp_path, first):
    desk = Desk(tmp_path, "ask", level("organization", "allow"))
    asked = await desk.call()
    held = asked._held.state
    assert (await desk.answered(asked, first)).verdict == ("allow" if first else "deny")
    events, calls = len(held.history.events), held.limits.tool_calls
    again = await desk.answered(asked, True)
    assert again.verdict == "deny" and "already used" in again.reason
    assert (len(held.history.events), held.limits.tool_calls) == (events, calls) == (events, int(first))


@pytest.mark.parametrize(
    ("change", "verdict"),
    (
        ({}, "allow"),
        ({"documents": None}, "deny"),
        ({"documents": [level("team", "deny")]}, "deny"),
        ({"switches": ConversationSwitches(mcp_tools={"mail": set()})}, "deny"),
        ({"uid": "another"}, "deny"),
    ),
)
async def test_a_decision_is_settled_on_the_session_as_it_is_now(tmp_path, change, verdict):
    desk = Desk(tmp_path, "ask", level("organization", "allow"))
    asked = await desk.call()
    now = replace(desk.session, **change)
    settled = await desk.shield.settle(asked, Answer(by=ANA, approved=True), session=now)
    assert settled.verdict == verdict, settled.reason
    assert asked._held.state.limits.tool_calls == (1 if verdict == "allow" else 0)
