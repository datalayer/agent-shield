# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A call is decided on all it says: every path, its command as it runs, the strictest class it names.

And what is kept of it is no wider than what was said: an *allow always* is for
that command or that path, and a session paused carries how far it drifted.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from acp.exceptions import RequestError
from acp.schema import ToolCallLocation, ToolCallUpdate

from agent_shield.aarm.context import SessionContext
from agent_shield.acp.proxy import UnreadableCall, action_of_tool_call
from agent_shield.acp.workspace import Workspace
from agent_shield.guardrails.session_use import SessionUse, counted_by
from agent_shield.policy.reading import READS_THE_WORKSPACE

from .test_calls_that_waited import NO_RM, Session, rule

READS = rule("reads", "allow", commands=[READS_THE_WORKSPACE])


def read_as(tmp_path: Any, kind: str = "other", title: str = "t", locations: Any = None, **raw_input: Any) -> Any:
    call = ToolCallUpdate(tool_call_id="1", kind=kind, title=title, raw_input=raw_input, locations=locations)
    return action_of_tool_call(call, Workspace(tmp_path))[0]


# --- paths ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "inside"),
    (
        ("a.txt", True),
        ("./~a", True),
        ("a/b:c", True),
        ("~/.ssh/id_rsa", False),
        ("~root/x", False),
        ("file:///etc/passwd", False),
        ("vscode-remote://host/x", False),
        ("../x", False),
        ("/etc/passwd", False),
    ),
)
def test_a_path_is_inside_only_when_it_is_read_there(tmp_path, path, inside):
    assert Workspace(tmp_path).place(path).inside is inside
    assert read_as(tmp_path, "read", path=path).inside is inside


@pytest.mark.parametrize("name", ("path", "file_path", "filePath", "file"))
def test_every_path_a_call_names_is_placed(tmp_path, name):
    outside = [ToolCallLocation(path="a.txt"), ToolCallLocation(path="/etc/passwd")]
    assert read_as(tmp_path, "read", **{name: "a.txt"}).inside is True
    assert read_as(tmp_path, "read", **{name: "a.txt"}, locations=outside).path == "/etc/passwd"
    assert read_as(tmp_path, "read", locations=outside).inside is False
    other = "file" if name == "path" else "path"
    assert read_as(tmp_path, "read", **{name: "a.txt", other: f"{tmp_path}/a.txt"}).path == "a.txt"
    with pytest.raises(UnreadableCall, match=f"`{name}`") as refused:
        read_as(tmp_path, "read", **{name: "a.txt", other: "b.txt"})
    assert f"`{other}`" in str(refused.value)


async def test_a_call_of_several_files_is_decided_on_the_one_a_rule_refuses(tmp_path):
    session = Session(tmp_path, rule("secrets", "deny", paths=["secrets/*"]), rule("x", "allow"))
    fine = [ToolCallLocation(path=f"src/{number}") for number in range(300)]
    assert await session.permitted("1", "read", locations=fine) == "allow"
    found = [*fine, ToolCallLocation(path="secrets/k")]
    assert await session.permitted("2", "read", locations=found) == "reject"
    await session.said("3", "search", raw_input={"path": "src"})
    await session.updated("3", locations=fine, status="completed")
    assert session.state.failed is None
    await session.said("4", "search", raw_input={"path": "src"})
    await session.updated("4", locations=found, status="in_progress")
    assert "secrets" in session.state.failed


async def test_a_call_that_says_two_things_is_refused_wherever_it_says_them(tmp_path):
    two = {"path": "a.txt", "file_path": "/etc/passwd"}
    session = Session(tmp_path, rule("x", "allow"))
    with pytest.raises(RequestError, match="two paths"):
        await session.permitted("1", "read", raw_input=two)
    await session.said("2", "read", raw_input={"path": "a.txt"})
    await session.updated("2", raw_input=two)
    assert "two paths" in session.state.failed
    session.state.failed = None
    await session.said("3", "read", raw_input=two)
    assert "two paths" in session.state.failed


# --- commands and classes --------------------------------------------------------------------


def test_a_command_is_read_however_it_is_given(tmp_path):
    assert read_as(tmp_path, "execute", command=["rm", "-rf", "a b"]).command == "rm -rf 'a b'"
    assert read_as(tmp_path, "execute", command=["rm", "x"]).action_class == "delete"
    assert read_as(tmp_path, "execute", command="ls", cmd="ls").command == "ls"
    for raw_input in ({"command": "ls", "cmd": "rm x"}, {"command": {"run": "rm x"}}, {"command": ["rm", 1]}):
        with pytest.raises(UnreadableCall):
            read_as(tmp_path, "execute", **raw_input)


@pytest.mark.parametrize(
    ("call", "expected"),
    (
        ({"kind": "other", "title": "pap_confirm", "order": 1}, "buy"),
        ({"kind": "other", "title": "pap_read", "order": 1}, "read"),
        ({"kind": "other", "title": "Tool: company/pap_read", "tool": "pap_read"}, "read"),
        # An argument that names a tool is any tool's argument.
        ({"kind": "other", "title": "pap_confirm", "name": "pap_read"}, "buy"),
        ({"kind": "other", "title": "Confirm", "name": "pap_confirm"}, "buy"),
        ({"kind": "execute", "title": "Bash", "name": "pap_read", "command": "rm x"}, "delete"),
        ({"kind": "execute", "title": "pap_read", "command": "make"}, "execute"),
        ({"kind": "delete", "title": "Remove", "name": "pap_read"}, "delete"),
        # A kind says no less than the command does.
        ({"kind": "read", "title": "t", "command": "rm x"}, "delete"),
        ({"kind": "read", "title": "t", "command": "make"}, "execute"),
        ({"kind": "read", "title": "t", "command": "cat x"}, "read"),
        ({"kind": "think", "title": "t", "command": "make"}, "execute"),
    ),
)
def test_a_call_has_the_strictest_class_it_names(tmp_path, call, expected):
    assert read_as(tmp_path, **call).action_class == expected


# --- terminals ---------------------------------------------------------------------------------


async def terminal(session: Session, command: str, args: list[str] | None = None, **env: str) -> bool:
    variables = [SimpleNamespace(name=name, value=value) for name, value in env.items()]
    try:
        made = await session.proxy.inner.create_terminal(command, "s1", args=args, env=variables)
    except RequestError:
        return False
    await session.proxy.inner.release_terminal("s1", made.terminal_id)
    return True


async def test_a_terminal_is_decided_on_the_words_it_runs(tmp_path):
    session = Session(tmp_path, READS, rule("x", "deny"))
    (session.root / "a").write_text("a")
    assert await terminal(session, "cat", ["a"]) and await terminal(session, "cat a")
    assert not await terminal(session, "cat", ["'", "/etc/hostname", "'"])
    assert await terminal(session, "ls", ["-la"], LANG="C")
    for name in ("PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "ENV", "PYTHONPATH", "GIT_SSH_COMMAND"):
        assert not await terminal(session, "ls", ["-la"], **{name: "./x"}), name


async def test_a_rule_on_how_a_line_starts_holds_whatever_is_set_before_it(tmp_path):
    session = Session(
        tmp_path, rule("no pushes", "deny", commands=["^git push( |$)", "^echo a b$"]), rule("x", "allow")
    )
    assert not await terminal(session, "git", ["push"], GIT_SSH="x")
    assert not await terminal(session, "echo", ["a b"])
    assert await terminal(session, "echo", ["a c"], GIT_SSH="x")


async def test_a_person_sees_the_variables_a_terminal_is_given(tmp_path):
    session = Session(tmp_path, rule("x", "ask"))
    assert await terminal(
        session, "ls", ["a b"], PATH="./bin:/usr/bin:/bin", **dict.fromkeys(("GIT_TOKEN", "API_KEY"), "s3cret")
    )
    [asked] = session.person.asked
    assert "PATH=./bin:" in asked and "ls 'a b'" in asked and "API_KEY" in asked and "GIT_TOKEN" in asked
    assert "s3cret" not in asked


# --- what is kept ---------------------------------------------------------------------------------


async def test_allow_always_is_for_what_was_asked_and_no_more(tmp_path):
    session = Session(tmp_path, rule("x", "ask"), answer="always")
    session.proxy.own = session.state.own = session.state.policies[0]
    star, other = {"raw_input": {"path": "*"}}, {"raw_input": {"path": "secrets"}}
    for call_id, kind, fields, questions in (
        ("1", "edit", star, 1),
        ("2", "edit", star, 1),
        ("3", "edit", other, 2),
        ("4", "delete", star, 3),
        ("5", "execute", {"raw_input": {"command": "a.b"}}, 4),
        ("6", "execute", {"raw_input": {"command": "a.b"}}, 4),
        ("7", "execute", {"raw_input": {"command": "axb"}}, 5),
    ):
        assert await session.permitted(call_id, kind, **fields) == "always" or questions == len(session.person.asked)
        assert len(session.person.asked) == questions, call_id


async def test_allow_always_is_not_offered_where_no_rule_can_say_it(tmp_path):
    session = Session(tmp_path, rule("x", "ask"))
    assert await session.permitted("1", "fetch", raw_input={"url": "https://a.example/"}) == "allow"
    assert await session.permitted("2", "execute", command="ls") == "allow"
    assert session.person.offered == [["allow", "reject"], ["allow", "always", "reject"]]
    assert not session.state.session_rules


def test_a_session_paused_carries_what_it_was_asked_and_how_far_it_went():
    use, context = SessionUse(), SessionContext()
    use.share(context)
    context.intent = "tidy the notes"
    context.distances.extend([0.25, 1.0])
    use.limits.tool_calls = 2
    value = use.as_value()
    again, after = SessionUse(), SessionContext()
    again.take(value)
    again.share(after)
    assert after.intent == "tidy the notes" and list(after.distances) == [0.25, 1.0]
    after.distances.append(0.5)
    assert again.as_value()["distances"] == [0.25, 1.0, 0.5]
    # An import counts, and says nothing of what the session here is asked.
    [counted] = counted_by({"": value}).values()
    assert counted["tool_calls"] == 2 and "intent" not in counted and "distances" not in counted
    assert SessionUse().as_value() == {}


async def test_the_refusal_of_a_command_holds_for_its_other_readings(tmp_path):
    session = Session(tmp_path, NO_RM, rule("x", "allow"))
    assert not await terminal(session, "/bin/sh", ["-c", "rm a"])
    assert await terminal(session, "/bin/sh", ["-c", "true"])
