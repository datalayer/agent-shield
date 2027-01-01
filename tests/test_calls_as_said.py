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
from acp import tool_diff_content
from acp.exceptions import RequestError
from acp.schema import ToolCallLocation, ToolCallUpdate

from agent_shield.aarm.context import SessionContext
from agent_shield.aarm.mediator import PATHS_AUTHORIZED
from agent_shield.acp.proxy import PATHS_NAMED, UnreadableCall, action_of_tool_call
from agent_shield.acp.workspace import Workspace
from agent_shield.guardrails.session_use import SessionUse, counted_by
from agent_shield.policy import Limits, Threshold
from agent_shield.policy.authorize import Authorization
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


@pytest.mark.parametrize(
    ("kind", "names"),
    (
        ("move", ("source", "destination")),
        ("move", ("from", "to")),
        ("other", ("source_path", "destination_path")),
        ("edit", ("old_path", "new_path")),
    ),
)
async def test_both_ends_of_a_move_are_read(tmp_path, kind, names):
    session = Session(tmp_path, rule("secrets", "deny", paths=["secrets/*"]), rule("x", "allow"))
    ends = iter(range(1, 9))
    for first, second, answer in (("a", "b", "allow"), ("secrets/k", "b", "reject"), ("a", "secrets/k", "reject")):
        given = dict(zip(names, (first, second), strict=True))
        assert await session.permitted(str(next(ends)), kind, raw_input=given) == answer
    assert read_as(tmp_path, kind, **{names[0]: "a", names[1]: "/etc/passwd"}).inside is False


def test_the_plain_words_are_a_path_of_a_move_only(tmp_path):
    """A message is sent ``to`` somebody, and a ``source`` may be any tool's word."""
    assert read_as(tmp_path, "other", to="ana@example.com", source="https://a.example/").path is None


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


def at(*paths: str) -> list[ToolCallLocation]:
    return [ToolCallLocation(path=path) for path in paths]


@pytest.mark.parametrize(("other", "verdict"), (("b.txt", "ask"), ("b.txt", "deny"), ("b.txt", "allow"), (None, "ask")))
async def test_allow_always_for_a_file_says_nothing_of_another_of_the_same_call(tmp_path, other, verdict):
    session = Session(tmp_path, rule("a", "ask", paths=["a.txt"]), rule("rest", verdict), answer="always")
    session.proxy.own = session.state.own = session.state.policies[0]
    assert await session.permitted("1", "edit", raw_input={"path": "a.txt"}) == "always"
    session.person.answer = "reject"
    both = at("a.txt", *([other] if other else []))
    answer = await session.permitted("2", "edit", locations=both)
    asked = other is not None and verdict == "ask"
    assert answer == ("allow" if other is None or verdict == "allow" else "reject")
    assert len(session.person.asked) == (2 if asked else 1)


class Authorizer:
    """Refuses the paths it is given, and keeps what it was asked."""

    def __init__(self, *refused: str) -> None:
        self.refused, self.asked = refused, []

    def __call__(self, request: Any) -> Any:
        path = request.context.get("path")
        self.asked.append(path)
        return Authorization("deny" if path in self.refused else "allow", "said so", "test")


@pytest.mark.parametrize("refused", ("/etc/b", "src/b", None))
async def test_an_authorizer_is_asked_about_every_file_of_a_call(tmp_path, refused):
    session = Session(tmp_path, rule("x", "allow"), authorize=["read"])
    session.state.authorize = authorizer = Authorizer(*([refused] if refused else []))
    found = at("src/a", "src/b", "/etc/a", "/etc/b")
    assert await session.permitted("1", "read", locations=found) == ("reject" if refused else "allow")
    assert {"src/a", "src/b", "/etc/a", "/etc/b"} == set(authorizer.asked)


async def test_more_files_than_are_read_apart_are_refused(tmp_path):
    session = Session(tmp_path, rule("x", "allow"), authorize=["read"])
    session.state.authorize = authorizer = Authorizer()
    most = [f"src/{number}" for number in range(PATHS_AUTHORIZED + 1)]
    assert await session.permitted("1", "read", locations=at(*most[1:])) == "allow"
    authorizer.asked.clear()
    with pytest.raises(RequestError, match="files"):
        await session.permitted("2", "read", locations=at(*most))
    assert authorizer.asked == []
    # Where nobody is asked, as many files as one call may name are one reading.
    session.documents(rule("x", "allow"))
    assert await session.permitted("3", "read", locations=at(*most)) == "allow"
    with pytest.raises(RequestError, match="files"):
        await session.permitted("4", "read", locations=at(*(str(number) for number in range(PATHS_NAMED + 1))))


@pytest.mark.parametrize("order", (1, -1))
@pytest.mark.parametrize("when", ("said", "asked", "updated", "permitted", "ended"))
@pytest.mark.parametrize("verdict", ("allow", "ask"))
@pytest.mark.parametrize(("secret", "labelled"), (("z/.env", True), ("z/env", False)))
async def test_every_file_of_a_call_labels_the_session(tmp_path, order, when, verdict, secret, labelled):
    session = Session(tmp_path, rule("x", verdict))
    files = {"locations": at(*["a.txt", secret][::order])}
    labels = session.state.mediator.context.labels
    await session.said("1", "read", raw_input={}, **(files if when == "said" else {}))
    if when == "updated":
        await session.updated("1", **files)
    assert ("sensitive" in labels) == (labelled and verdict == "allow" and when in ("said", "updated"))
    assert await session.permitted("1", "read", **(files if when == "asked" else {})) == "allow"
    if when == "permitted":
        await session.updated("1", **files, status="in_progress")
    await session.updated("1", **(files if when == "ended" else {}), status="completed")
    assert ("sensitive" in labels) == labelled and session.state.failed is None
    assert len(session.person.asked) == (verdict == "ask") and session.state.state.tool_calls == 1


async def test_a_call_waiting_on_several_files_is_read_again_on_each(tmp_path):
    for now, answer in ((["b.txt"], "reject"), (["c.txt"], "allow")):
        folder = tmp_path / answer
        folder.mkdir()
        session = Session(folder, rule("x", "ask"))
        session.person.meanwhile = lambda s=session, n=now: s.documents(rule("n", "deny", paths=n), rule("x", "ask"))
        assert await session.permitted("1", "edit", locations=at("a.txt", "b.txt")) == answer


@pytest.mark.parametrize("name", ("path", "file", "paths", "files"))
@pytest.mark.parametrize(("other", "answer"), (("secrets/k", "reject"), ("b.txt", "allow")))
async def test_a_list_of_files_is_read_whole(tmp_path, name, other, answer):
    session = Session(tmp_path, rule("secrets", "deny", paths=["secrets/*"]), rule("x", "allow"))
    assert await session.permitted("1", "read", raw_input={name: ["a.txt", other]}) == answer


@pytest.mark.parametrize(("file", "fails"), (("a.txt", False), ("b.txt", True)))
async def test_a_file_a_diff_names_is_one_of_the_calls(tmp_path, file, fails):
    session = Session(tmp_path, rule("x", "ask"))
    assert await session.permitted("1", "edit", raw_input={"path": "a.txt"}) == "allow"
    await session.updated("1", content=[tool_diff_content(file, "x", None)], status="completed")
    assert bool(session.state.failed) == fails


@pytest.mark.parametrize(
    ("now", "asked"),
    (
        ({"amount": 5}, 1),
        ({"amount": 5000}, 2),
        ({"amount": 5, "to": "someone"}, 2),
        ({}, 1),
    ),
)
async def test_an_argument_changed_or_added_is_decided(tmp_path, now, asked):
    session = Session(tmp_path, rule("x", "ask"))
    await session.said("1", "other", raw_input={"amount": 5})
    assert await session.permitted("1", "other", raw_input={"amount": 5}) == "allow"
    assert await session.permitted("1", "other", raw_input=now) == "allow"
    assert len(session.person.asked) == asked
    await session.updated("1", raw_input={"amount": 6}, status="in_progress")
    assert session.state.failed


async def test_a_command_or_a_path_written_another_way_is_not_decided_again(tmp_path):
    session = Session(tmp_path, rule("x", "ask"))
    assert await session.permitted("1", command="ls") == "allow"
    await session.updated("1", raw_input={"cmd": ["bash", "-lc", "ls"], "description": "List"}, status="in_progress")
    assert await session.permitted("2", "read", raw_input={"path": "a.txt"}) == "allow"
    await session.updated("2", raw_input={"file_path": f"{session.root}/a.txt"}, status="in_progress")
    assert session.state.failed is None and len(session.person.asked) == 2
    await session.updated("2", raw_input={"file_path": f"{session.root}/a.txt", "limit": 9}, status="in_progress")
    assert session.state.failed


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


@pytest.mark.parametrize(
    ("call", "does"),
    (
        ({"kind": "edit", "command": "make"}, ("write", "execute")),
        ({"kind": "edit", "command": "rm a"}, ("write", "delete")),
        ({"kind": "read", "command": "make"}, ("read", "execute")),
        ({"kind": "delete", "command": "make"}, ("delete", "execute")),
        ({"kind": "read", "command": "ls"}, ("read",)),
        ({"kind": "execute", "command": "rm a"}, ("delete",)),
    ),
)
async def test_a_call_is_held_to_every_class_it_does(tmp_path, call, does):
    action = read_as(tmp_path, **call)
    assert {action.action_class, *action.also} == set(does)
    kind, command = call["kind"], call["command"]
    for streamed in (False, True):
        for refused in ("read", "write", "delete", "execute"):
            folder = tmp_path / f"{refused}-{streamed}"
            folder.mkdir()
            session = Session(folder, rule("no", "deny", classes=[refused]), rule("x", "allow"))
            if streamed:
                await session.said("1", kind, raw_input={"path": "a"})
            # Its command known only once it was said, it is read the same.
            answer = await session.permitted("1", kind, raw_input={"path": "a", "command": command})
            assert answer == ("reject" if refused in does else "allow"), (refused, streamed)


async def test_an_edit_that_runs_a_command_is_held_to_the_bytes_it_writes(tmp_path):
    limits = Limits(bytes_written=Threshold(soft=50, hard=50))
    session = Session(tmp_path, rule("x", "allow"), limits=limits)
    edit = {"raw_input": {"path": "a", "command": "make"}, "content": [tool_diff_content("a", "x" * 30)]}
    assert await session.permitted("1", "edit", **edit) == "allow" and session.state.state.bytes_written == 30
    await session.updated("1", status="completed")
    assert "did:write" in session.state.mediator.context.labels
    assert await session.permitted("2", "edit", **edit) == "reject"
    (tmp_path / "b").mkdir()
    other = Session(tmp_path / "b", rule("x", "allow"), limits=limits)
    assert await other.permitted("1", "edit", raw_input=edit["raw_input"]) == "allow"
    await other.updated("1", status="in_progress", content=[tool_diff_content("a", "x" * 60)])
    assert other.state.failed and other.state.state.bytes_written == 60


async def test_allow_always_answers_for_every_class_a_call_does(tmp_path):
    session = Session(tmp_path, rule("x", "ask"), answer="always")
    edit = {"raw_input": {"command": "make"}}
    assert await session.permitted("1", "edit", **edit) == "always"
    assert set(session.state.session_rules[0].classes) == {"write", "execute"}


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
        # Asked, the person says always; not asked, the rule they made answers a plain allow.
        said = "always" if questions > len(session.person.asked) else "allow"
        assert await session.permitted(call_id, kind, **fields) == said, call_id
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
    context.distances.extend([0.250004, 1.0])
    use.limits.tool_calls = 2
    value = use.as_value()
    again, after = SessionUse(), SessionContext()
    again.take(value)
    again.share(after)
    assert after.intent == "tidy the notes" and list(after.distances) == [0.250004, 1.0]
    after.distances.append(0.5)
    assert again.as_value()["distances"] == [0.250004, 1.0, 0.5]
    # An import counts, and says nothing of what the session here is asked.
    [counted] = counted_by({"": value}).values()
    assert counted["tool_calls"] == 2 and "intent" not in counted and "distances" not in counted
    assert SessionUse().as_value() == {}


async def test_the_refusal_of_a_command_holds_for_its_other_readings(tmp_path):
    session = Session(tmp_path, NO_RM, rule("x", "allow"))
    assert not await terminal(session, "/bin/sh", ["-c", "rm a"])
    assert await terminal(session, "/bin/sh", ["-c", "true"])


async def test_a_line_allowed_always_is_still_refused_by_a_rule_on_its_words(tmp_path):
    session = Session(tmp_path, rule("starts", "ask", commands=["^true a b$"]), rule("x", "ask"), answer="always")
    session.proxy.own = session.state.own = session.state.policies[0]
    assert await session.permitted("1", command="true 'a b'") == "always"
    assert await terminal(session, "true", ["a b"]) and len(session.person.asked) == 1
    session.documents(rule("starts", "deny", commands=["^true a b$"]), rule("x", "allow"))
    assert not await terminal(session, "true", ["a b"])
