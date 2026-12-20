# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A tool call id the harness reuses names another call: it is decided afresh.

ACP says a tool call's id is unique within its session, but a harness may start
its counter again each turn (``c1``, ``c4`` in every turn). The mediator keeps
one decision per call so that a call said, then asked about, or delivered twice,
is one decision with one receipt; an id reused in a later turn, for another
tool or with other arguments, is another call and has its own decision — never
the earlier call's answer.
"""

from __future__ import annotations

from pathlib import Path

from acp import update_tool_call
from acp.helpers import start_tool_call
from acp.schema import AllowedOutcome, PermissionOption, RequestPermissionResponse, ToolCallUpdate

from agent_shield.acp.proxy import ShieldProxy
from agent_shield.acp.workspace import Workspace
from agent_shield.audit import AuditLog
from agent_shield.policy import Dogwood, LoadedPolicy, Policy, Rule
from agent_shield.policy.dogwood_trace import parse_trace, trace_of_audit

PAY = "bank___pay"
BALANCE = "bank___balance"
#: Any tool, and a payment only under 100: Cedar reads the call's arguments.
SMALL_PAYMENTS = f"""permit (principal, action, resource) unless {{ action == Datalayer::Action::"{PAY}" }};
permit (principal, action == Datalayer::Action::"{PAY}", resource) when {{ context.input.amount < 100 }};"""

OPTIONS = [
    PermissionOption(option_id="allow", name="Allow", kind="allow_once"),
    PermissionOption(option_id="reject", name="Reject", kind="reject_once"),
]


class Person:
    """The client: says yes to whatever it is asked, and keeps what it was asked."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def session_update(self, session_id, update, **kw):
        return None

    async def request_permission(self, options, session_id, tool_call, **kw):
        self.asked.append(tool_call.title)
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id="allow"))


def _proxy(tmp_path: Path) -> tuple[ShieldProxy, Person]:
    policy = Policy(
        scope="organization",
        dogwood=Dogwood(policies=SMALL_PAYMENTS),
        rules=[Rule(name="run a command", decision="ask", classes=["execute"]), Rule(name="go", decision="allow")],
    )
    proxy = ShieldProxy(
        ["agent"],
        policies=[LoadedPolicy(policy, "test")],
        audit=AuditLog(tmp_path / "audit.jsonl", persist=False),
        tool_class=lambda name: ("read", None) if name.startswith("bank___") else None,
    )
    person = Person()
    proxy._client = person
    (tmp_path / "ws").mkdir()
    proxy._open("s1", Workspace(tmp_path / "ws")).begin_turn()
    return proxy, person


async def _say(proxy: ShieldProxy, call_id: str, command: str) -> None:
    update = start_tool_call(call_id, command, kind="execute", status="pending", raw_input={"command": command})
    await proxy.inner._session_update(proxy.sessions["s1"], update)


async def _ask(proxy: ShieldProxy, call_id: str, title: str, kind: str = "execute", **raw_input: object) -> str:
    tool_call = ToolCallUpdate(tool_call_id=call_id, title=title, kind=kind, status="pending", raw_input=raw_input)
    answer = await proxy.inner.request_permission(OPTIONS, "s1", tool_call)
    return getattr(answer.outcome, "option_id", None) or answer.outcome.outcome


async def _complete(proxy: ShieldProxy, call_id: str) -> None:
    await proxy.inner._session_update(proxy.sessions["s1"], update_tool_call(call_id, status="completed"))


def _receipts(proxy: ShieldProxy) -> list[str]:
    return [row["decision"] for row in proxy.receipts.rows()]


async def test_an_id_reused_with_other_arguments_is_decided_on_them(tmp_path: Path):
    proxy, _ = _proxy(tmp_path)
    assert await _ask(proxy, "c1", "pay 5", kind="other", name=PAY, amount=5) == "allow"
    # The first payment still runs; the harness asks under its id for another one.
    assert await _ask(proxy, "c1", "pay 5000", kind="other", name=PAY, amount=5000) == "reject"
    assert _receipts(proxy) == ["ALLOW", "DENY"]


async def test_an_id_reused_for_another_tool_is_decided_for_that_tool(tmp_path: Path):
    proxy, _ = _proxy(tmp_path)
    assert await _ask(proxy, "c1", "balance", kind="other", name=BALANCE) == "allow"
    assert await _ask(proxy, "c1", "pay 5000", kind="other", name=PAY, amount=5000) == "reject"
    assert _receipts(proxy) == ["ALLOW", "DENY"]


async def test_an_id_reused_in_a_later_turn_is_asked_about_again(tmp_path: Path):
    proxy, person = _proxy(tmp_path)
    await _say(proxy, "c1", "ls")
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    # The harness starts its counter again: the same command under the same id, a turn later.
    proxy.sessions["s1"].begin_turn()
    await _say(proxy, "c1", "ls")
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    assert person.asked == ["ls", "ls"], "the second call was decided by the first one's answer"
    assert _receipts(proxy).count("STEP_UP") == 2


async def test_an_id_reused_in_the_same_turn_once_its_call_ended_is_asked_about_again(tmp_path: Path):
    proxy, person = _proxy(tmp_path)
    await _say(proxy, "c1", "ls")
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    await _complete(proxy, "c1")
    await _say(proxy, "c1", "ls")
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    assert person.asked == ["ls", "ls"]


async def test_a_call_delivered_twice_is_one_decision(tmp_path: Path):
    proxy, person = _proxy(tmp_path)
    await _say(proxy, "c1", "ls")
    await _say(proxy, "c1", "ls")
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    # The permission request delivered again once answered: the answer holds.
    assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
    assert person.asked == ["ls"]
    assert _receipts(proxy) == ["STEP_UP", "ALLOW"]
    session = proxy.sessions["s1"]
    assert len(session.counted) == 1 and len(session.outcomes) == 1


async def test_the_audits_trace_holds_every_call_of_a_reused_id(tmp_path: Path):
    proxy, _ = _proxy(tmp_path)
    proxy.audit.persist = True
    for _turn in range(2):
        await _say(proxy, "c1", "ls")
        assert await _ask(proxy, "c1", "ls", command="ls") == "allow"
        await _complete(proxy, "c1")
        proxy.sessions["s1"].begin_turn()
    # A third one, its input completed by an update: one call, decided again.
    streamed = start_tool_call("c1", "Terminal", kind="execute", status="pending")
    await proxy.inner._session_update(proxy.sessions["s1"], streamed)
    refined = update_tool_call("c1", title="pwd", raw_input={"command": "pwd"})
    await proxy.inner._session_update(proxy.sessions["s1"], refined)
    assert await _ask(proxy, "c1", "pwd", command="pwd") == "allow"
    await _complete(proxy, "c1")
    rows = proxy.audit.rows()
    called = [row for row in rows if row.get("tool_call_id")]
    assert {row["tool_call_id"] for row in called} == {"c1"} and all(row.get("call") for row in called)
    events = parse_trace(trace_of_audit(rows).text)
    history = proxy.sessions["s1"].history.events
    assert [e.kind for e in history] == ["request", "response"] * 3
    assert [(e.kind, e.action, e.logged["requestId"]) for e in events] == [(e.kind, e.action, e.key) for e in history]


async def test_a_call_only_its_permission_was_asked_for_is_in_the_audits_trace(tmp_path: Path):
    proxy, _ = _proxy(tmp_path)
    proxy.audit.persist = True
    assert await _ask(proxy, "c1", "pay 5", kind="other", name=PAY, amount=5) == "allow"
    assert await _ask(proxy, "c1", "pay 5000", kind="other", name=PAY, amount=5000) == "reject"
    traced = trace_of_audit(proxy.audit.rows())
    history = proxy.sessions["s1"].history.events
    assert [e.kind for e in history] == ["request", "error"] and traced.unnamed == 0
    events = parse_trace(traced.text)
    assert [(e.kind, e.action, e.logged["requestId"]) for e in events] == [(e.kind, e.action, e.key) for e in history]
