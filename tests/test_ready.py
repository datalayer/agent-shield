# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""``Shield.ready``: what a decision needs from outside is fetched before it, and held; ``decide`` asks nobody."""

from __future__ import annotations

import asyncio
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.aarm import LocalSigner, ReceiptLog
from agent_shield.approvals import Principal
from agent_shield.decision import AgentSnapshot, SessionSnapshot, Shield, ShieldError, ToolCall
from agent_shield.policy import (
    ALLOW_TTL,
    AUTHORIZATIONS_HELD,
    REFUSAL_TTL,
    Authorization,
    AuthorizerUnreachable,
    EvaluationRequest,
    HeldAuthorizations,
    Policy,
    Rule,
)

from .fixtures.approvals_fixture import ANA, BO
from .fixtures.rules_fixture import TABLES, rule, spec
from .fixtures.shield_fixture import CASES
from .test_decision import DEFINITION

AUTHORIZATIONS = CASES["authorizations"]
START = datetime(2030, 1, 1, 12, 0, tzinfo=timezone.utc)

DOER = AgentSnapshot(uid="agent-1", spec=spec(rules=[rule(["write", "send"], "do_it")]), tables=TABLES)
#: A document that sends sends to the authorizer, and lets them through when it allows.
SENDS = Policy(scope="organization", authorize=["send"], rules=[Rule(name="sends", decision="allow", classes=["send"])])
SESSION = SessionSnapshot(uid="agent-1:s-1", documents=(SENDS,))
SEND = ToolCall(
    name="send_message",
    server="mail",
    arguments={"to": "bo@example.com"},
    definition=DEFINITION,
    resource="connection:acme.example",
)
PEOPLE = {"ana": ANA, "bo": BO}


class Asked:
    """An authorizer's hook that answers what it was last told to, and remembers who asked and from where."""

    def __init__(self, answer: str = "allow") -> None:
        self.answer = answer
        self.requests: list[EvaluationRequest] = []
        self.threads: list[str] = []

    def __call__(self, request: EvaluationRequest) -> Authorization:
        self.requests.append(request)
        self.threads.append(threading.current_thread().name)
        if self.answer == "down":
            raise AuthorizerUnreachable("connection refused")
        reason = "the authorizer said yes" if self.answer == "allow" else "the authorizer said no"
        return Authorization(verdict=self.answer, reason=reason, authorizer="fake")  # type: ignore[arg-type]


class World:
    def __init__(self, tmp_path, **shield) -> None:
        self.now = START
        self.asked = Asked()
        signer = LocalSigner(tmp_path / "key")
        log = ReceiptLog(tmp_path / "receipts.jsonl", persist=False)
        self.shield = Shield(
            signer=lambda: signer, receipts=lambda: log, authorize=self.asked, clock=lambda: self.now, **shield
        )

    def said(self, changes: dict | None = None, call: ToolCall = SEND, session: SessionSnapshot = SESSION) -> dict:
        changes = dict(changes or {})
        said = {
            "principal": PEOPLE[changes.pop("principal", "ana")],
            "run_as": changes.pop("run_as", "ana"),
            "agent": replace(DOER, uid=changes.pop("agent", "agent-1")),
            "session": session,
            "call": replace(call, **changes) if changes else call,
        }
        return said

    async def ready(self, changes: dict | None = None, **more) -> None:
        await self.shield.ready(**self.said(changes, **more))

    def decide(self, changes: dict | None = None, **more):
        return self.shield.decide(**self.said(changes, **more))


def test_the_times_are_the_ones_the_fixture_says() -> None:
    assert ALLOW_TTL == timedelta(seconds=AUTHORIZATIONS["allow_seconds"]) == timedelta(seconds=30)
    assert REFUSAL_TTL == timedelta(seconds=AUTHORIZATIONS["refusal_seconds"]) and REFUSAL_TTL < ALLOW_TTL
    assert AUTHORIZATIONS_HELD == AUTHORIZATIONS["held"]


@pytest.mark.parametrize("timeline", AUTHORIZATIONS["timelines"], ids=lambda timeline: timeline["name"])
async def test_the_shared_timelines(tmp_path, timeline: dict) -> None:
    world = World(tmp_path)
    for step in timeline["steps"]:
        world.now = START + timedelta(seconds=step["at"])
        if step["do"] == "answer":
            world.asked.answer = step["answer"]
        elif step["do"] == "ready":
            await world.ready(step.get("as"))
            assert len(world.asked.requests) == step["asked"], step
        else:
            before = len(world.asked.requests)
            decided = world.decide(step.get("as"))
            assert decided.verdict == step["verdict"], (step, decided.reason)
            assert step.get("words", "") in decided.reason, (step, decided.reason)
            if "cached" in step:
                said = decided.receipt["base"]["authorization"]
                assert said == ("cached allow" if step["cached"] else "allow"), step
            # A decision asks nobody, whatever it finds held.
            assert len(world.asked.requests) == before


async def test_the_authorizer_is_asked_off_the_loop_and_never_by_decide(tmp_path) -> None:
    world = World(tmp_path)
    await world.ready()
    assert world.asked.threads and threading.current_thread().name not in world.asked.threads
    asked = world.asked.requests[0]
    assert asked.user == "person:ana" and asked.relation == "can_send" and asked.object == "connection:acme.example"
    for _ in range(5):
        assert world.decide().verdict == "allow"
    assert len(world.asked.requests) == 1


async def test_a_call_that_goes_to_no_authorizer_asks_nothing(tmp_path) -> None:
    world = World(tmp_path)
    plain = replace(SESSION, documents=(Policy(scope="organization"),))
    read = ToolCall(name="search_messages", server="mail", arguments={}, definition=DEFINITION)
    await world.ready(session=plain)
    await world.ready(call=read)
    assert world.asked.requests == [] and len(world.shield.authorizations) == 0
    assert world.decide(session=plain).verdict == "allow" and world.decide(call=read).verdict == "allow"
    # With no authorizer at all there is nothing to ask, and the class is refused as before.
    signer = LocalSigner(tmp_path / "k2")
    bare = Shield(signer=lambda: signer, receipts=lambda: ReceiptLog(persist=False))
    await bare.ready(**world.said())
    assert "no authorizer is configured" in bare.decide(**world.said()).reason


async def test_every_class_a_document_sends_to_the_authorizer_is_asked_once(tmp_path) -> None:
    world = World(tmp_path)
    both = Policy(
        scope="organization",
        authorize=["write", "send"],
        rules=[Rule(name="go", decision="allow", classes=["write", "send"])],
    )
    session = replace(SESSION, documents=(both,))
    filter_ = ToolCall(name="manage_filter", server="mail", arguments={"action": "create"}, definition=DEFINITION)
    await asyncio.gather(*(world.ready(call=filter_, session=session) for _ in range(8)))
    # Eight calls at once ask once per class: what is being asked is waited for, not asked again.
    assert sorted(request.relation for request in world.asked.requests) == ["can_send", "can_write"]
    assert world.decide(call=filter_, session=session).verdict == "allow"
    assert len(world.asked.requests) == 2


async def test_what_is_held_is_bounded(tmp_path) -> None:
    world = World(tmp_path, authorizations=HeldAuthorizations(limit=2))
    for company in ("a.example", "b.example", "c.example"):
        await world.ready({"resource": f"connection:{company}"})
    assert len(world.shield.authorizations) == 2
    # The oldest left to make room: a decision that needs it is a deny until it is asked again.
    assert "no answer of the authorizer is held" in world.decide({"resource": "connection:a.example"}).reason
    assert world.decide({"resource": "connection:c.example"}).verdict == "allow"
    # What expired leaves first.
    world.now += timedelta(seconds=31)
    await world.ready({"resource": "connection:d.example"})
    assert len(world.shield.authorizations) == 1
    with pytest.raises(ValueError, match="at least one"):
        HeldAuthorizations(limit=0)


def test_a_refusal_is_never_held_longer_than_an_allow() -> None:
    with pytest.raises(ValueError, match="never held longer than an allow"):
        HeldAuthorizations(ttl=timedelta(seconds=10), refusal_ttl=timedelta(seconds=11))
    held = HeldAuthorizations(ttl=timedelta(seconds=3))
    assert held.refusal_ttl == timedelta(seconds=3)
    key = ("person", "ana", "ana", "agent-1", "can_send", "connection", "acme.example")
    held.put(key, Authorization(verdict="deny", reason="no", authorizer="fake"), START)
    assert held.get(key, START + timedelta(seconds=2.9)).verdict == "deny"
    assert held.get(key, START + timedelta(seconds=3)) is None and not held.allowed(key, START)
    # An allow that says when it ends is held no longer than that, and never longer than the Shield's own time.
    short = Authorization(verdict="allow", reason="ok", authorizer="fake", expires=START + timedelta(seconds=1))
    held.put(key, short, START)
    assert held.allowed(key, START) and not held.allowed(key, START + timedelta(seconds=1))
    long = Authorization(verdict="allow", reason="ok", authorizer="fake", expires=START + timedelta(hours=1))
    held.put(key, long, START)
    assert held.allowed(key, START + timedelta(seconds=2.9)) and not held.allowed(key, START + timedelta(seconds=3))


async def test_an_authorizer_that_fails_or_answers_something_else_is_a_deny(tmp_path) -> None:
    world = World(tmp_path)

    def broken(request):
        raise RuntimeError("boom")

    world.shield._authorize = broken
    await world.ready()
    refused = world.decide()
    assert refused.verdict == "deny" and "could not be asked (RuntimeError: boom)" in refused.reason
    world.shield._authorize = lambda request: "yes"
    world.now += timedelta(seconds=6)
    await world.ready()
    assert "answered nothing the Shield reads" in world.decide().reason


async def test_ready_never_raises_and_the_gate_asks_before_it_decides(tmp_path) -> None:
    world = World(tmp_path)
    await world.shield.ready(principal=None, run_as="", agent=None, session=None, call=None)  # type: ignore[arg-type]
    assert world.asked.requests == []

    class Host:
        def principal(self) -> Principal:
            return ANA

        def run_as(self) -> str:
            return "ana"

        def agent(self) -> AgentSnapshot:
            return DOER

        def session(self) -> SessionSnapshot:
            return SESSION

        def classes_of(self, server, tool):
            return None

        def definition_of(self, server, tool) -> str:
            return DEFINITION

        def notify(self, decision) -> None:
            pass

    gate = world.shield.gate(Host(), approver=None)
    assert await gate.before_tool_call("mail", "send_message", {"to": "bo@example.com"}) == {"to": "bo@example.com"}
    assert len(world.asked.requests) == 1 and world.asked.requests[0].object == f"session:{SESSION.uid}"
    assert isinstance(ShieldError("x"), ValueError)


@pytest.mark.parametrize("workspace", ["", "/home/ana/project/"])
@pytest.mark.parametrize("resource", [None, "connection:acme.example", "tool:mail/send"])
@pytest.mark.parametrize("tool", ["search_messages", "draft_message", "send_message", "manage_filter", "run_script"])
@pytest.mark.parametrize("opens", [None, "https://A.example./x", "https://b.example\\@a.example/"])
async def test_what_is_looked_up_is_what_was_asked(
    tmp_path, tool: str, resource: str | None, workspace: str, opens: str | None
) -> None:
    """The key a held answer is found under is the key of the request the authorizer was asked."""
    from agent_shield.decision import _held_key, _key
    from agent_shield.vocabulary import ACTION_CLASSES

    world = World(tmp_path)
    everything = Policy(scope="organization", authorize=list(ACTION_CLASSES), rules=[Rule(name="go", decision="allow")])
    session = replace(SESSION, documents=(everything,), workspace=workspace)
    doer = replace(DOER, spec=spec(rules=[rule(list(ACTION_CLASSES), "do_it")]))
    a_call = ToolCall(name=tool, server="mail", arguments={}, definition=DEFINITION, resource=resource, opens=opens)
    said = {"principal": ANA, "run_as": "ana", "agent": doer, "session": session, "call": a_call}
    await world.shield.ready(**said)
    assert world.asked.requests, "every class goes to the authorizer"
    looked_up = {
        _held_key(ANA, "ana", "agent-1", session, a_call, request.action.name) for request in world.asked.requests
    }
    assert looked_up == {_key(request, "ana", "agent-1") for request in world.asked.requests}
    assert set(world.shield.authorizations._held) == looked_up
    # Held, it is not asked again, and the decision reads it.
    asked = len(world.asked.requests)
    await world.shield.ready(**said)
    assert len(world.asked.requests) == asked and world.shield.decide(**said).verdict == "allow"


async def test_a_question_that_starts_after_its_answer_came_is_not_asked(tmp_path) -> None:
    """Of calls that arrive together, one that reaches the authorizer's turn after another's answer was
    held reads that answer: the loop may run them in any order."""
    world = World(tmp_path)
    ((key, request),) = world.shield._to_ask(**world.said())
    await world.shield._ask(key, request)
    assert len(world.asked.requests) == 1
    for _ in range(3):
        await world.shield._ask(key, request)
    assert len(world.asked.requests) == 1

    async def late() -> None:
        for _ in range(5):
            await asyncio.sleep(0)
        await world.ready({"resource": "connection:late.example"})

    await asyncio.gather(
        *(late() for _ in range(4)), *(world.ready({"resource": "connection:late.example"}) for _ in range(4))
    )
    assert len(world.asked.requests) == 2
