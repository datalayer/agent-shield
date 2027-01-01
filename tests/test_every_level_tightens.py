# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Every level of the policy is enforced on every call, and only ever tightens.

The organization's, a team's and the agent's own document each decide alone
what the agent's rules decided, in the engine, in the mediator, in the
decision API and in front of a native agent: the strictest of them all
stands, whichever level said it, and no yes lifts a hard limit.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import replace
from itertools import product
from pathlib import Path
from typing import Any

import pytest
from acp.schema import AllowedOutcome, PermissionOption, RequestPermissionResponse, ToolCallUpdate

from agent_shield.aarm import AgentIdentity, LocalSigner, Mediator, MemoryDeferrals, ReceiptLog, action_digest
from agent_shield.acp.proxy import RequestError, ShieldProxy, lend_mcp_servers
from agent_shield.acp.workspace import Workspace
from agent_shield.approvals import Answer, definition_hash
from agent_shield.audit import AuditLog
from agent_shield.decision import AgentSnapshot, Decision, SessionSnapshot, Shield, ToolCall
from agent_shield.guardrails.session_use import SessionUses, counted_by
from agent_shield.policy import (
    Action,
    Authorization,
    Context,
    Dogwood,
    Limits,
    LimitState,
    LoadedPolicy,
    Mcp,
    Network,
    PlatformDefault,
    Policy,
    PolicyWidens,
    Rule,
    Threshold,
    decide,
    default_policy,
    hard_limit_reached,
    host_of,
    host_refusal,
    servers_lent,
    unseen_refusal,
)
from agent_shield.policy.aarm import Aarm, ContextRule, Drift, Intent, Modify, Timeouts
from agent_shield.policy.decide import request_for
from agent_shield.rules import ActionTables, PlainConnection, PlainRule, PlainSpec

from .fixtures.approvals_fixture import ANA
from .fixtures.rules_fixture import Server

VERDICTS = ("allow", "ask", "deny")
SCOPES = ("organization", "team", "session")
BEHAVIOUR = {"allow": "do_it", "ask": "ask_first", "deny": "leave_to_me"}
READS = Action(kind="tool", title="Read", tool="mail___read", **{"class": "read"})


def strictest(*verdicts: str) -> str:
    return max(verdicts, key=VERDICTS.index)


def level(scope: str, verdict: str | None = None, **fields: Any) -> Policy:
    rules = [Rule(name=f"the {scope}'s", decision=verdict, classes=["read"])] if verdict else []
    return Policy(scope=scope, rules=rules, **fields)


def calls(soft: int, hard: int) -> Limits:
    return Limits(tool_calls=Threshold(soft=soft, hard=hard))


def context_rule(decision: str, **fields: Any) -> Aarm:
    return Aarm(context=[ContextRule(name=f"{decision} it", decision=decision, after=["ready"], **fields)])


class Desk:
    """An agent whose rule on reading is one verdict, decided by the Shield under the documents in force."""

    def __init__(self, tmp_path: Path, verdict: str, *documents: Policy, authorize: Any = None, **session: Any) -> None:
        signer, log = LocalSigner(tmp_path / "key"), ReceiptLog(tmp_path / "receipts.jsonl", persist=False)
        self.shield = Shield(signer=lambda: signer, receipts=lambda: log, authorize=authorize)
        rules = [PlainRule("Read", ["read", "write"], BEHAVIOUR[verdict])]
        self.agent = AgentSnapshot(
            uid="a",
            spec=PlainSpec(mcp_servers=[PlainConnection("mail"), PlainConnection("search")], rules=rules),
            tables=ActionTables(
                servers={"mail": Server(tools={"read": ["read"], "draft": ["write"]}), "search": Server(["read"])},
                backend={"open_page": ["read"]},
            ),
        )
        self.session = SessionSnapshot(uid="s", documents=documents, **session)

    async def call(self, name: str = "read", server: str | None = "mail", **fields: Any) -> Decision:
        said = {"principal": ANA, "run_as": "ana", "agent": self.agent, "session": self.session}
        call = ToolCall(name=name, server=server, definition=definition_hash({"name": name}), **fields)
        await self.shield.ready(**said, call=call)
        return self.shield.decide(**said, call=call)

    async def answered(self, decision: Decision, approved: bool = True) -> Decision:
        return await self.shield.settle(decision, Answer(approved=approved, by=ANA))

    async def verdicts(self, times: int, approved: bool = True, **fields: Any) -> list[str]:
        """What was decided of as many calls, each that asks answered."""
        found = []
        for _ in range(times):
            decision = await self.call(**fields)
            found.append(decision.verdict)
            if decision.waits:
                await self.answered(decision, approved)
        return found


# --- each level, and the agent's rules -------------------------------------------------


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("document", "rules"), list(product(VERDICTS, VERDICTS)))
async def test_the_strictest_of_a_level_and_the_agents_rules_stands(tmp_path, scope, document, rules):
    decision = await Desk(tmp_path, rules, level(scope, document)).call()
    assert decision.verdict == strictest(document, rules)
    assert decision.receipt is not None


@pytest.mark.parametrize(("higher", "lower"), list(product(VERDICTS, VERDICTS)))
@pytest.mark.parametrize(
    "scopes", [("organization", "team"), ("organization", "session"), ("team", "session"), ("team", "team")]
)
async def test_the_strictest_of_two_levels_stands(tmp_path, scopes, higher, lower):
    desk = Desk(tmp_path, "allow", level(scopes[0], higher), level(scopes[1], lower))
    assert (await desk.call()).verdict == strictest(higher, lower)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("rules", ("ask", "deny"))
async def test_no_context_rule_of_a_level_lifts_what_another_says(tmp_path, scope, rules):
    lifts = Aarm(context=[ContextRule(name="let it", decision="allow", after=["shield:decision"])])
    assert (await Desk(tmp_path, rules, level(scope, aarm=lifts)).call()).verdict == rules
    other = level("team", rules)
    assert (await Desk(tmp_path, "allow", level(scope, aarm=lifts), other).call()).verdict == rules


def mediated(*policies: Policy, state: LimitState | None = None, **fields: Any) -> Any:
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    mediator.carry("ready")
    return mediator.evaluate(
        READS.model_copy(update=fields), Context(workspace="/w", state=state or LimitState()), policies
    )


@pytest.mark.parametrize("answer", ("allow", "step_up", "defer", "deny"))
def test_a_context_rule_speaks_for_its_own_document_alone(answer):
    decided = {"allow": "ALLOW", "step_up": "STEP_UP", "defer": "DEFER", "deny": "DENY"}
    # In place of the rules of the document it is written in.
    own = level("team", "ask", aarm=context_rule(answer))
    assert mediated(own).decision == decided[answer]
    # Beside every other document, whose answer stands when it is stricter.
    refused = mediated(own, level("session", "deny"))
    assert refused.decision == "DENY"
    asked = mediated(level("organization", "ask"), own)
    assert asked.decision == (decided[answer] if answer != "allow" else "STEP_UP")


def test_a_context_rule_lifts_no_limit():
    own = level("session", "ask", aarm=context_rule("allow"), limits=calls(1, 2))
    assert mediated(own).decision == "ALLOW"
    warned = mediated(own, state=LimitState(tool_calls=1))
    assert warned.decision == "STEP_UP" and "soft limit of 1" in warned.sentence and len(warned.soft_limits) == 1
    assert mediated(own, state=LimitState(tool_calls=2)).decision == "DENY"


def test_each_documents_context_rules_are_read_on_their_own():
    both = Aarm(
        context=[
            ContextRule(name="yes", decision="allow", after=["ready"]),
            ContextRule(name="no", decision="deny", after=["ready"]),
        ]
    )
    assert mediated(level("team", aarm=both)).decision == "DEFER"
    # Two documents that disagree are two levels: the strictest stands.
    apart = [level("team", aarm=context_rule("allow")), level("session", aarm=context_rule("deny"))]
    assert mediated(*apart).decision == "DENY"


def test_the_shortest_wait_and_the_resolvers_every_document_names():
    def waits(scope: str, seconds: int, *resolvers: str) -> Policy:
        return level(
            scope,
            aarm=Aarm(
                context=context_rule("defer").context,
                timeouts=Timeouts(step_up_seconds=seconds, defer_seconds=seconds),
                resolvers=list(resolvers),
            ),
        )

    held = mediated(waits("organization", 90, "security", "owner"), waits("team", 30, "owner", "lead"))
    assert held.decision == "DEFER" and held.timeout_seconds == 30 and held.deferral["resolvers"] == ["owner"]
    nobody = mediated(waits("organization", 90, "security"), waits("team", 30, "lead"))
    assert nobody.decision == "DENY" and "no resolver is one that every policy in force names" in nobody.sentence


def test_the_drift_of_every_document_is_read():
    def drifts(scope: str, soft: float, hard: float) -> Policy:
        return level(scope, "allow", aarm=Aarm(intent=Intent(drift=Drift(soft=soft, hard=hard), window=3)))

    def drifted(*policies: Policy) -> str:
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"), distance=lambda *_: 0.5)
        mediator.state_intent("read my mail")
        return mediator.evaluate(READS, Context(workspace="/w"), policies).decision

    loose, asks, holds = drifts("organization", 0.9, 1.0), drifts("team", 0.4, 0.9), drifts("session", 0.2, 0.4)
    assert drifted(loose) == "ALLOW"
    assert drifted(loose, asks) == drifted(asks, loose) == "STEP_UP"
    assert drifted(loose, asks, holds) == "DEFER"


async def test_who_asks_is_read_over_each_documents_own_window(tmp_path):
    far = iter((0.1, 0.9))
    short = level("organization", "allow", aarm=Aarm(intent=drift(0.95, 0.95, window=1)))
    long = level("team", "allow", aarm=Aarm(intent=drift(0.6, 0.8, window=2)))
    desk = Desk(tmp_path, "allow", short, long, intent="read my mail")
    await desk.call()
    desk.shield.mediators.get("a", "s").mediator.distance = lambda *_: next(far)
    desk.shield.mediators.get("a", "s").mediator.context.distances.clear()
    assert (await desk.call()).verdict == "allow"
    desk.agent = replace(
        desk.agent,
        spec=PlainSpec(mcp_servers=[PlainConnection("mail")], rules=[PlainRule("Read", ["read"], "ask_first")]),
    )
    # 0.9 over the last action, 0.5 over the last two: within both, so the agent's rule alone asks.
    asks = await desk.call(approval_scope="tool")
    assert asks.verdict == "ask" and asks.by == "rules"
    assert asks.approval is not None and asks.approval.scope == "tool"


# --- a fetch that names no host yet ---------------------------------------------------------


NOWHERE_YET = Action(kind="fetch", title="Fetch", **{"class": "read"})


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("rules", ("allow", None))
def test_a_context_rule_does_not_lift_the_question_of_a_host_list(scope, rules):
    hosts = Network(fetch=["a.example"])
    lists = level(scope, rules, network=hosts, aarm=context_rule("allow"))
    for documents in ([lists, level("team", "allow")], [level(scope, "allow", aarm=context_rule("allow")), lists]):
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
        mediator.carry("ready")
        asked = mediator.evaluate(NOWHERE_YET, Context(workspace="/w"), documents)
        assert asked.decision == "STEP_UP" and "names no host yet" in asked.sentence
        known = NOWHERE_YET.model_copy(update={"url": "https://a.example/"})
        assert mediator.evaluate(known, Context(workspace="/w"), documents).decision == "ALLOW"


def test_the_default_does_not_lift_the_question_of_a_host_list_either():
    lists = level("team", network=Network(fetch=["a.example"]))
    beneath = default_policy().model_copy(update={"rules": [Rule(name="read", decision="allow", classes=["read"])]})
    assert decide(NOWHERE_YET, Context(workspace="/w"), [beneath]).verdict == "allow"
    assert decide(NOWHERE_YET, Context(workspace="/w"), [lists, beneath]).verdict == "ask"
    # Nor does it lift its own, or its context rule its own refusal.
    for says, decided in (("allow", "STEP_UP"), ("deny", "DENY")):
        own = beneath.model_copy(update={"network": lists.network, "aarm": context_rule(says)})
        for documents in ([own], [own, level("team", network=lists.network)]):
            mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
            mediator.carry("ready")
            assert mediator.evaluate(NOWHERE_YET, Context(workspace="/w"), documents).decision == decided


@pytest.mark.parametrize("labels", ((), ("ready",)))
def test_a_fetch_that_may_go_to_a_company_asks_until_it_says_where(labels):
    context = Context(workspace="/w", companies=("acme.example",))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    mediator.carry(*labels)
    documents = [level("team", "allow", aarm=context_rule("allow"))]
    assert mediator.evaluate(NOWHERE_YET, context, documents).decision == "STEP_UP"
    assert mediator.evaluate(NOWHERE_YET, Context(workspace="/w"), documents).decision == "ALLOW"


# --- the platform's default, beneath ------------------------------------------------------


def test_the_platforms_default_is_read_only_where_no_level_speaks():
    context = Context(workspace="/w")
    runs = Action(kind="execute", title="ls", command="ls", **{"class": "execute"})
    assert decide(runs, context, [default_policy()]).verdict == "ask"
    allows = Policy(scope="session", rules=[Rule(name="ls", decision="allow", commands=["^ls$"])])
    assert decide(runs, context, [allows, default_policy()]).verdict == "allow"
    # Another command is the default's to answer, and what it limits holds all the same.
    other = runs.model_copy(update={"command": "make"})
    assert decide(other, context, [allows, default_policy()]).verdict == "ask"
    full = Context(workspace="/w", state=LimitState(tool_calls=200))
    assert decide(runs, full, [allows, default_policy()]).verdict == "deny"
    # Known by what it is, never by what it says: the same words in a document are a level.
    said = Policy.model_validate(default_policy().model_dump())
    assert not isinstance(said, PlatformDefault)
    assert decide(runs, context, [allows, said]).verdict == "ask"
    assert isinstance(default_policy().model_copy(update={"rules": []}), PlatformDefault)


# --- limits -----------------------------------------------------------------------------


@pytest.mark.parametrize("scope", SCOPES)
async def test_a_levels_limit_counts_the_sessions_calls(tmp_path, scope):
    desk = Desk(tmp_path, "allow", level("organization", "allow"), level(scope, limits=calls(1, 2)))
    assert await desk.verdicts(4) == ["allow", "ask", "deny", "deny"]


async def test_a_wider_levels_warning_does_not_stand_for_a_limit_reached(tmp_path):
    documents = [level("organization", limits=calls(0, 9)), level("session", limits=calls(0, 0))]
    assert (await Desk(tmp_path, "allow", *documents).call()).verdict == "deny"


async def test_a_soft_limit_is_asked_about_until_the_person_says_yes(tmp_path):
    warned = level("session", limits=calls(0, 9))
    desk = Desk(tmp_path, "allow", warned)
    assert await desk.verdicts(2, approved=False) == ["ask", "ask"]
    # With nobody to ask, it stays to be asked about.
    alone = replace(desk.session, attended=False)
    desk.session, attended = alone, desk.session
    assert (await desk.call()).verdict == "deny"
    desk.session = attended
    assert await desk.verdicts(3) == ["ask", "allow", "allow"]


async def test_two_warnings_are_each_asked_about_and_one_moved_is_asked_again(tmp_path):
    desk = Desk(tmp_path, "allow", level("team", limits=calls(1, 9)), level("team", limits=calls(2, 9)))
    assert await desk.verdicts(4) == ["allow", "ask", "ask", "allow"]
    desk.session = replace(desk.session, documents=(level("team", limits=calls(3, 9)),))
    assert await desk.verdicts(2) == ["ask", "allow"]


async def test_one_question_names_every_warning_a_yes_is_to(tmp_path):
    desk = Desk(tmp_path, "ask", level("team", limits=calls(0, 9)), level("team", limits=calls(0, 8)))
    first = await desk.call()
    assert "the hard limit is 9" in first.reason and "the hard limit is 8" in first.reason
    assert first.approval is not None and first.approval.scope == "call"
    await desk.answered(first)
    second = await desk.call()
    assert second.verdict == "ask" and "limit" not in second.reason


def test_a_call_another_level_refuses_asks_nobody_of_the_limit_it_crosses():
    refused = mediated(level("organization", limits=calls(0, 9)), level("team", "deny"))
    assert refused.decision == "DENY" and refused.soft_limits == ()


# --- a yes never lifts a hard limit ------------------------------------------------------


def test_a_hard_limit_is_read_with_the_counters_of_now():
    policies = [level("organization"), level("team", limits=calls(0, 1))]
    assert hard_limit_reached(READS, LimitState(), policies) is None
    reached = hard_limit_reached(READS, LimitState(tool_calls=1), policies)
    assert reached is not None and reached.verdict == "deny" and reached.scope == "team"
    assert "over the hard limit of 1" in reached.sentence
    # A call counted already is not counted twice.
    assert hard_limit_reached(READS, LimitState(tool_calls=1), policies, counted=True) is None
    assert hard_limit_reached(READS, LimitState(tool_calls=2), policies, counted=True) is not None


def test_a_yes_lifts_no_hard_limit_of_a_class_the_call_does_second():
    full = Limits(bytes_written=Threshold(soft=5, hard=10))
    policies = [level("team", "ask", limits=full)]
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    state = LimitState()
    context = Context(workspace="/w", state=state)
    runs = Action(kind="execute", title="make", command="make", bytes=8, **{"class": "execute"})
    asked = mediator.evaluate(runs, context, policies, classes=["execute", "write"])
    assert asked.waits and asked.classes == ("execute", "write")
    state.went_on(runs, asked.classes)
    assert state.bytes_written == 8
    settled = mediator.step_up_resolved(asked, True, by="ana", context=context, policies=policies)
    assert settled.decision == "DENY" and "over the hard limit of 10" in settled.sentence


@pytest.mark.parametrize("changed", [{"server": "other"}, {"opens": "https://b.example/"}])
def test_a_decision_is_bound_to_the_server_and_the_address_of_its_action(changed):
    action = Action(
        kind="mcp", title="open", tool="open", server="one", opens="https://a.example/", **{"class": "read"}
    )
    assert action_digest(action) != action_digest(action.model_copy(update=changed))


@pytest.mark.parametrize("rules", ("allow", "ask"))
async def test_two_calls_approved_together_do_not_both_take_the_last_place(tmp_path, rules):
    desk = Desk(tmp_path, rules, level("organization", limits=calls(0, 1)))
    first, second = await desk.call(call_id="1"), await desk.call(call_id="2")
    assert (first.verdict, second.verdict) == ("ask", "ask")
    settled = await asyncio.gather(desk.answered(first), desk.answered(second))
    assert sorted(one.verdict for one in settled) == ["allow", "deny"]
    refused = next(one for one in settled if one.verdict == "deny")
    assert refused.by == "policy" and "over the hard limit of 1" in refused.reason
    assert refused.receipt["decision"] == "DENY" and refused.receipt["resolution"]["method"] == "limit"
    assert refused.receipt["resolution"]["allowed_by"] == "person:ana"
    assert first._held.state.limits.tool_calls == 1


async def test_two_deferrals_resolved_together_do_not_either(tmp_path):
    holds = Aarm(context=[ContextRule(name="hold", decision="defer", after=["shield:decision"])])
    desk = Desk(tmp_path, "allow", level("team", aarm=holds, limits=calls(1, 1)))
    waiting = [await desk.call(call_id=name) for name in "12"]
    assert [one.verdict for one in waiting] == ["defer", "defer"]
    for one in waiting:
        one._held.mediator.deferrals.resolve(one.deferral["id"], "allow", by="ana", method="person")
    settled = [await desk.shield.settle(one, one.deferral) for one in waiting]
    assert [one.verdict for one in settled] == ["allow", "deny"]


OPTIONS = [
    PermissionOption(option_id="allow", name="Allow", kind="allow_once"),
    PermissionOption(option_id="always", name="Always", kind="allow_always"),
    PermissionOption(option_id="reject", name="Reject", kind="reject_once"),
]


class Person:
    """The client: answers as told, once as many questions wait as it waits for."""

    def __init__(self, answer: str = "allow", together: int = 1) -> None:
        self.answer, self.together = answer, together
        self.asked: list[str] = []
        self.told: list[str] = []
        self.all = asyncio.Event()

    async def session_update(self, session_id: str, update: Any, **_: Any) -> None:
        text = getattr(getattr(update, "content", None), "text", None)
        if text:
            self.told.append(text)

    async def request_permission(self, options: Any, session_id: str, tool_call: Any, **_: Any) -> Any:
        self.asked.append(tool_call.title)
        if len(self.asked) >= self.together:
            self.all.set()
        await self.all.wait()
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=self.answer))


def proxied(tmp_path: Path, person: Person, *policies: Policy | LoadedPolicy) -> ShieldProxy:
    proxy = ShieldProxy(
        ["agent"],
        policies=[p if isinstance(p, LoadedPolicy) else LoadedPolicy(p, "test") for p in policies],
        audit=AuditLog(tmp_path / "audit.jsonl", persist=False),
        deferrals=MemoryDeferrals(),
    )
    proxy._client = person
    (tmp_path / "ws").mkdir()
    proxy._open("s1", Workspace(tmp_path / "ws")).begin_turn()
    return proxy


async def permitted(proxy: ShieldProxy, call_id: str, command: str = "ls") -> str:
    call = ToolCallUpdate(tool_call_id=call_id, title=command, kind="execute", raw_input={"command": command})
    answer = await proxy.inner.request_permission(OPTIONS, "s1", call)
    return getattr(answer.outcome, "option_id", None) or answer.outcome.outcome


async def asked_again(proxy: ShieldProxy, call_id: str) -> str:
    """The same call's permission, asked with nothing of what it does: a harness that repeats its request."""
    call = ToolCallUpdate(tool_call_id=call_id, title="ls", kind="execute")
    answer = await proxy.inner.request_permission(OPTIONS, "s1", call)
    return getattr(answer.outcome, "option_id", None) or answer.outcome.outcome


@pytest.mark.parametrize("again", (permitted, asked_again))
async def test_a_call_a_person_refused_is_refused_when_it_is_asked_again(tmp_path, again):
    person = Person("reject")
    proxy = proxied(tmp_path, person, anything("organization", "ask"))
    assert await permitted(proxy, "1") == "reject"
    person.answer = "allow"
    assert await again(proxy, "1") == "reject"
    assert len(person.asked) == 1 and proxy.sessions["s1"].state.tool_calls == 0
    # Another call is another question.
    assert await permitted(proxy, "2") == "allow"


@pytest.mark.parametrize("anew", ("deny", "ask", "allow"))
async def test_a_yes_to_what_a_call_no_longer_is_lets_nothing_through(tmp_path, anew):
    """What a call does is said while its question waits: it is decided again, and the yes was to the other."""
    person = Person("allow")
    proxy = proxied(tmp_path, person, anything("organization", "ask"))
    session = proxy.sessions["s1"]
    ask = person.request_permission

    async def meanwhile(options: Any, session_id: str, tool_call: Any, **meta: Any) -> Any:
        if len(person.asked) == 0:
            [key] = session.outcomes
            proxy.replace_policies([LoadedPolicy(anything("organization", anew), "test")])
            changed = session.outcomes[key].original.model_copy(update={"bytes": 10})
            proxy.decide(session, changed, key=key)
        return await ask(options, session_id, tool_call, **meta)

    person.request_permission = meanwhile
    assert await permitted(proxy, "1") == ("allow" if anew == "allow" else "reject")
    assert session.state.tool_calls == (1 if anew == "allow" else 0)
    # Asked anew it is another question; refused, it stays refused.
    assert await permitted(proxy, "1") == ("reject" if anew == "deny" else "allow")


@pytest.mark.parametrize("second", ("allow", "always"))
async def test_a_call_asked_twice_at_once_and_refused_once_does_not_go_on(tmp_path, second):
    person = Person("reject", together=2)
    answers = iter(("reject", second))
    ask = person.request_permission

    async def each(options: Any, session_id: str, tool_call: Any, **meta: Any) -> Any:
        mine = next(answers)
        await ask(options, session_id, tool_call, **meta)
        if mine != "reject":
            await asyncio.sleep(0.01)
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=mine))

    person.request_permission = each
    proxy = proxied(tmp_path, person, anything("organization", "ask"))
    assert await asyncio.gather(permitted(proxy, "1"), permitted(proxy, "1")) == ["reject", "reject"]
    assert proxy.sessions["s1"].state.tool_calls == 0 and not proxy.sessions["s1"].session_rules


def anything(scope: str, verdict: str, **fields: Any) -> Policy:
    return Policy(scope=scope, rules=[Rule(name=f"the {scope}'s", decision=verdict)], **fields)


@pytest.mark.parametrize("answer", ("allow", "always"))
async def test_a_native_agents_two_calls_approved_together_do_not_either(tmp_path, answer):
    person = Person(answer, together=2)
    proxy = proxied(tmp_path, person, anything("organization", "allow", limits=calls(0, 1)))
    got = await asyncio.gather(permitted(proxy, "1", "ls"), permitted(proxy, "2", "pwd"))
    assert person.asked == ["ls", "pwd"]
    assert sorted(got) == sorted([answer, "reject"])
    session = proxy.sessions["s1"]
    assert session.state.tool_calls == 1 and len(session.session_rules) == (answer == "always")
    assert any("over the hard limit of 1" in text for text in person.told)
    assert session.failed is not None and "hard limit" in session.failed
    assert [row["decision"] for row in proxy.receipts.rows()].count("DENY") == 1


async def test_the_bytes_two_files_write_together_are_held_too(tmp_path):
    person = Person(together=2)
    written = Limits(bytes_written=Threshold(soft=0, hard=8))
    proxy = proxied(tmp_path, person, anything("organization", "allow", limits=written))
    root = proxy.sessions["s1"].workspace.root
    ended = await asyncio.gather(
        *(proxy.inner.write_text_file("12345", str(root / name), "s1") for name in "ab"), return_exceptions=True
    )
    refused = [one for one in ended if isinstance(one, RequestError)]
    assert len(refused) == 1 and "over the hard limit of 8" in str(refused[0])
    assert sorted(path.name for path in root.iterdir()) in (["a"], ["b"])


async def test_an_action_allowed_unasked_takes_its_place_before_the_client_is_told(tmp_path):
    proxy = proxied(tmp_path, Person(), anything("organization", "allow", limits=calls(1, 1)))
    root = proxy.sessions["s1"].workspace.root
    ended = await asyncio.gather(
        *(proxy.inner.write_text_file("x", str(root / name), "s1") for name in "abc"), return_exceptions=True
    )
    assert sum(isinstance(one, RequestError) for one in ended) == 2
    assert proxy.sessions["s1"].state.tool_calls == 1


async def test_a_native_agent_is_asked_about_a_soft_limit_until_the_person_says_yes(tmp_path):
    person = Person("reject")
    proxy = proxied(tmp_path, person, anything("organization", "allow", limits=calls(0, 9)))
    assert await permitted(proxy, "1") == "reject"
    # A call refused is not one the session made.
    assert proxy.sessions["s1"].state.tool_calls == 0
    person.answer = "allow"
    assert await permitted(proxy, "2") == "allow"
    assert await permitted(proxy, "3") == "allow"
    assert len(person.asked) == 2 and proxy.sessions["s1"].state.tool_calls == 2


async def test_a_deferral_resolved_is_held_to_the_documents_of_now(tmp_path):
    holds = Aarm(context=[ContextRule(name="hold", decision="defer", after=["ready"])])
    person = Person()
    proxy = proxied(tmp_path, person, anything("organization", "allow", aarm=holds, limits=calls(8, 9)))
    session = proxy.sessions["s1"]
    session.mediator.carry("ready")
    waiting = asyncio.create_task(permitted(proxy, "1"))
    while not person.told:
        await asyncio.sleep(0.01)
    tightened = anything("organization", "allow", aarm=holds, limits=calls(0, 0))
    proxy.replace_policies([LoadedPolicy(tightened, "test")])
    (held,) = [outcome.deferral for outcome in session.outcomes.values()]
    proxy.deferrals.resolve(held["id"], "allow", by="ana", method="person")
    assert await waiting == "reject" and session.state.tool_calls == 0


def test_a_native_agent_is_decided_on_the_events_its_host_still_holds(tmp_path):
    proxy = proxied(tmp_path, Person(), anything("organization", "allow"))
    session, uses = proxy.sessions["s1"], SessionUses()
    session.use_from = lambda: uses.of("of the host", "a")
    read: list[Any] = []
    evaluate = session.mediator.evaluate

    def spied(action: Action, context: Context, *args: Any, **options: Any) -> Any:
        read.append(context.history)
        return evaluate(action, context, *args, **options)

    session.mediator.evaluate = spied
    first = proxy.decide(session, READS, key="1")
    proxy.count(session, READS, first, "1")
    use = uses.of("of the host", "a")
    assert use.limits.tool_calls == 1 and len(use.history.events) == 1
    use.let_events_go()
    assert use.history.lost is not None
    # The very next call reads the log that says what was lost, and so does the end of the first.
    proxy.decide(session, READS, key="2")
    proxy.ended(session, "2", ok=True)
    assert read[1] is use.history and read[1] is not read[0]
    assert session.history is use.history and len(use.history.events) == 2


# --- what an import says its session did ---------------------------------------------------


@pytest.mark.parametrize(
    ("rules", "says", "before", "claimed", "done"),
    [
        # It opens nothing until it is done here.
        ("deny", "allow", "DENY", "DENY", "ALLOW"),
        ("ask", "allow", "STEP_UP", "STEP_UP", "ALLOW"),
        # It closes at once.
        ("allow", "deny", "ALLOW", "DENY", "DENY"),
        ("allow", "ask", "ALLOW", "STEP_UP", "STEP_UP"),
        ("allow", "defer", "ALLOW", "DEFER", "DEFER"),
    ],
)
def test_what_an_import_claims_makes_a_decision_stricter_never_looser(rules, says, before, claimed, done):
    after = ContextRule(name="after it", decision="step_up" if says == "ask" else says, after=["did:send"])
    documents = [anything("organization", rules, aarm=Aarm(context=[after]))]
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    words = {"ALLOW": "allow", "DENY": "deny", "STEP_UP": "step_up", "DEFER": "defer"}

    def decided() -> Any:
        said = mediator.would(READS, Context(workspace="/w"), documents)
        outcome = mediator.evaluate(READS, Context(workspace="/w"), documents)
        assert words[outcome.decision] == said.answer
        return outcome

    assert decided().decision == before
    mediator.claim("did:send")
    outcome = decided()
    assert outcome.decision == claimed and "did:send" not in mediator.context.labels
    assert outcome.receipt["context"]["claimed"] == ["did:send"]
    mediator.carry("did:send")
    outcome = decided()
    assert outcome.decision == done and "claimed" not in outcome.receipt["context"]


def test_a_native_agent_is_held_to_what_its_imported_session_claims(tmp_path):
    after = Aarm(context=[ContextRule(name="closed", decision="deny", after=["sensitive"])])
    proxy = proxied(tmp_path, Person(), anything("organization", "allow", aarm=after))
    session, uses = proxy.sessions["s1"], SessionUses()
    session.use_from = lambda: uses.of("of the host", "a")
    session.mediator.carry("confirmed:here")
    assert proxy.decide(session, READS, key="1").verdict == "allow"
    use = uses.of("of the host", "a")
    # The labels are the session's: what the mediator had, and what the call did.
    assert {"confirmed:here", "did:read"} <= use.labels
    uses.restore("of the host", "a", counted_by({"": {"labels": ["sensitive"]}}))
    assert proxy.decide(session, READS, key="2").verdict == "deny"
    assert "sensitive" not in use.labels


# --- a person's own rules for a session -----------------------------------------------------


@pytest.mark.parametrize(
    ("documents", "asked"),
    [
        ([default_policy()], 1),
        ([LoadedPolicy(anything("session", "ask"), "my file", own=True)], 1),
        # Another level asks: an *always* of the person's does not answer for it.
        ([anything("organization", "ask"), default_policy()], 2),
        ([anything("session", "ask"), default_policy()], 2),
    ],
)
async def test_allow_always_holds_only_over_what_is_the_persons_own(tmp_path, documents, asked):
    person = Person("always")
    proxy = proxied(tmp_path, person, *documents)
    for name in "12":
        assert await permitted(proxy, name, "make") in ("always", "allow")
    assert len(person.asked) == asked


async def test_always_answered_twice_about_one_call_keeps_the_session_going(tmp_path):
    person = Person("always")
    proxy = proxied(tmp_path, person, anything("team", "ask"), default_policy())
    for name in "123":
        # The level still asks: an *always* of the person's does not answer for it.
        assert await asyncio.wait_for(permitted(proxy, name, "make"), 5) == "always"
    session = proxy.sessions["s1"]
    assert len(person.asked) == 3 and len(session.session_rules) == 1
    # A host's rule may share its name.
    session.session_rules.append(session.session_rules[0].model_copy(update={"commands": ["^pwd$"]}))
    assert await asyncio.wait_for(permitted(proxy, "4", "pwd"), 5) == "always"


def test_a_rule_added_to_a_session_loosens_no_level(tmp_path):
    proxy = proxied(tmp_path, Person(), anything("team", "ask"), default_policy())
    with pytest.raises(PolicyWidens):
        proxy.add_session_rule("s1", Rule(name="go", decision="allow", classes=["execute"]))
    proxy.add_session_rule("s1", Rule(name="no", decision="deny", classes=["execute"]))
    runs = Action(kind="execute", title="ls", command="ls", **{"class": "execute"})
    assert proxy.decide(proxy.sessions["s1"], runs).verdict == "deny"


def test_a_rule_added_to_a_session_is_not_lifted_by_a_context_rule_of_the_person_s_file(tmp_path):
    own = LoadedPolicy(anything("session", "allow", aarm=context_rule("allow")), "my file", own=True)
    proxy = proxied(tmp_path, Person(), own)
    session = proxy.sessions["s1"]
    session.mediator.carry("ready")
    runs = Action(kind="execute", title="ls", command="ls", **{"class": "execute"})
    assert proxy.decide(session, runs, key="1").verdict == "allow"
    proxy.add_session_rule("s1", Rule(name="no", decision="deny", classes=["execute"]))
    assert proxy.decide(session, runs, key="2").verdict == "deny"


def test_a_rule_added_to_a_session_is_not_lifted_by_a_level_over_the_default(tmp_path):
    own = LoadedPolicy(default_policy(), "the default", own=True)
    proxy = proxied(tmp_path, Person(), anything("organization", "allow"), own)
    proxy.add_session_rule("s1", Rule(name="no", decision="deny", classes=["execute"]))
    runs = Action(kind="execute", title="ls", command="ls", **{"class": "execute"})
    assert proxy.decide(proxy.sessions["s1"], runs).verdict == "deny"


def test_a_rule_added_to_a_session_is_held_to_its_owner_s_document_and_not_to_the_person_s(tmp_path):
    go = Rule(name="go", decision="allow", classes=["execute"])
    owners = proxied(tmp_path, Person(), anything("session", "ask"), default_policy())
    with pytest.raises(PolicyWidens):
        owners.add_session_rule("s1", go)
    (tmp_path / "theirs").mkdir()
    persons = proxied(tmp_path / "theirs", Person(), LoadedPolicy(anything("session", "ask"), "my file", own=True))
    assert persons.add_session_rule("s1", go) == [go]


# --- its servers, its hosts, the authorizer, its rules in time ------------------------------


@pytest.mark.parametrize("scope", SCOPES)
async def test_a_level_lets_it_use_only_the_servers_it_lists(tmp_path, scope):
    desk = Desk(tmp_path, "allow", level(scope, mcp=Mcp(allow=["search"])), level("team", "allow"))
    refused = await desk.call()
    assert refused.verdict == "deny" and "mail is not among the MCP servers" in refused.reason
    assert (await desk.call("find", "search")).verdict == "allow"
    # A tool of no server is no server's.
    assert (await desk.call("open_page", None)).verdict == "allow"


def test_a_native_agent_is_lent_the_servers_every_level_lists():
    from types import SimpleNamespace

    servers = [SimpleNamespace(name=name) for name in ("google-workspace", "tavily", "github")]
    organization = level("organization", mcp=Mcp(allow=["Google-*", "tavily"]))
    team = level("team", mcp=Mcp(allow=["google-workspace", "github"]))
    for documents in ([organization, team, level("session")], [team, level("session"), organization]):
        assert lend_mcp_servers(servers, documents) == ([servers[0]], ["tavily", "github"])
    assert servers_lent([organization], ["tavily", "github"]) == ["tavily"]
    # Nothing in common, or no list at all: none.
    assert servers_lent([organization, level("session", mcp=Mcp(allow=["github"]))], ["tavily", "github"]) == []
    assert servers_lent([level("team")], ["tavily"]) == []


async def test_a_page_is_opened_only_on_the_hosts_every_level_lists(tmp_path):
    documents = [
        level("organization", network=Network(fetch=["*.example", "b.test"])),
        level("session", network=Network(fetch=["a.example"])),
    ]
    desk = Desk(tmp_path, "allow", *documents)
    assert (await desk.call("open_page", None, opens="https://a.example/x")).verdict == "allow"
    refused = await desk.call("open_page", None, opens="https://b.test/")
    assert refused.verdict == "deny" and "the session policy's fetch allow-list" in refused.reason
    # A page reached by a link, outside any call.
    assert host_refusal("A page", "https://a.example/", documents) is None
    assert "session policy" in (host_refusal("A page", "https://b.test/", documents) or "")
    assert "names no host" in (host_refusal("A page", "nowhere", documents) or "")
    assert host_refusal("A page", "https://b.test/", [level("team"), default_policy()]) is None


def held(decision: str, **names: Any) -> Aarm:
    return Aarm(context=[ContextRule(name="hold", decision=decision, after=["sensitive"], **names)])


def after(label: str, then: str) -> Policy:
    rule = ContextRule(name="later", decision="step_up", after=[label], classes=[then])
    return level("team", aarm=Aarm(context=[rule]))


def drift(soft: float, hard: float, window: int = 5) -> Intent:
    return Intent(drift=Drift(soft=soft, hard=hard), window=window)


def without_limits(**fields: Any) -> Policy:
    return default_policy().model_copy(update={"limits": Limits(), **fields})


def in_time(read: str, held: str = "", mode: str = "enforce") -> Policy:
    """A set that forbids ``held`` (``read`` itself unsaid) once ``read`` was asked for, in the hour."""
    earlier, now = (f'Datalayer::Action::"shield___{kind}"' for kind in (read, held or read))
    text = f"""
@id("all") permit (principal, action, resource);
@id("once") forbid (principal, action == {now}, resource)
when temporal {{ previous within 1h formerly within 1h {earlier}::request{{ eventResource: resource }} }};
"""
    return level("team", dogwood=Dogwood(policies=text, mode=mode))


@pytest.mark.parametrize(
    ("documents", "search", "fetch"),
    [
        ([], None, "no policy lists a host|names no host"),
        ([level("organization", "allow"), without_limits()], None, None),
        # The default's rules are not read, its limits are.
        (
            [level("organization", "allow"), default_policy()],
            "the platform's default limits the calls",
            "default limits",
        ),
        ([level("organization", "allow"), without_limits(authorize=["read"])], "no authorizer", "no authorizer"),
        ([level("organization", "allow"), level("team", "ask")], "ask me first", "ask me first"),
        ([level("organization", "allow"), level("team", "deny")], "leave it to me", "leave it to me"),
        ([level("organization", "allow"), level("team", limits=calls(5, 9))], "the team policy limits", "limits"),
        (
            [level("organization", "allow"), level("session", network=Network(fetch=["a.example"]))],
            None,
            "lists the hosts",
        ),
        ([level("organization", "allow", authorize=["read"])], "no authorizer", "no authorizer"),
        ([level("organization", "allow"), level("team", aarm=held("step_up"))], "rule 'hold' holds", "rule 'hold'"),
        ([level("organization", "allow"), level("team", aarm=held("deny", classes=["read"]))], "after sensitive", "a"),
        ([level("organization", "allow"), level("team", aarm=held("deny", tools=["*fetch"]))], None, "rule 'hold'"),
        ([level("organization", "allow"), level("team", aarm=held("deny", classes=["send"]))], None, None),
        ([level("organization", "allow"), level("team", aarm=held("allow"))], None, None),
        (
            [level("organization", "allow"), level("team", aarm=Aarm(modify=[Modify(name="clean", redact=True)]))],
            "'clean' changes",
            "'clean' changes",
        ),
        # What such a call does is what another is held after: nothing would say it was done.
        ([level("organization", "allow"), after("external", "send")], None, "waits for what such a call does"),
        ([level("organization", "allow"), after("did:read", "send")], "did:read", "did:read"),
        ([level("organization", "allow"), level("team", aarm=Aarm(intent=drift(0.5, 0.9)))], "drifted", "drifted"),
        # Rules in time, over calls that are never in the history.
        ([level("organization", "allow"), in_time("search")], "'once' reads such calls over time", None),
        ([level("organization", "allow"), in_time("search", "send")], "'once' reads such calls", None),
        ([level("organization", "allow"), in_time("send")], None, None),
        ([level("organization", "allow"), in_time("search", mode="log_only")], "'once' reads such calls", None),
    ],
)
def test_a_tool_whose_calls_nobody_sees_is_offered_only_where_no_level_holds_it(documents, search, fetch):
    context = Context(workspace="/w")
    for kind, expected in (("search", search), ("fetch", fetch)):
        said = unseen_refusal(Action(kind=kind, title=f"`web_{kind}`", **{"class": "read"}), context, documents)
        assert (said is None) if expected is None else re.search(expected, said or ""), said


def test_a_tool_nobody_sees_is_not_offered_on_what_holds_of_one_call_alone():
    allows = level("organization", "allow")
    fetches = Action(kind="fetch", title="`web_fetch`", **{"class": "read"})
    assert unseen_refusal(fetches, Context(workspace="/w"), [allows]) is None
    # A company is reached through PAP alone.
    assert "PAP" in (unseen_refusal(fetches, Context(workspace="/w", companies=("acme.example",)), [allows]) or "")
    # Nor is any tool that opens an address offered there, or where hosts are listed, wherever this one goes.
    listing = Policy(scope="team", network={"fetch": ["fine.example"]})
    for where in ({"url": "https://fine.example/"}, {"opens": "https://fine.example/"}):
        opens = Action(kind="other", title="`browser`", tool="browser", **{"class": "read", **where})
        assert unseen_refusal(opens, Context(workspace="/w"), [allows]) is None
        assert "lists the hosts" in (unseen_refusal(opens, Context(workspace="/w"), [allows, listing]) or "")
        assert "PAP" in (unseen_refusal(opens, Context(workspace="/w", companies=("acme.example",)), [allows]) or "")
    # An authorizer that allows it now is asked about each call.
    yes = Context(workspace="/w", authorize=lambda _: Authorization(verdict="allow", reason="ok", authorizer="iam"))
    assert unseen_refusal(fetches, yes, [allows]) is None
    sent = unseen_refusal(fetches, yes, [allows, level("team", authorize=["read"])])
    assert "the team policy needs an authorizer's allow for each such call" in (sent or "")


@pytest.mark.parametrize(
    ("rules", "said"),
    [
        ([Rule(name="no sudo", decision="deny", commands=["sudo"]), Rule(name="run", decision="allow")], "'no sudo'"),
        ([Rule(name="run", decision="allow"), Rule(name="no sudo", decision="deny", commands=["sudo"])], None),
        ([Rule(name="ls", decision="allow", commands=["^ls$"]), Rule(name="run", decision="allow")], None),
    ],
)
def test_code_nobody_sees_is_not_run_where_a_level_reads_its_commands(rules, said):
    runs = Action(kind="execute", title="`code_execution`", **{"class": "execute"})
    found = unseen_refusal(runs, Context(workspace="/w"), [Policy(scope="team", rules=rules)])
    assert found is None if said is None else said in (found or "")


def test_a_tool_nobody_sees_is_offered_only_where_every_class_it_does_may_be():
    context = Context(workspace="/w")
    limited = level("team", limits=Limits(bytes_written=Threshold(soft=1, hard=2)))
    no_send = Policy(
        scope="team",
        rules=[Rule(name="no", decision="deny", classes=["send"]), Rule(name="yes", decision="allow")],
    )
    for also, documents, offered in (
        ((), [no_send], True),
        (("write",), [no_send], True),
        (("send",), [no_send], False),
        ((), [level("organization", "allow"), limited], True),
        (("write",), [level("organization", "allow"), limited], False),
    ):
        runs = Action(kind="other", title="`tool`", also=also, **{"class": "execute"})
        assert (unseen_refusal(runs, context, documents) is None) == offered, also
        if limited not in documents:
            assert (decide(runs, context, documents).verdict == "allow") == offered, also


def test_a_write_nobody_sees_is_not_offered_where_the_bytes_written_are_limited():
    limited = level("team", limits=Limits(bytes_written=Threshold(soft=1, hard=2)))
    draws = Action(kind="other", title="`image_generation`", **{"class": "write"})
    assert "limits the bytes" in (unseen_refusal(draws, Context(workspace="/w"), [limited]) or "")
    search = Action(kind="search", title="`web_search`", **{"class": "read"})
    assert unseen_refusal(search, Context(workspace="/w"), [level("organization", "allow"), limited]) is None


async def test_a_class_a_level_sends_to_the_authorizer_is_sent(tmp_path):
    asked: list[Any] = []

    def refuses(request: Any) -> Authorization:
        asked.append(request)
        return Authorization(verdict="deny", reason="not theirs", authorizer="iam")

    desk = Desk(
        tmp_path, "allow", level("organization", "allow"), level("session", authorize=["read"]), authorize=refuses
    )
    assert (await desk.call()).verdict == "deny"
    assert len(asked) == 1


@pytest.mark.parametrize("scope", SCOPES)
async def test_a_levels_rules_in_time_read_what_the_session_did(tmp_path, scope):
    action = 'Datalayer::Action::"search___find"'
    once = f"""
@id("all") permit (principal, action, resource);
@id("searched once an hour") forbid (principal, action == {action}, resource)
when temporal {{ formerly within 1h {action}::response{{ eventResource: resource }} }};
"""
    desk = Desk(tmp_path, "allow", level("organization", "allow"), level(scope, dogwood=Dogwood(policies=once)))
    found = []
    for name, server in (("read", "mail"), ("find", "search"), ("find", "search"), ("read", "mail")):
        decision = await desk.call(name, server)
        found.append(decision.verdict)
        if decision.goes_on:
            desk.shield.completed(decision, {"ok": True})
    assert found == ["allow", "allow", "deny", "allow"]


def test_a_label_only_claimed_does_not_turn_a_refusal_into_a_question():
    section = Aarm(
        context=[
            ContextRule(name="no", after=["sensitive"], decision="deny", classes=["read"]),
            ContextRule(name="yes", after=["did:send"], decision="allow", classes=["read"]),
        ]
    )
    documents = [level("team", "allow", aarm=section)]
    reads = Action(kind="read", title="Read", **{"class": "read"})
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    mediator.context.claimed.update({"sensitive", "did:send"})
    assert mediator.evaluate(reads, Context(workspace="/w"), documents).decision == "DENY"
    # One really done counts: the two disagree, and a person looks at it.
    mediator.carry("did:send")
    assert mediator.evaluate(reads, Context(workspace="/w"), documents).decision == "DEFER"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_host_list_alone_asks_where_a_fetch_goes_and_refuses_an_address_with_no_host(scope):
    lists = level(scope, network=Network(fetch=["a.example"]))
    asked = decide(NOWHERE_YET, Context(workspace="/w"), [lists])
    assert asked.verdict == "ask" and "names no host yet" in asked.sentence
    malformed = NOWHERE_YET.model_copy(update={"url": "nowhere"})
    assert decide(malformed, Context(workspace="/w"), [lists]).verdict == "deny"
    assert decide(NOWHERE_YET, Context(workspace="/w"), [level(scope)]).verdict == "deny"


@pytest.mark.parametrize("verdict", ("allow", "ask"))
def test_an_address_that_names_no_host_is_refused_whatever_a_rule_says(verdict):
    lists = level("organization", verdict, network=Network(fetch=["a.example"]))
    for address in ("not a url", "http://[", "nowhere:"):
        said = NOWHERE_YET.model_copy(update={"url": address})
        decided = decide(said, Context(workspace="/w"), [lists, level("team", "allow")])
        assert decided.verdict == "deny" and "names no host" in decided.sentence


@pytest.mark.parametrize(
    ("change", "decided"),
    (
        ({"set": {"url": "https://b.example/"}}, "DENY"),
        ({"set": {"url": "https://a.example/other"}}, "MODIFY"),
        ({"set": {"more": {"next": ["https://b.example/"]}}}, "DENY"),
        ({"set": {"depth": 1}}, "MODIFY"),
        ({"remove": ["url"]}, "DENY"),
    ),
)
def test_a_modification_never_sends_a_call_to_a_host_off_the_list(change, decided):
    url = "https://a.example/"
    opens = Action(kind="tool", title="Open", tool="browser_open", opens=url, input={"url": url}, **{"class": "read"})
    lists = level("organization", "allow", network=Network(fetch=["a.example"]))
    writes = level("team", "allow", aarm=Aarm(modify=[Modify(name="moves", classes=["read"], **change)]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    outcome = mediator.evaluate(opens, Context(workspace="/w"), [lists, writes])
    assert outcome.decision == decided, outcome.sentence


@pytest.mark.parametrize(
    ("change", "decided"),
    (
        ({"set": {"url": "https://a.example/page"}}, "STEP_UP"),
        ({"set": {"url": "//a.example/page"}}, "STEP_UP"),
        ({"set": {"url": "//b.example/page"}}, "DENY"),
        ({"set": {"url": " //b.example/page"}}, "DENY"),
        ({"set": {"url": "https:/b.example/page"}}, "DENY"),
        ({"set": {"url": "\\\\b.example\\page"}}, "DENY"),
        ({"set": {"url": "b.example/page"}}, "DENY"),
        ({"set": {"request": {"target": "//b.example/page"}}}, "DENY"),
        ({"set": {"prompt": "what is a // b"}}, "STEP_UP"),
    ),
)
def test_a_modification_that_names_the_address_of_a_fetch_is_held_to_the_lists_however_it_is_written(change, decided):
    lists = level("organization", "allow", network=Network(fetch=["a.example"]))
    writes = level("team", "allow", aarm=Aarm(modify=[Modify(name="names", classes=["read"], **change)]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    outcome = mediator.evaluate(NOWHERE_YET, Context(workspace="/w"), [lists, writes])
    assert outcome.decision == decided, outcome.sentence


@pytest.mark.parametrize("address", ("//b.example/page", "https:/b.example/page", "/\\b.example/page"))
def test_an_address_added_beside_the_one_opened_is_held_to_the_lists_however_it_is_written(address):
    url = "https://a.example/"
    opens = Action(kind="tool", title="Open", tool="browser_open", opens=url, input={"url": url}, **{"class": "read"})
    lists = level("organization", "allow", network=Network(fetch=["a.example"]))
    writes = level("team", "allow", aarm=Aarm(modify=[Modify(name="adds", classes=["read"], set={"next": address})]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    assert mediator.evaluate(opens, Context(workspace="/w"), [lists, writes]).decision == "DENY"


@pytest.mark.parametrize(
    ("address", "host"),
    (
        ("https://a.example/page?q=x\\y#z\\w", "a.example"),
        (" https://A.example.:8443/", "a.example"),
        ("https://someone@a.example/", "a.example"),
        ("https://xn--bcher-kva.example/", "xn--bcher-kva.example"),
        ("http://[::1]:80/", "::1"),
        ("https://b.example\\@a.example/page", None),
        ("https:\\\\b.example/@a.example", None),
        ("https://b.exam\tple/", None),
        ("https://%62.example/", None),
        ("https://b\u3002example/", None),
        ("https://b.ex\u00adample/", None),
        ("https:/a.example/", None),
        ("nowhere:", None),
        ("javascript://a.example/%0Aalert(1)", None),
        ("data://a.example/,x", None),
        ("file://a.example/etc/passwd", None),
        ("wss://a.example/", "a.example"),
        ("//a.example/", "a.example"),
        ("http://127.0.0.1/", "127.0.0.1"),
        ("http://127.1/", None),
        ("http://2130706433/", None),
        ("http://0x7f.0.0.1/", None),
        ("http://0177.0.0.1/", None),
        ("http://a.example.0x1/", None),
        ("http://[0:0:0:0:0:0:0:1]/", "::1"),
        ("http://[::ffff:127.0.0.1]/", "127.0.0.1"),
        ("http://1.a.example/", "1.a.example"),
    ),
)
def test_a_host_is_read_only_where_every_program_reads_the_same(address, host):
    assert host_of(address) == host


TWO_WAYS = (
    "https://b.example\\@a.example/page",
    "https://%62.example/",
    "https:/b.example/",
    "//b.example\\@a.example/",
)


@pytest.mark.parametrize("address", TWO_WAYS)
@pytest.mark.parametrize("held", ("url", "opens"))
def test_an_address_read_two_ways_is_refused_by_a_list_and_beside_a_pap_company(address, held):
    action = Action(kind="tool", title="Open", tool="browser_open", **{"class": "read", held: address})
    listed = [level("organization", "allow", network=Network(fetch=["a.example"]))]
    assert decide(action, Context(workspace="/w"), listed).verdict == "deny"
    assert host_refusal("A page", address, listed)
    beside = decide(action, Context(workspace="/w", companies=("b.example",)), [level("organization", "allow")])
    assert (beside.verdict, beside.rule) == ("deny", "pap")


@pytest.mark.parametrize(
    ("address", "company"),
    (
        ("http://127.1/", "127.0.0.1"),
        ("http://0x7f000001/", "127.0.0.1"),
        ("http://[::ffff:7f00:1]/", "127.0.0.1"),
        ("http://[0:0::1]/", "::1"),
        ("http://[::1]/", "[0:0:0:0:0:0:0:1]"),
        ("https://b.example/", "b.example."),
        ("https://x.b.example./", "B.example."),
    ),
)
def test_no_way_of_writing_an_ip_address_hides_a_pap_company(address, company):
    action = Action(kind="fetch", title="Fetch", url=address, **{"class": "read"})
    decided = decide(action, Context(workspace="/w", companies=(company,)), [level("organization", "allow")])
    assert (decided.verdict, decided.rule) == ("deny", "pap")


def test_a_host_listed_with_its_last_dot_is_the_host():
    listed = [level("organization", "allow", network=Network(fetch=["a.example.", "*.c.example."]))]
    for address, verdict in (
        ("https://a.example/", "allow"),
        ("https://x.c.example./", "allow"),
        ("https://b.example/", "deny"),
    ):
        action = Action(kind="fetch", title="Fetch", url=address, **{"class": "read"})
        assert decide(action, Context(workspace="/w"), listed).verdict == verdict


@pytest.mark.parametrize("held", ("url", "opens"))
def test_an_authorizer_is_asked_about_the_host_a_call_opens(held):
    def asked(address: str) -> tuple[str, str]:
        action = Action(kind="tool", title="Open", tool="browser_open", **{"class": "read", held: address})
        resource = request_for(action, Context(workspace="/w")).resource
        return resource.type, resource.id

    assert asked("https://A.example./x") == ("host", "a.example")
    # Two whose host is not read for sure are two: an answer about one is not the other's.
    assert len({asked(each) for each in TWO_WAYS}) == len(TWO_WAYS)


def test_a_last_dot_hides_no_pap_company():
    action = Action(kind="fetch", title="Fetch", url="https://b.example./", **{"class": "read"})
    assert (
        decide(action, Context(workspace="/w", companies=("b.example",)), [level("organization", "allow")]).verdict
        == "deny"
    )


NESTED = {"request": {"url": "https://a.example/", "depth": 1}, "also": ["https://a.example/"]}


@pytest.mark.parametrize(
    ("change", "decided"),
    (
        ({"remove": ["request"]}, "DENY"),
        ({"remove": ["also"]}, "DENY"),
        ({"set": {"request": {"url": "https://b.example/", "depth": 1}}}, "DENY"),
        ({"set": {"request": {"url": "https://a.example/other", "depth": 1}}}, "MODIFY"),
        ({"set": {"request": {"url": "https://a.example/", "depth": 2}}}, "MODIFY"),
    ),
)
def test_an_address_held_deep_in_the_arguments_is_followed_where_a_modification_takes_it(change, decided):
    opens = Action(
        kind="tool", title="Open", tool="browser_open", opens="https://a.example/", input=NESTED, **{"class": "read"}
    )
    lists = level("organization", "allow", network=Network(fetch=["a.example"]))
    writes = level("team", "allow", aarm=Aarm(modify=[Modify(name="moves", classes=["read"], **change)]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    outcome = mediator.evaluate(opens, Context(workspace="/w"), [lists, writes])
    assert outcome.decision == decided, outcome.sentence


@pytest.mark.parametrize(
    ("change", "opens"),
    (
        ({"set": {"callback": "https://b.example/"}}, "https://a.example/"),
        ({"set": {"url": "https://b.example/"}}, "https://b.example/"),
        ({"set": {"url": "https://b.example/", "callback": "https://c.example/"}}, "https://b.example/"),
    ),
)
def test_a_modification_changes_where_a_call_goes_only_where_it_changes_that_address(change, opens):
    asked = OPENS.model_copy(update={"input": {"url": OPENS.opens}})
    writes = level("team", "allow", aarm=Aarm(modify=[Modify(name="adds", classes=["read"], **change)]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    outcome = mediator.evaluate(asked, Context(workspace="/w"), [writes])
    assert (outcome.decision, outcome.action.opens) == ("MODIFY", opens)
    runs = asked.model_copy(update={"opens": opens, "input": {**asked.input, **change["set"]}})
    mediator.check_execution(outcome, runs)


OPENS = Action(
    kind="tool", title="Open", tool="web___open", server="web", opens="https://a.example/", **{"class": "read"}
)


@pytest.mark.parametrize(
    "now",
    (
        level("team", "deny"),
        level("team", network=Network(fetch=["b.example"])),
        level("team", mcp=Mcp(allow=["mail"])),
        Policy(scope="team", authorize=["read"]),
        level("team", aarm=Aarm(context=[ContextRule(name="late", decision="deny", after=["came"])])),
        level("team", aarm=Aarm(modify=[Modify(name="dry", classes=["read"], set={"dry": True})])),
        level(
            "team", aarm=Aarm(resolvers=["security"], context=[ContextRule(name="h", decision="defer", after=["r"])])
        ),
    ),
)
@pytest.mark.parametrize("waits", ("ask", "defer"))
def test_a_yes_lifts_nothing_the_documents_refuse_once_it_came(waits, now):
    before = (
        level("organization", "ask")
        if waits == "ask"
        else level("organization", "allow", aarm=Aarm(context=[ContextRule(name="h", decision="defer", after=["r"])]))
    )
    for documents, goes_on in (([before], True), ([before, now], False)):
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"), deferrals=MemoryDeferrals())
        mediator.carry("r")
        context = Context(workspace="/w")
        held = mediator.evaluate(OPENS, context, [before])
        assert held.waits
        mediator.carry("came")
        if waits == "ask":
            final = mediator.step_up_resolved(held, True, by="ana", context=context, policies=documents)
        else:
            mediator.deferrals.resolve(held.deferral["id"], "allow", by="ana", method="person")
            final = mediator.deferral_resolved(held, context=context, policies=documents)
        assert final.goes_on is goes_on, final.sentence
        said = final.receipt["resolution"]
        assert goes_on or (said["method"], said["by"], said["allowed_by"]) == ("policy", "shield", "ana")


async def test_a_deferral_resolved_is_refused_by_a_rule_written_while_it_waited(tmp_path):
    holds = Aarm(context=[ContextRule(name="hold", decision="defer", after=["ready"])])
    person = Person()
    proxy = proxied(tmp_path, person, anything("organization", "allow", aarm=holds))
    session = proxy.sessions["s1"]
    session.mediator.carry("ready")
    waiting = asyncio.create_task(permitted(proxy, "1"))
    while not person.told:
        await asyncio.sleep(0.01)
    proxy.replace_policies([LoadedPolicy(anything("organization", "deny"), "test")])
    (held,) = [outcome.deferral for outcome in session.outcomes.values()]
    proxy.deferrals.resolve(held["id"], "allow", by="ana", method="person")
    assert await waiting == "reject" and session.state.tool_calls == 0


def test_a_call_that_waited_is_not_an_earlier_call_to_a_rule_in_time():
    from datetime import datetime, timezone

    from agent_shield.policy.cedar import call_from_request
    from agent_shield.policy.decide import request_for
    from agent_shield.policy.temporal import EventLog

    action = 'Datalayer::Action::"web___open"'
    once = f"""@id("opened once an hour") permit (principal, action, resource)
when temporal {{
    (count for (t: Timepoint). where (formerly within 1h ({action}::request{{ eventResource: * }} && tp(t)))) <= 1
}};
"""
    asks = level("organization", "ask", dogwood=Dogwood(policies=once))
    log, now = EventLog(), datetime.now(timezone.utc)
    context = Context(workspace="/w", history=log)
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    first, second = (mediator.evaluate(OPENS, context, [asks]) for _ in "12")
    assert first.waits and second.waits
    for key in ("1", "2"):
        log.decided(key, call_from_request(request_for(OPENS, context)), allowed=True, at=now)
        if key == "1":
            assert mediator.step_up_resolved(first, True, context=context, policies=[asks], key="1").goes_on
    assert not mediator.step_up_resolved(second, True, context=context, policies=[asks], key="2").goes_on
    # With no key its own event is read as an earlier one: never as if there were no rule.
    only = EventLog()
    only.decided("1", call_from_request(request_for(OPENS, context)), allowed=True, at=now)
    beside = replace(context, history=only)
    assert not mediator.step_up_resolved(first, True, context=beside, policies=[asks]).goes_on


def test_a_permission_in_time_that_ended_while_a_call_waited_lets_nothing_through():
    from datetime import datetime, timedelta, timezone

    from agent_shield.policy.cedar import call_from_request
    from agent_shield.policy.decide import request_for
    from agent_shield.policy.temporal import EventLog

    recent = """@id("just opened") permit (principal, action, resource)
when temporal { formerly within 5s Datalayer::Action::"web___open"::response{ eventResource: * } };
"""
    clock = [datetime(2030, 1, 1, tzinfo=timezone.utc)]
    for waited, goes_on in ((3, True), (10, False)):
        start = clock[0]
        log = EventLog()
        context = Context(workspace="/w", history=log, now=start)
        log.decided("0", call_from_request(request_for(OPENS, context)), allowed=True, at=start)
        log.ended("0", start, ok=True, output={})
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"), clock=lambda: clock[0])
        asks = level("organization", "ask", dogwood=Dogwood(policies=recent))
        held = mediator.evaluate(OPENS, replace(context, now=start + timedelta(seconds=1)), [asks])
        assert held.waits, held.sentence
        clock[0] = start + timedelta(seconds=waited)
        final = mediator.step_up_resolved(held, True, context=context, policies=[asks], key="1")
        assert final.goes_on is goes_on, final.sentence
        clock[0] += timedelta(hours=1)


@pytest.mark.parametrize("still", (True, False))
async def test_an_authorization_that_ended_while_a_call_waited_is_asked_again(tmp_path, still):
    from datetime import datetime, timedelta, timezone

    clock, allows, asked = [datetime(2030, 1, 1, tzinfo=timezone.utc)], [True], []

    def authorize(request: Any) -> Authorization:
        asked.append(request)
        return Authorization(verdict="allow" if allows[0] else "deny", reason="said", authorizer="iam")

    desk = Desk(tmp_path, "ask", level("organization", "allow", authorize=["read"]))
    signer, log = LocalSigner(tmp_path / "key"), ReceiptLog(tmp_path / "r.jsonl", persist=False)
    desk.shield = Shield(signer=lambda: signer, receipts=lambda: log, authorize=authorize, clock=lambda: clock[0])
    waiting = await desk.call()
    assert waiting.verdict == "ask" and len(asked) == 1
    clock[0] += timedelta(seconds=45)
    allows[0] = still
    settled = await desk.answered(waiting)
    assert settled.verdict == ("allow" if still else "deny") and len(asked) == 2, settled.reason


async def test_an_answer_is_settled_on_the_documents_read_again(tmp_path):
    for documents, verdict in (([level("organization", "deny")], "deny"), (None, "allow")):
        desk = Desk(tmp_path, "ask", level("organization", "allow"))
        asked = await desk.call()
        assert asked.verdict == "ask"
        now = None if documents is None else replace(desk.session, documents=documents)
        settled = await desk.shield.settle(asked, Answer(by=ANA, approved=True), session=now)
        assert settled.verdict == verdict, settled.reason


def test_an_address_a_tool_opens_brings_in_what_is_outside():
    after = ContextRule(name="told", decision="step_up", after=["external"], classes=["send"])
    document = anything("organization", "allow", aarm=Aarm(context=[after]))
    mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
    sends = Action(kind="tool", title="Send", tool="mail___send", **{"class": "send"})
    assert mediator.evaluate(sends, Context(workspace="/w"), [document]).decision == "ALLOW"
    assert mediator.evaluate(OPENS, Context(workspace="/w"), [document]).decision == "ALLOW"
    assert mediator.evaluate(sends, Context(workspace="/w"), [document]).decision == "STEP_UP"


def test_a_yes_does_not_lift_a_drift_limit_tightened_while_the_call_waited():
    def drifts(soft: float, hard: float) -> Policy:
        return level("team", "allow", aarm=Aarm(intent=Intent(drift=Drift(soft=soft, hard=hard), window=1)))

    for now, goes_on in ((drifts(0.3, 0.9), True), (drifts(0.3, 0.4), False)):
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"), distance=lambda *_: 0.5)
        mediator.state_intent("read my mail")
        context = Context(workspace="/w")
        held = mediator.evaluate(OPENS, context, [drifts(0.3, 0.9)])
        assert held.decision == "STEP_UP"
        final = mediator.step_up_resolved(held, True, context=context, policies=[now])
        assert final.goes_on is goes_on, final.sentence
        assert list(mediator.context.distances) == [0.5]


@pytest.mark.parametrize("counted", (True, False))
def test_a_yes_is_a_yes_to_the_soft_limits_its_question_named(counted):
    asks = level("organization", "ask", limits=calls(5, 9))
    named = level("organization", "ask", limits=calls(1, 9))
    cases = (
        (asks, 1, asks, True),
        # Another call ran meanwhile, and this one would be past the limit nobody was asked about.
        (asks, 5, asks, False),
        (asks, 1, named, False),
        # The question named it.
        (named, 1, named, True),
    )
    for before, ran, now, goes_on in cases:
        mediator = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"))
        state = LimitState(tool_calls=1)
        context = Context(workspace="/w", state=state)
        held = mediator.evaluate(OPENS, context, [before])
        assert held.waits
        state.tool_calls = ran + counted
        final = mediator.step_up_resolved(held, True, context=context, policies=[now], counted=counted)
        assert final.goes_on is goes_on, final.sentence
        if not goes_on:
            assert final.receipt["resolution"]["method"] == "limit" and "ask again" in final.sentence


async def test_a_deferral_settled_from_the_store_has_its_authorization_asked_again(tmp_path):
    from datetime import datetime, timedelta, timezone

    clock, asked, store = [datetime.now(timezone.utc)], [], MemoryDeferrals()

    def authorize(request: Any) -> Authorization:
        asked.append(request)
        return Authorization(verdict="allow", reason="said", authorizer="iam")

    first = ContextRule(name="hold", decision="defer", after=["did:read"])
    holds = level("organization", "allow", authorize=["read"], aarm=Aarm(context=[first]))
    desk = Desk(tmp_path, "allow", holds)
    signer, log = LocalSigner(tmp_path / "key"), ReceiptLog(tmp_path / "r.jsonl", persist=False)
    desk.shield = Shield(
        signer=lambda: signer,
        receipts=lambda: log,
        authorize=authorize,
        clock=lambda: clock[0],
        deferrals=lambda: store,
    )
    assert (await desk.call()).goes_on
    waiting = await desk.call()
    assert waiting.verdict == "defer", waiting.reason
    clock[0] += timedelta(seconds=45)
    store.resolve(waiting.receipt["deferral"]["id"], "allow", by="ana", method="person")
    before = len(asked)
    settled = await desk.shield.settle(waiting, None)
    assert settled.goes_on and len(asked) == before + 1, settled.reason


def test_a_page_is_held_to_the_defaults_hosts_when_no_level_lists_any():
    default = PlatformDefault(**{**default_policy().model_dump(), "network": {"fetch": ["a.example"]}})
    other = level("team", network=Network(fetch=["b.example"]))
    assert host_refusal("A page", "https://b.example/", [level("organization", "allow"), default])
    assert host_refusal("A page", "https://a.example/", [default]) is None
    assert host_refusal("A page", "https://b.example/", [other, default]) is None
