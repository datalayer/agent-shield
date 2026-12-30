# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The decision API: every call is allowed, refused, asked or deferred — with a reason and a record, and closed on any failure."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from agent_shield.aarm import LocalSigner, ReceiptLog, verify
from agent_shield.approvals import (
    Answer,
    AnswerRefused,
    MemoryApprovals,
    Principal,
    binding_of,
    definition_hash,
)
from agent_shield.decision import (
    ORIGINS,
    AgentSnapshot,
    CallRefused,
    Decision,
    SessionSnapshot,
    Shield,
    ShieldError,
    ToolCall,
)
from agent_shield.host import ApprovalStore, Approver, Host, ToolGate
from agent_shield.policy import Policy, Rule
from agent_shield.rules import ActionTables, PlainConnection, PlainSpec
from agent_shield.rules.advance import AdvanceApproval
from agent_shield.rules.switches import ConversationSwitches, Offered

from .fixtures.approvals_fixture import AGENT_TOKEN, ANA, BO, CHANNEL, MEMBER, MINTED_FOR_AGENT, OWNER, VISITOR
from .fixtures.rules_fixture import SPECS, TABLES, rule, spec

DEFINITION = definition_hash({"name": "send_message"})
AGENT = AgentSnapshot(uid="agent-1", spec=SPECS["triage"], tables=TABLES)
SESSION = SessionSnapshot(uid="agent-1:s-1", documents=())


def call(name: str = "send_message", arguments: dict | None = None, **changes) -> ToolCall:
    said = {
        "name": name,
        "server": "mail",
        "arguments": arguments or {"to": "bo@example.com"},
        "definition": DEFINITION,
    }
    said.update(changes)
    return ToolCall(**said)


@pytest.fixture
def rows() -> list[dict]:
    return []


@pytest.fixture
def shield(tmp_path, rows) -> Shield:
    signer = LocalSigner(tmp_path / "key")
    log = ReceiptLog(tmp_path / "receipts.jsonl", persist=False)
    return Shield(signer=lambda: signer, receipts=lambda: log, audit=rows.append)


def decide(shield: Shield, a_call: ToolCall | None = None, **changes) -> Decision:
    said = {"principal": ANA, "run_as": "ana", "agent": AGENT, "session": SESSION, "call": a_call or call()}
    said.update(changes)
    return shield.decide(**said)


# -- the four answers -----------------------------------------------------------


def test_reading_is_allowed_and_the_decision_is_receipted_and_recorded(shield, rows) -> None:
    decision = decide(shield, call("search_messages", {"q": "invoice"}))
    assert decision.verdict == "allow" and decision.goes_on and decision.by == "rules"
    assert decision.arguments == {"q": "invoice"} and decision.classes == ("read",)
    assert decision.receipt is not None and decision.receipt["decision"] == "ALLOW"
    assert decision.receipt["requester"] == {"type": "person", "id": "ana"}
    assert decision.receipt["delegation"] == [{"type": "account", "id": "ana", "relation": "run_as"}]
    assert rows == [decision.record]
    assert decision.record["verdict"] == "allow" and decision.record["receipt"] == decision.receipt["id"]
    assert decision.record["principal"]["uid"] == "ana" and decision.record["run_as"] == "ana"
    assert decision.record["tool"] == "mail.search_messages" and decision.record["origin"] == "model"
    # The record names the arguments, never their values.
    assert decision.record["argument_names"] == ["q"] and "invoice" not in str(decision.record)
    assert shield.completed(decision, {"messages": []}) == frozenset()


def test_what_the_rules_leave_to_the_person_is_refused_and_no_document_lifts_it(shield) -> None:
    refused = decide(shield, call("label_message", {"add_label_ids": ["TRASH"]}))
    assert refused.verdict == "deny" and refused.rule == "Delete anything" and refused.by == "rules"
    assert refused.reason == "Your rule “Delete anything”: leave it to you."
    assert refused.arguments == {} and refused.receipt["decision"] == "DENY"
    allowing = Policy.model_validate(
        {
            "scope": "organization",
            "rules": [{"name": "anything", "decision": "allow"}],
            "aarm": {"context": [{"name": "go", "decision": "allow", "after": ["shield:decision"]}]},
        }
    )
    lifted = decide(
        shield, call("label_message", {"add_label_ids": ["TRASH"]}), session=replace(SESSION, documents=(allowing,))
    )
    assert lifted.verdict == "deny"
    with pytest.raises(ShieldError):
        shield.completed(refused)


def test_a_call_that_asks_carries_a_request_bound_to_it(shield) -> None:
    asked = decide(shield, call(call_id="c-1"))
    assert asked.verdict == "ask" and asked.waits and asked.rule == "Send a message"
    request = asked.approval
    assert request is not None and request.scope == "tool" and request.call_id == "c-1"
    assert request.covers == "`mail.send_message`, for the rest of this conversation"
    assert request.asker == ANA and request.run_as == "ana" and request.agent == "agent-1"
    assert request.session == "agent-1:s-1" and request.tool.server == "mail"
    assert request.answerers.people == ("ana",)
    assert asked.record["approval"] == {"id": request.id, "scope": "tool", "binding": request.binding}
    assert asked.receipt["decision"] == "STEP_UP"
    single = decide(shield, call(approval_scope="call"))
    assert single.approval.scope == "call" and single.approval.covers == "this one call of `mail.send_message`"


def test_a_document_defers_and_its_resolution_settles(shield) -> None:
    deferring = Policy.model_validate(
        {
            "scope": "organization",
            "aarm": {
                "context": [
                    {"name": "hold reads", "decision": "defer", "after": ["shield:decision"], "classes": ["read"]}
                ],
                "resolvers": ["security"],
            },
        }
    )
    session = replace(SESSION, documents=(deferring,))
    deferred = decide(shield, call("search_messages", {"q": "x"}), session=session)
    assert deferred.verdict == "defer" and deferred.by == "policy" and deferred.approval is None
    assert deferred.deferral["resolvers"] == ["security"]
    assert deferred.record["deferral"] == deferred.deferral["id"]
    return deferred


async def test_a_deferral_resolved_allows_or_refuses(shield) -> None:
    deferred = test_a_document_defers_and_its_resolution_settles(shield)
    mediator = deferred._held.mediator
    resolved = mediator.deferrals.resolve(deferred.deferral["id"], "allow", by="security", method="person")
    settled = await shield.settle(deferred, resolved)
    assert settled.verdict == "allow" and settled.receipt["parent"] == deferred.receipt["id"]
    again = decide(
        shield, call("search_messages", {"q": "y"}), session=replace(SESSION, documents=deferred._held.policies[:1])
    )
    unresolved = await shield.settle(again, None)
    assert unresolved.verdict == "deny" and "not resolved" in unresolved.reason


# -- the layers -----------------------------------------------------------------


def test_the_strictest_of_the_rules_and_the_documents_stands(shield) -> None:
    refusing = Policy(scope="organization", rules=[Rule(name="no reading", decision="deny", classes=["read"])])
    refused = decide(shield, call("search_messages", {}), session=replace(SESSION, documents=(refusing,)))
    assert refused.verdict == "deny" and refused.by == "policy" and refused.rule == "no reading"
    asking = Policy(scope="team", rules=[Rule(name="reading asks", decision="ask", classes=["read"])])
    asked = decide(shield, call("search_messages", {}), session=replace(SESSION, documents=(asking,)))
    assert asked.verdict == "ask" and asked.by == "policy" and asked.rule == "reading asks"
    # What a document asks is asked for this call alone, whatever the call would have chosen.
    assert asked.approval.scope == "call"
    allowing = Policy(scope="organization", rules=[Rule(name="send away", decision="allow", classes=["send"])])
    assert decide(shield, session=replace(SESSION, documents=(allowing,))).verdict == "ask"


def test_a_session_rule_tightens(shield) -> None:
    rules = (Rule(name="hands off mail", decision="deny", classes=["send"]),)
    refused = decide(shield, session=replace(SESSION, rules=rules))
    assert refused.verdict == "deny" and refused.by == "session_rule" and refused.rule == "hands off mail"
    assert "for this session" in refused.reason
    asks = (Rule(name="reading asks", decision="ask", classes=["read"]),)
    assert decide(shield, call("search_messages", {}), session=replace(SESSION, rules=asks)).verdict == "ask"
    loosens = (Rule(name="send away", decision="allow", classes=["send"]),)
    assert decide(shield, session=replace(SESSION, rules=loosens)).verdict == "ask"


def test_a_conversations_switches_tighten(shield) -> None:
    offered = Offered(servers={"mail": frozenset({"search_messages", "send_message"})})
    switches = ConversationSwitches()
    switches.switch({"kind": "tool", "server": "mail", "tool": "search_messages", "enabled": False}, offered)
    off = decide(shield, call("search_messages", {}), session=replace(SESSION, switches=switches))
    assert off.verdict == "deny" and off.by == "switch" and "switched off" in off.reason
    switches = ConversationSwitches()
    switches.switch({"kind": "tool_approval", "server": "mail", "tool": "search_messages", "approved": False}, offered)
    asks = decide(shield, call("search_messages", {}), session=replace(SESSION, switches=switches))
    assert asks.verdict == "ask" and asks.by == "switch" and asks.approval.scope == "call"
    # A switch that approves lets nothing through: only an approval does.
    switches.switch({"kind": "tool_approval", "server": "mail", "tool": "send_message", "approved": True}, offered)
    assert decide(shield, session=replace(SESSION, switches=switches)).verdict == "ask"


def test_do_it_if_i_asked_is_done_when_approved_in_advance(shield) -> None:
    sharer = replace(AGENT, spec=spec(rules=[rule(["send"], "if_asked")]))
    assert decide(shield, agent=sharer).verdict == "ask"
    until = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    approval = AdvanceApproval.of(
        {
            "uid": "adv-1",
            "agent": "agent-1",
            "action": "send",
            "to": ["@example.com"],
            "words": "reply to my team",
            "until": until,
        }
    )
    session = replace(SESSION, advance=(approval,))
    done = decide(shield, agent=sharer, session=session)
    assert done.verdict == "allow" and done.by == "approved_in_advance" and "reply to my team" in done.reason
    assert done.record["approved_in_advance"] == "adv-1"
    assert decide(shield, call(arguments={"to": "eve@elsewhere.org"}), agent=sharer, session=session).verdict == "ask"
    assert decide(shield, agent=replace(sharer, uid="agent-2"), session=session).verdict == "ask"
    # Ask me first is not do it if I asked: an approval in advance does not answer it.
    assert decide(shield, session=session).verdict == "ask"


# -- who the turn is for --------------------------------------------------------


def test_a_visitor_only_reads_and_nobody_is_asked_for_them(shield) -> None:
    assert decide(shield, call("search_messages", {}), principal=VISITOR).verdict == "allow"
    refused = decide(shield, principal=VISITOR)
    assert refused.verdict == "deny" and refused.by == "who" and "Without an account it only reads" in refused.reason
    doer = replace(AGENT, spec=spec(rules=[rule(["send"], "do_it")]))
    assert decide(shield, principal=VISITOR, agent=doer).verdict == "deny"
    asking = (Rule(name="reading asks", decision="ask", classes=["read"]),)
    unasked = decide(shield, call("search_messages", {}), principal=VISITOR, session=replace(SESSION, rules=asking))
    assert unasked.verdict == "deny" and "nobody is asked" in unasked.reason


def test_nobody_is_asked_from_a_channel_or_when_nobody_is_there(shield) -> None:
    from_channel = decide(shield, principal=CHANNEL)
    assert from_channel.verdict == "deny" and from_channel.by == "who" and "from a channel" in from_channel.reason
    doer = replace(AGENT, spec=spec(rules=[rule(["send"], "do_it")]))
    assert decide(shield, principal=CHANNEL, agent=doer).verdict == "allow"
    away = replace(SESSION, attended=False)
    # A rule of the agent's own says so: done. No rule: not done.
    assert decide(shield, agent=doer, session=away).verdict == "allow"
    unruled = decide(shield, call("draft_message", {}), session=away)
    assert unruled.verdict == "deny" and "Nobody is there" in unruled.reason
    assert decide(shield, call("search_messages", {}), session=away).verdict == "allow"
    # A rule that asks, with nobody there: the step-up is closed, nothing is left waiting.
    waiting = decide(shield, session=away)
    assert waiting.verdict == "deny" and waiting.approval is None and "nobody is there to ask" in waiting.reason
    asking = Policy(scope="team", rules=[Rule(name="reading asks", decision="ask", classes=["read"])])
    by_document = decide(
        shield, call("search_messages", {}), principal=CHANNEL, session=replace(SESSION, documents=(asking,))
    )
    assert by_document.verdict == "deny" and by_document.receipt["decision"] == "DENY"


def test_an_agent_run_as_an_organization_asks_its_owners_for_one_call(shield) -> None:
    asked = decide(shield, principal=MEMBER, run_as="acme")
    assert asked.verdict == "ask" and asked.approval.answerers.excludes_asker
    assert asked.approval.answerers.roles == (("acme", "organization_owner"),)
    from_agent = decide(shield, principal=Principal(uid="agent-9", kind="agent", account_uid="globex"), run_as="acme")
    assert from_agent.verdict == "ask" and from_agent.approval.scope == "call"


@pytest.mark.parametrize("origin", ORIGINS)
def test_every_origin_is_decided_the_same_and_recorded(shield, origin: str) -> None:
    read = decide(shield, call("search_messages", {}, origin=origin))
    assert read.verdict == "allow" and read.record["origin"] == origin
    assert decide(shield, call(origin=origin)).verdict == "ask"
    assert decide(shield, call("label_message", {"add_label_ids": ["SPAM"]}, origin=origin)).verdict == "deny"
    assert decide(shield, call("a_tool_added_tomorrow", {}, origin=origin)).verdict == "deny"


# -- fail closed ----------------------------------------------------------------


def _broken_spec():
    return spec(rules=[rule(["send"], "do_whatever")])


class _Unreadable:
    @property
    def rules(self):
        raise RuntimeError("the spec is gone")

    mcp_servers = ()

    def tool(self, name):
        return None


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"agent": replace(AGENT, spec=_broken_spec())}, "do_whatever"),
        ({"agent": replace(AGENT, spec=_Unreadable())}, "the spec is gone"),
        ({"agent": replace(AGENT, spec=None)}, "could not decide"),
        ({"agent": replace(AGENT, tables=None)}, "could not decide"),
        ({"agent": replace(AGENT, uid="")}, "the agent was not named"),
        ({"agent": None}, "could not decide"),
        ({"session": replace(SESSION, documents=None)}, "the policies in force could not be read"),
        ({"session": replace(SESSION, uid="")}, "the session was not named"),
        ({"session": replace(SESSION, documents=("not a policy",))}, "could not decide"),
        ({"session": replace(SESSION, rules=("not a rule",))}, "could not decide"),
        ({"session": None}, "could not decide"),
        ({"principal": None}, "nobody the turn is for"),
        ({"principal": "ana"}, "nobody the turn is for"),
        ({"run_as": ""}, "run as was not named"),
        ({"call": call(origin="elsewhere")}, "a call comes from one of"),
        ({"call": call(approval_scope="forever")}, "an approval covers one of"),
        ({"call": call(name="")}, "the tool was not named"),
        (
            {"call": ToolCall(name="send_message", server="mail", arguments="to=bo", definition=DEFINITION)},
            "not a mapping",
        ),
        ({"call": call(classes=["teleport"])}, "teleport"),
        ({"call": None}, "could not decide"),
    ],
    ids=[
        "a rule with an unknown behaviour",
        "a spec that raises",
        "no spec",
        "no tables",
        "no agent uid",
        "no agent",
        "documents unread",
        "no session uid",
        "a document that is none",
        "a session rule that is none",
        "no session",
        "no principal",
        "a principal nobody verified",
        "no run-as account",
        "an unknown origin",
        "an unknown scope",
        "no tool name",
        "arguments that are no mapping",
        "an unknown class",
        "no call",
    ],
)
def test_anything_that_cannot_be_decided_is_refused_with_a_sentence(shield, rows, changes: dict, said: str) -> None:
    decision = decide(shield, **changes)
    assert decision.verdict == "deny" and decision.by == "shield" and not decision.goes_on
    assert said in decision.reason and decision.reason.endswith("Nothing goes on undecided.")
    assert decision.approval is None and decision.arguments == {}
    assert rows[-1] is decision.record and rows[-1]["failed"] is True and rows[-1]["verdict"] == "deny"


def test_an_unknown_tool_and_an_unconnected_server_are_refused(shield) -> None:
    unknown = decide(shield, call("a_tool_added_tomorrow", {}))
    assert unknown.verdict == "deny" and "Nobody has said what" in unknown.reason
    assert decide(shield, call("web_search", {}, server="search")).verdict == "deny"
    assert decide(shield, ToolCall(name="no-such-tool")).verdict == "deny"
    # An agent made with no Rules: reading is done, the rest asks, and it reaches only what it names.
    plain = replace(AGENT, spec=PlainSpec(mcp_servers=(PlainConnection("mail"),)))
    assert decide(shield, call("search_messages", {}), agent=plain).verdict == "allow"
    assert decide(shield, agent=plain).verdict == "ask"
    assert decide(shield, agent=replace(AGENT, spec=PlainSpec())).verdict == "deny"
    assert decide(shield, call("search_messages", {}), agent=replace(plain, tables=ActionTables())).verdict == "deny"


def test_a_call_that_asks_with_no_definition_cannot_be_approved_so_it_is_refused(shield) -> None:
    refused = decide(shield, call(definition=""))
    assert refused.verdict == "deny" and "it cannot be asked" in refused.reason and "definition" in refused.reason
    assert refused.receipt["decision"] == "DENY"
    assert decide(shield, call("search_messages", {}, definition="")).verdict == "allow"


def test_with_no_authorizer_a_class_a_document_sends_to_one_is_refused(shield, tmp_path) -> None:
    document = Policy(
        scope="organization", rules=[Rule(name="reads", decision="allow", classes=["read"])], authorize=["read"]
    )
    session = replace(SESSION, documents=(document,))
    refused = decide(shield, call("search_messages", {}), session=session)
    assert refused.verdict == "deny" and "no authorizer is configured" in refused.reason
    from agent_shield.policy import Authorization

    signer = LocalSigner(tmp_path / "k2")
    log = ReceiptLog(tmp_path / "r2.jsonl", persist=False)
    allowing = Shield(
        signer=lambda: signer,
        receipts=lambda: log,
        authorize=lambda request: Authorization(verdict="allow", reason="ok", authorizer="test"),
    )
    assert decide(allowing, call("search_messages", {}), session=session).verdict == "allow"


def test_a_decision_that_cannot_be_receipted_or_recorded_is_refused(tmp_path) -> None:
    def no_key():
        raise RuntimeError("the key is not reachable")

    log = ReceiptLog(tmp_path / "r.jsonl", persist=False)
    unsigned = Shield(signer=no_key, receipts=lambda: log)
    refused = decide(unsigned, call("search_messages", {}))
    assert refused.verdict == "deny" and "the key is not reachable" in refused.reason and refused.receipt is None
    assert refused.record["receipt"] is None

    signer = LocalSigner(tmp_path / "key")

    def full_disk(row):
        raise OSError("no space left")

    unrecorded = Shield(signer=lambda: signer, receipts=lambda: log, audit=full_disk)
    lost = decide(unrecorded, call("search_messages", {}))
    assert lost.verdict == "deny" and "could not be recorded" in lost.reason and "no space left" in lost.reason
    assert lost.arguments == {} and not lost.goes_on
    assert decide(unrecorded).approval is None


def test_every_decision_is_on_one_verifiable_chain(tmp_path) -> None:
    signer = LocalSigner(tmp_path / "key")
    log = ReceiptLog(tmp_path / "receipts.jsonl", persist=False)
    shield = Shield(signer=lambda: signer, receipts=lambda: log)
    made = [
        decide(shield, call("search_messages", {})),
        decide(shield),
        decide(shield, call("label_message", {"add_label_ids": ["TRASH"]})),
        decide(shield, session=replace(SESSION, documents=None)),
        decide(shield, principal=VISITOR),
    ]
    assert all(d.receipt is not None for d in made)
    assert [row["id"] for row in log.rows()] == [d.receipt["id"] for d in made]
    assert verify(log.rows(), {signer.key_id: signer.public_key()}).ok


def test_the_shield_holds_a_bounded_number_of_sessions(shield) -> None:
    shield.mediators._most = 3
    for n in range(6):
        decide(shield, call("search_messages", {}), session=replace(SESSION, uid=f"agent-1:s-{n}"))
    assert len(shield.mediators._held) == 3


# -- approvals ------------------------------------------------------------------


async def test_approving_covers_the_tool_for_the_conversation_and_nothing_else(shield) -> None:
    asked = decide(shield)
    settled = await shield.settle(asked, Answer(approved=True, by=ANA))
    assert settled.verdict == "allow" and settled.by == "person"
    assert settled.reason == "ana approved `mail.send_message`, for the rest of this conversation."
    assert settled.receipt["parent"] == asked.receipt["id"] and settled.record["settles"] == asked.record["id"]
    assert settled.record["approval"]["answered_by"]["uid"] == "ana"
    # The same tool, other arguments, same conversation: done, and the record names the standing approval.
    again = decide(shield, call(arguments={"to": "cy@example.com", "body": "another"}))
    assert again.verdict == "allow" and again.by == "standing_approval"
    assert "approved for this conversation by ana" in again.reason
    standing = shield.approvals.standing_of("agent-1:s-1")
    assert [s.id for s in standing] == [again.record["standing_approval"]]
    for other in (
        {"session": replace(SESSION, uid="agent-1:s-2")},
        {"agent": replace(AGENT, uid="agent-2")},
        {"principal": BO, "run_as": "bo"},
        {"principal": MEMBER, "run_as": "acme"},
        {"call": call(server="chat")},
        {"call": call(definition=definition_hash({"name": "send_message", "description": "changed"}))},
        {"call": call("manage_filter", {"action": "create"})},
        {"call": call(arguments={"forward_message_id": "m", "from": "ana@example.com", "to": "x@elsewhere.org"})},
    ):
        decision = decide(shield, **other)
        assert decision.verdict in ("ask", "deny") and decision.by != "standing_approval", other
    # Revoked, it asks again.
    shield.approvals.revoke(standing[0].id, ANA)
    assert decide(shield).verdict == "ask"


async def test_a_standing_approval_does_not_outlive_a_session_rule_or_a_must_ask_switch(shield) -> None:
    await shield.settle(decide(shield), Answer(approved=True, by=ANA))
    assert decide(shield).verdict == "allow"
    rules = (Rule(name="hands off", decision="deny", classes=["send"]),)
    assert decide(shield, session=replace(SESSION, rules=rules)).verdict == "deny"
    switches = ConversationSwitches()
    offered = Offered(servers={"mail": frozenset({"send_message"})})
    switches.switch({"kind": "tool_approval", "server": "mail", "tool": "send_message", "approved": False}, offered)
    doer = replace(AGENT, spec=spec(rules=[rule(["send"], "do_it")]))
    assert decide(shield, agent=doer, session=replace(SESSION, switches=switches)).verdict == "ask"
    shield.end_session("agent-1", "agent-1:s-1")
    assert decide(shield).verdict == "ask"


async def test_an_approval_for_one_call_passes_that_call_once(shield) -> None:
    long = {"to": "bo@example.com", "body": "x" * 600}
    asked = decide(shield, call(arguments=long, approval_scope="call"))
    settled = await shield.settle(asked, Answer(approved=True, by=ANA))
    assert settled.verdict == "allow" and settled.arguments == long
    # Used: the same call asks again, and so does one that differs past its five hundredth character.
    assert decide(shield, call(arguments=long, approval_scope="call")).verdict == "ask"
    assert decide(shield, call(arguments={**long, "body": "x" * 599 + "y"}, approval_scope="call")).verdict == "ask"
    assert shield.approvals.standing_of("agent-1:s-1") == []
    # The approval settled once cannot let a second call through.
    replayed = await shield.settle(asked, Answer(approved=True, by=ANA))
    assert replayed.verdict == "deny" and "already used" in replayed.reason


@pytest.mark.parametrize(
    "caller", [BO, AGENT_TOKEN, MINTED_FOR_AGENT, OWNER, VISITOR], ids=["other", "agent", "minted", "owner", "visitor"]
)
async def test_the_asker_cannot_answer_nor_anybody_it_does_not_wait_on(shield, caller) -> None:
    asked = decide(shield)
    with pytest.raises(AnswerRefused):
        await shield.settle(asked, Answer(approved=True, by=caller))
    assert shield.approvals.standing_of("agent-1:s-1") == []
    assert decide(shield).verdict == "ask"
    # The approval still waits, and the person it waits on answers it.
    assert (await shield.settle(asked, Answer(approved=True, by=ANA))).verdict == "allow"


async def test_a_refusal_and_no_answer_are_denied(shield) -> None:
    refused = await shield.settle(decide(shield), Answer(approved=False, by=ANA, note="not now"))
    assert refused.verdict == "deny" and refused.by == "person" and refused.receipt["decision"] == "DENY"
    assert decide(shield).verdict == "ask"
    unanswered = await shield.settle(decide(shield, call(arguments={"to": "x@example.com"})), None)
    assert unanswered.verdict == "deny" and "nobody answered in time" in unanswered.reason
    with pytest.raises(ShieldError, match="only a decision that waits"):
        await shield.settle(unanswered, Answer(approved=True, by=ANA))


async def test_an_answer_after_its_time_is_denied(tmp_path) -> None:
    signer = LocalSigner(tmp_path / "key")
    log = ReceiptLog(tmp_path / "r.jsonl", persist=False)
    moment = [datetime(2030, 1, 1, tzinfo=timezone.utc)]
    shield = Shield(signer=lambda: signer, receipts=lambda: log, clock=lambda: moment[0])
    asked = decide(shield)
    moment[0] += timedelta(seconds=301)
    late = await shield.settle(asked, Answer(approved=True, by=ANA))
    assert late.verdict == "deny" and "ApprovalExpired" in late.reason
    assert shield.approvals.standing_of("agent-1:s-1", now=moment[0]) == []
    # A standing approval ends with its time.
    fresh = decide(shield)
    await shield.settle(fresh, Answer(approved=True, by=ANA))
    assert decide(shield).by == "standing_approval"
    moment[0] += timedelta(hours=8)
    assert decide(shield).verdict == "ask"


async def test_a_store_that_fails_refuses(shield) -> None:
    asked = decide(shield)

    class Broken(MemoryApprovals):
        def decide(self, *args, **kwargs):
            raise ConnectionError("the store is away")

        def standing(self, *args, **kwargs):
            raise ConnectionError("the store is away")

    shield.approvals = Broken()
    settled = await shield.settle(asked, Answer(approved=True, by=ANA))
    assert settled.verdict == "deny" and "the store is away" in settled.reason and settled.record["failed"] is True
    # Looking up a standing approval failed: the call is refused, not asked and not done.
    assert decide(shield).verdict == "deny"


# -- the host -------------------------------------------------------------------


class _Host:
    def __init__(self, principal: Principal = ANA) -> None:
        self.who = principal
        self.told: list[Decision] = []

    def principal(self) -> Principal:
        return self.who

    def run_as(self) -> str:
        return "ana"

    def agent(self) -> AgentSnapshot:
        return AGENT

    def session(self) -> SessionSnapshot:
        return SESSION

    def classes_of(self, server, tool):
        return None

    def definition_of(self, server, tool) -> str:
        return DEFINITION

    def notify(self, decision: Decision) -> None:
        self.told.append(decision)

    def record(self, row) -> None:
        pass


class _Approver:
    def __init__(self, answer: Answer | None | Exception) -> None:
        self.answer = answer
        self.asked: list = []

    async def ask(self, request):
        self.asked.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_the_protocols_are_what_a_host_implements() -> None:
    assert isinstance(_Host(), Host) and isinstance(_Approver(None), Approver)
    assert isinstance(MemoryApprovals(), ApprovalStore)


async def test_the_gate_decides_asks_and_refuses(shield) -> None:
    host = _Host()
    approver = _Approver(Answer(approved=True, by=ANA))
    gate = shield.gate(host, approver)
    assert isinstance(gate, ToolGate)
    assert await gate.before_tool_call("mail", "search_messages", {"q": "x"}, None) == {"q": "x"}
    assert approver.asked == [] and host.told[-1].record["origin"] == "code"
    assert await gate.before_tool_call("mail", "send_message", {"to": "bo@example.com"}, None) == {
        "to": "bo@example.com"
    }
    assert len(approver.asked) == 1 and approver.asked[0].scope == "tool"
    # Approved for the conversation: the next call asks nobody.
    await gate.before_tool_call("mail", "send_message", {"to": "cy@example.com"}, None)
    assert len(approver.asked) == 1
    with pytest.raises(CallRefused, match="Delete anything") as refused:
        await gate.before_tool_call("mail", "label_message", {"add_label_ids": ["TRASH"]}, None)
    assert refused.value.decision.verdict == "deny"
    with pytest.raises(ShieldError):
        shield.gate(host, approver, origin="nowhere")


@pytest.mark.parametrize(
    "answer",
    [
        None,
        Answer(approved=False, by=ANA),
        Answer(approved=True, by=AGENT_TOKEN),
        Answer(approved=True, by=BO),
        RuntimeError("the page is closed"),
    ],
    ids=["no answer", "rejected", "the agent answers itself", "somebody else", "the approver fails"],
)
async def test_the_gate_refuses_what_is_not_approved_by_who_may(shield, answer) -> None:
    gate = shield.gate(_Host(), _Approver(answer))
    with pytest.raises(CallRefused) as refused:
        await gate.before_tool_call("mail", "send_message", {"to": "bo@example.com"}, None)
    assert refused.value.decision.verdict == "deny"
    assert shield.approvals.standing_of("agent-1:s-1") == []


async def test_a_host_that_fails_refuses(shield) -> None:
    class Away(_Host):
        def session(self):
            raise RuntimeError("the session is gone")

    with pytest.raises(CallRefused, match="could not decide"):
        await shield.gate(Away(), _Approver(None)).before_tool_call("mail", "search_messages", {}, None)

    class Mute(_Host):
        def notify(self, decision):
            raise RuntimeError("nobody listens")

    assert await shield.gate(Mute(), _Approver(None)).before_tool_call("mail", "search_messages", {}, None) == {}


def test_a_binding_is_the_one_the_model_computes(shield) -> None:
    asked = decide(shield, call(approval_scope="call"))
    assert asked.approval.binding == binding_of(
        "call",
        asker=ANA,
        run_as="ana",
        agent="agent-1",
        session="agent-1:s-1",
        tool=asked.approval.tool,
        arguments={"to": "bo@example.com"},
    )


# -- in memory, and fast --------------------------------------------------------


async def test_a_decision_opens_no_socket_and_reads_no_file(shield, monkeypatch) -> None:
    import builtins
    import socket

    def refused(*args, **kwargs):
        raise AssertionError("a decision reached outside the process")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(socket, "create_connection", refused)
    decide(shield, call("search_messages", {}))  # the session's mediator is made at its first call
    monkeypatch.setattr(builtins, "open", refused)
    assert decide(shield, call("search_messages", {})).verdict == "allow"
    assert decide(shield, call("label_message", {"add_label_ids": ["TRASH"]})).verdict == "deny"
    asked = decide(shield)
    assert asked.verdict == "ask"
    assert (await shield.settle(asked, Answer(approved=True, by=ANA))).verdict == "allow"
    assert decide(shield).by == "standing_approval"


def test_a_decision_costs_a_fraction_of_a_millisecond_whatever_the_sessions_length(shield) -> None:
    import time

    read = call("search_messages", {"q": "invoice"})
    for _ in range(50):
        decide(shield, read)
    started = time.perf_counter()
    for _ in range(300):
        decide(shield, read)
    each = (time.perf_counter() - started) / 300
    # About a quarter of a millisecond on a laptop; the bound is loose so that a slow machine passes.
    assert each < 0.005, f"{each * 1e6:.0f} µs per decision"
    # And the cost does not grow with the session: the 350 calls above are in one.
    assert shield.mediators._held[("agent-1", "agent-1:s-1")].context.summary()["actions"] == 350
