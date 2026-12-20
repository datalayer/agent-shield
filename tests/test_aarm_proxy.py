# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM behind the proxy: a coding agent's actions are receipted, a step-up times out, a deferral waits.

The agent is the fixture a harness's adapter stands for: it says its tool
calls and asks permission as Claude Code, Codex and OpenCode do over ACP.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from acp import RequestError, text_block
from acp.schema import AllowedOutcome, RequestPermissionResponse

from agent_shield.aarm import FileDeferrals, LocalSigner, ReceiptLog
from agent_shield.acp import StdioACPChannel
from agent_shield.audit import AuditLog
from agent_shield.policy import default_policy
from agent_shield.policy.dogwood_trace import parse_trace, trace_of_audit

FAKE = str(Path(__file__).parent / "fixtures" / "fake_agent.py")


class Client:
    def __init__(self, *, answers: bool = True) -> None:
        self.said: list[str] = []
        self.asked: list[str] = []
        self.answers = answers

    async def session_update(self, session_id, update, **kw):
        if update.session_update == "agent_message_chunk":
            self.said.append(update.content.text)

    async def request_permission(self, options, session_id, tool_call, **kw):
        self.asked.append(tool_call.title)
        if not self.answers:
            await asyncio.sleep(3600)
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=options[0].option_id))

    async def read_text_file(self, path, session_id, **kw):
        raise AssertionError("the Shield answers files itself")


def _launch(tmp_path: Path, client: Client, document: dict):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "README.md").write_text("hello\n")
    policy = tmp_path / "agent-shield.yaml"
    policy.write_text(json.dumps(document))
    args = ["-m", "agent_shield.cli", "run", "--workspace", str(workspace), "--policy", str(policy)]
    args += ["--audit", str(tmp_path / "audit.jsonl"), "--", sys.executable, FAKE]
    return workspace, StdioACPChannel.launch(client, sys.executable, *args, cwd=workspace)


def _document(**aarm) -> dict:
    document = json.loads(default_policy().model_dump_json(by_alias=True, exclude_none=True))
    if aarm:
        document["aarm"] = aarm
    return document


def _receipts(tmp_path: Path) -> list[dict]:
    return ReceiptLog(tmp_path / "receipts.jsonl").rows()


def _verified(tmp_path: Path) -> bool:
    signer = LocalSigner(tmp_path / "keys" / "agent.ed25519")
    return ReceiptLog(tmp_path / "receipts.jsonl").verify({signer.key_id: signer.public_key()}).ok


async def test_every_decision_of_a_turn_is_a_signed_receipt_bound_to_the_agent(tmp_path: Path):
    client = Client()
    workspace, launching = _launch(tmp_path, client, _document())
    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        assert (await channel.prompt(session.session_id, [text_block("edit")])).stop_reason == "end_turn"
    rows = _receipts(tmp_path)
    assert rows and {row["decision"] for row in rows} == {"ALLOW"}
    assert all(row["session"] == session.session_id and row["agent"]["role"] == "coding-agent" for row in rows)
    assert all(row["agent"]["key_id"] == row["sig"]["key_id"] for row in rows)
    assert _verified(tmp_path)
    assert (workspace / "hello.txt").read_text() == "hello, shield\n"


async def test_a_step_up_nobody_answers_in_time_is_denied(tmp_path: Path):
    document = _document(timeouts={"step_up_seconds": 1})
    document["rules"] = [{"name": "ask for every write", "decision": "ask", "classes": ["write"]}, *document["rules"]]
    client = Client(answers=False)
    workspace, launching = _launch(tmp_path, client, document)
    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        await asyncio.wait_for(channel.prompt(session.session_id, [text_block("edit")]), timeout=30)
    assert client.asked == ["Edit hello.txt"]
    assert not (workspace / "hello.txt").exists()
    said = [(row["decision"], (row.get("resolution") or {}).get("method")) for row in _receipts(tmp_path)]
    assert ("STEP_UP", None) in said and ("DENY", "timeout") in said
    assert _verified(tmp_path)


async def test_a_deferred_action_waits_for_a_resolver_outside_the_session(tmp_path: Path):
    document = _document(
        context=[{"name": "writes after a read", "decision": "defer", "after": ["did:read"], "classes": ["write"]}],
        resolvers=["security"],
    )
    client = Client()
    workspace, launching = _launch(tmp_path, client, document)
    store = FileDeferrals(tmp_path / "deferrals")

    refused: list[str] = []

    async def resolve() -> None:
        # The permission the agent asks and the write the Shield then answers are two actions: each waits.
        while True:
            for pending in store.pending():
                try:
                    store.resolve(pending["id"], "allow", by="somebody", method="cli")
                except ValueError as error:
                    refused.append(str(error))
                store.resolve(pending["id"], "allow", by="security", method="cli")
            await asyncio.sleep(0.05)

    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        await channel.prompt(session.session_id, [text_block("read")])
        resolver = asyncio.create_task(resolve())
        try:
            await asyncio.wait_for(channel.prompt(session.session_id, [text_block("edit")]), timeout=60)
        finally:
            resolver.cancel()
    assert refused and "may not resolve" in refused[0]
    assert client.asked == [], "a deferral is a resolver's, not the person's in the session"
    assert any("waits for a resolver" in text for text in client.said)
    assert (workspace / "hello.txt").read_text() == "hello, shield\n"
    rows = _receipts(tmp_path)
    deferred = next(row for row in rows if row["decision"] == "DEFER")
    final = next(row for row in rows if row.get("parent") == deferred["id"])
    assert final["decision"] == "ALLOW" and final["resolution"]["by"] == "security"
    assert final["requester"] == deferred["requester"] and final["agent"] == deferred["agent"]
    assert _verified(tmp_path)


async def test_a_deferred_action_its_resolver_denies_is_an_error_in_the_audits_trace(tmp_path: Path):
    document = _document(
        context=[{"name": "writes after a read", "decision": "defer", "after": ["did:read"], "classes": ["write"]}],
        resolvers=["security"],
    )
    workspace, launching = _launch(tmp_path, Client(), document)
    store = FileDeferrals(tmp_path / "deferrals")

    async def resolve() -> None:
        while True:
            for pending in store.pending():
                store.resolve(pending["id"], "deny", by="security", method="cli")
            await asyncio.sleep(0.05)

    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        await channel.prompt(session.session_id, [text_block("read")])
        resolver = asyncio.create_task(resolve())
        try:
            await asyncio.wait_for(channel.prompt(session.session_id, [text_block("edit")]), timeout=60)
        finally:
            resolver.cancel()
    assert not (workspace / "hello.txt").exists()
    traced = trace_of_audit(AuditLog(tmp_path / "audit.jsonl").rows())
    assert traced.unnamed == 0
    writes = [e.kind for e in parse_trace(traced.text) if "edit" in e.action or "write" in e.action]
    assert writes and set(writes) == {"error"}, traced.text


async def test_a_mode_that_stops_asking_is_decided_before_the_harness_is_told(tmp_path: Path):
    document = _document()
    document["rules"] = [{"name": "no bypass", "decision": "deny", "kinds": ["switch_mode"]}, *document["rules"]]
    client = Client()
    workspace, launching = _launch(tmp_path, client, document)
    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        with pytest.raises(RequestError):
            await channel.set_mode(session.session_id, "bypassPermissions")
        await channel.set_mode(session.session_id, "plan")
    rows = _receipts(tmp_path)
    assert [row["decision"] for row in rows] == ["DENY"] and rows[0]["action"]["kind"] == "switch_mode"


async def test_a_rule_that_allows_every_command_does_not_let_the_agent_stop_asking(tmp_path: Path):
    document = _document()
    document["rules"] = [{"name": "run anything", "decision": "allow", "classes": ["execute"]}, *document["rules"]]
    client = Client()
    workspace, launching = _launch(tmp_path, client, document)
    async with launching as channel:
        await channel.initialize()
        session = await channel.new_session(workspace)
        await channel.set_mode(session.session_id, "acceptEdits")
    assert len(client.asked) == 1 and "stops asking" in client.asked[0]
    assert [row["decision"] for row in _receipts(tmp_path)] == ["STEP_UP", "ALLOW"]
