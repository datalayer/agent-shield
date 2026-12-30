# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM in the Shield: the five decisions, the context, the receipts, the conformance tests."""

from __future__ import annotations

import copy
import json

import pytest
from typer.testing import CliRunner

from agent_shield.aarm import (
    ALLOW,
    DEFER,
    DENY,
    MODIFY,
    STEP_UP,
    AgentIdentity,
    ExecutionRefused,
    FileDeferrals,
    LocalSigner,
    Mediator,
    ReceiptLog,
    canonical,
    labels_of,
    selftest,
    verify,
)
from agent_shield.aarm.receipts import ReceiptError
from agent_shield.cli import app
from agent_shield.policy import Context, Policy, check_tightens, parse_policy
from agent_shield.policy.model import Action

CONTEXT = Context(workspace="/w", session_id="s")


def action(kind: str, action_class: str, title: str, **fields):
    return Action.model_validate({"kind": kind, "class": action_class, "title": title, **fields})


def mediator(tmp_path, **fields) -> Mediator:
    return Mediator(
        signer=LocalSigner(tmp_path / "key"),
        agent=AgentIdentity(id="agent-1", role="assistant", privileges=("read",)),
        receipts=ReceiptLog(tmp_path / "receipts.jsonl"),
        session_id="s",
        deferrals=FileDeferrals(tmp_path / "deferrals"),
        **fields,
    )


def policy(**aarm) -> Policy:
    return Policy.model_validate(
        {
            "scope": "organization",
            "rules": [
                {"name": "deletes", "decision": "deny", "classes": ["delete"]},
                {"name": "writes", "decision": "ask", "classes": ["write"]},
                {"name": "rest", "decision": "allow", "classes": ["read", "send", "execute", "buy"]},
            ],
            "aarm": aarm or None,
        }
    )


def test_every_conformance_test_of_aarm_passes() -> None:
    result = selftest.run()
    assert [row for row in result["rows"] if row["status"] != "pass"] == []
    assert result["tests"] == 21 and result["level"] == "AARM Extended"
    assert [record["id"] for record in selftest.records(result)] == [f"R{n}" for n in range(1, 10)]
    assert {record["status"] for record in selftest.records(result)} == {"pass"}


def test_a_document_without_the_section_decides_as_the_rules_do(tmp_path) -> None:
    m = mediator(tmp_path)
    plain = [policy()]
    assert m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, plain).decision == ALLOW
    assert m.evaluate(action("edit", "write", "Write a", path="a", inside=True), CONTEXT, plain).decision == STEP_UP
    assert m.evaluate(action("delete", "delete", "Delete a", path="a", inside=True), CONTEXT, plain).decision == DENY
    assert m.evaluate(action("think", "read", "Unnamed"), CONTEXT, []).decision == STEP_UP


def test_a_looser_document_tightens_and_never_lifts(tmp_path) -> None:
    organization = policy()
    team = Policy.model_validate(
        {
            "scope": "team",
            "aarm": {
                "context": [
                    {"name": "lift", "decision": "allow", "after": ["did:read"], "classes": ["delete", "write"]},
                    {"name": "hold", "decision": "deny", "after": ["did:read"], "classes": ["send"]},
                ]
            },
        }
    )
    m = mediator(tmp_path)
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [organization, team])
    assert (
        m.evaluate(
            action("delete", "delete", "Delete a", path="a", inside=True), CONTEXT, [team, organization]
        ).decision
        == DENY
    )
    assert (
        m.evaluate(action("edit", "write", "Write a", path="a", inside=True), CONTEXT, [team, organization]).decision
        == STEP_UP
    )
    sent = m.evaluate(action("other", "send", "Send", tool="mail___send"), CONTEXT, [team, organization])
    assert sent.decision == DENY and sent.context_rule == "'hold'"


def test_a_modification_sets_and_removes_arguments(tmp_path) -> None:
    rules = policy(modify=[{"name": "dry", "tools": ["deploy___*"], "set": {"dry_run": True}, "remove": ["force"]}])
    m = mediator(tmp_path)
    out = m.evaluate(
        action("other", "execute", "Deploy", tool="deploy___apply", input={"env": "prod", "force": True}),
        CONTEXT,
        [rules],
    )
    assert out.decision == MODIFY and out.action.input == {"env": "prod", "dry_run": True}
    assert out.receipt["action"]["modified_digest"] != out.receipt["action"]["digest"]
    with pytest.raises(ExecutionRefused):
        m.check_execution(out, out.original)
    m.check_execution(out, out.action)
    untouched = m.evaluate(action("other", "execute", "Other", tool="other___x", input={"a": 1}), CONTEXT, [rules])
    assert untouched.decision == ALLOW


def test_labels_come_from_the_action_and_from_a_tools_annotations() -> None:
    assert "sensitive" in labels_of(action("read", "read", "Read", path="config/.env", inside=True))
    assert "outside" in labels_of(action("read", "read", "Read", path="/etc/hosts", inside=False))
    found = labels_of(
        action("other", "write", "Drop", tool="db___drop"), {"destructiveHint": True, "openWorldHint": True}
    )
    assert {"destructive", "open_world", "external", "tool:db___drop", "did:write"} <= found


def test_a_result_holding_a_credential_labels_the_session(tmp_path) -> None:
    rules = policy(context=[{"name": "no send", "decision": "deny", "after": ["sensitive"], "classes": ["send"]}])
    m = mediator(tmp_path)
    out = m.evaluate(action("execute", "execute", "Env", command="env"), CONTEXT, [rules])
    m.completed(out, "AWS_SECRET_ACCESS_KEY=abcdEFGH1234abcdEFGH1234")
    assert m.evaluate(action("other", "send", "Send", tool="mail___send"), CONTEXT, [rules]).decision == DENY


def test_a_step_up_approved_goes_on_and_a_deferral_is_resolved_from_outside(tmp_path) -> None:
    rules = policy(
        context=[{"name": "hold", "decision": "defer", "after": ["did:read"], "classes": ["buy"]}], resolvers=["owner"]
    )
    m = mediator(tmp_path)
    write = action("edit", "write", "Write a", path="a", inside=True)
    asked = m.evaluate(write, CONTEXT, [rules])
    approved = m.step_up_resolved(asked, True, by="eric", context=CONTEXT, policies=[rules])
    assert approved.decision == ALLOW and approved.parent == asked.id
    m.check_execution(approved, write)
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [rules])
    deferred = m.evaluate(action("other", "buy", "Buy", tool="shop___buy"), CONTEXT, [rules])
    assert deferred.decision == DEFER
    store = FileDeferrals(tmp_path / "deferrals")
    with pytest.raises(ValueError):
        store.resolve(deferred.deferral["id"], "allow", by="somebody", method="cli")
    resolved = store.resolve(deferred.deferral["id"], "allow", by="owner", method="cli")
    final = m.deferral_resolved(deferred, resolved, context=CONTEXT, policies=[rules])
    assert final.decision == ALLOW and final.receipt["resolution"]["by"] == "owner"
    log = ReceiptLog(tmp_path / "receipts.jsonl")
    signer = LocalSigner(tmp_path / "key")
    assert log.verify({signer.key_id: signer.public_key()}).ok


def test_a_log_continues_its_chain_across_processes_and_detects_a_change(tmp_path) -> None:
    rules = [policy()]
    read = action("read", "read", "Read a", path="a", inside=True)
    mediator(tmp_path).evaluate(read, CONTEXT, rules)
    mediator(tmp_path).evaluate(read, CONTEXT, rules)
    signer = LocalSigner(tmp_path / "key")
    rows = ReceiptLog(tmp_path / "receipts.jsonl").rows()
    assert [row["seq"] for row in rows] == [1, 2] and rows[1]["prev"] == rows[0]["hash"]
    keys = {signer.key_id: signer.public_key()}
    assert verify(rows, keys).ok
    changed = copy.deepcopy(rows)
    changed[1]["decision"] = "DENY"
    assert not verify(changed, keys).ok
    assert not verify(rows, {}).ok
    assert (tmp_path / "key").stat().st_mode & 0o777 == 0o600


def test_a_receipt_carries_no_argument_and_no_float() -> None:
    with pytest.raises(ReceiptError):
        canonical({"drift": 0.5})
    assert canonical({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_the_section_is_validated_as_it_is_read() -> None:
    with pytest.raises(ValueError):
        policy(modify=[{"name": "nothing"}])
    with pytest.raises(ValueError):
        policy(intent={"drift": {"soft": 0.9, "hard": 0.5}})
    with pytest.raises(ValueError):
        policy(context=[{"name": "x", "decision": "allow", "after": []}])
    document = {"scope": "session", "aarm": {"timeouts": {"step_up_seconds": 30}}}
    assert parse_policy(document, "a test").aarm.timeouts.step_up_seconds == 30
    # A team's section cannot widen the organization's document: its context rules only tighten.
    check_tightens(Policy.model_validate({"scope": "team", "aarm": {"resolvers": ["lead"]}}), [policy()])


def test_the_command_runs_the_tests_and_verifies_a_log(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AGENT_SHIELD_HOME", str(tmp_path))
    runner = CliRunner()
    ran = runner.invoke(app, ["aarm", "selftest", "--records"])
    assert ran.exit_code == 0 and len(json.loads(ran.stdout)) == 9
    m = Mediator(signer=LocalSigner(), agent=AgentIdentity(id="a"), session_id="s")
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [policy()])
    assert runner.invoke(app, ["aarm", "verify"]).exit_code == 1
    assert runner.invoke(app, ["aarm", "key", "--publish"]).exit_code == 0
    verified = runner.invoke(app, ["aarm", "verify"])
    assert verified.exit_code == 0 and "1 receipts verify" in verified.stdout
    assert "1 ALLOW" in runner.invoke(app, ["aarm", "status"]).stdout
    assert "Nothing is suspended" in runner.invoke(app, ["aarm", "deferrals"]).stdout


def test_two_logs_on_one_file_keep_one_chain(tmp_path):
    """Two processes of one machine append to the same file: each seals onto the file's last line."""
    from agent_shield.aarm.receipts import LocalSigner, ReceiptLog

    signer = LocalSigner(tmp_path / "keys" / "agent.ed25519")
    first = ReceiptLog(tmp_path / "receipts.jsonl")
    second = ReceiptLog(tmp_path / "receipts.jsonl")
    for n in range(3):
        first.append({"n": f"a{n}"}, signer)
        second.append({"n": f"b{n}"}, signer)
    found = first.verify({signer.key_id: signer.public_key()})
    assert found.ok and found.receipts == 6
    assert [row["seq"] for row in first.rows()] == [1, 2, 3, 4, 5, 6]
    assert first.rows(last=2) == first.rows()[-2:]


def test_the_log_s_end_is_read_whatever_character_a_block_starts_in(tmp_path):
    """The end of a long log is read in blocks: a block that starts inside a character still reads, and still chains."""
    from agent_shield.aarm.receipts import LocalSigner, ReceiptLog, _tail

    path = tmp_path / "receipts.jsonl"
    long = json.dumps({"says": "—" * 30000}, ensure_ascii=False)
    starts = set()
    # A 64 KiB block counted from the end starts on each of the three bytes of "—" in turn.
    for pad in range(3):
        last = json.dumps({"n": "last" + "y" * pad})
        path.write_text(long + "\n" + last + "\n", "utf-8")
        starts.add(path.read_bytes()[-65536])
        assert _tail(path, 1) == [last]
        assert _tail(path, 2) == [long, last]
    assert starts == set("—".encode())

    signer = LocalSigner(tmp_path / "keys" / "agent.ed25519")
    log = ReceiptLog(tmp_path / "long.jsonl")
    for n in range(40):
        log.append({"n": n, "says": "leave it to me — " + "—" * (2000 + n)}, signer)
    assert (tmp_path / "long.jsonl").stat().st_size > 65536
    assert log.verify({signer.key_id: signer.public_key()}).ok
    assert [row["seq"] for row in log.rows(last=3)] == [38, 39, 40]


def test_the_proxy_takes_an_audit_that_is_no_file(tmp_path, monkeypatch):
    """A host's record has no path: the receipts go to the Shield's home."""
    from agent_shield.acp.proxy import ShieldProxy

    monkeypatch.setenv("AGENT_SHIELD_HOME", str(tmp_path / "home"))

    class RecordAudit:
        def record(self, *args, **kwargs):
            return None

    proxy = ShieldProxy(["agent"], policies=[], audit=RecordAudit())
    assert proxy.receipts.path == tmp_path / "home" / "receipts.jsonl"


def test_a_receipt_counts_the_context_without_walking_it_again(tmp_path) -> None:
    m = mediator(tmp_path)
    for n in range(3):
        outcome = m.evaluate(action("read", "read", f"Read {n}", path="a", inside=True), CONTEXT, [policy()])
        m.completed(outcome, "text")
    assert m.context.summary()["entries"] == 6
    assert (m.context.summary()["actions"], m.context.summary()["results"]) == (3, 3)
    # A chain cut short is counted again from its start.
    del m.context.entries[2:]
    assert (m.context.summary()["actions"], m.context.summary()["results"]) == (1, 1)


def test_a_document_changed_in_place_is_hashed_again() -> None:
    from agent_shield.aarm.mediator import policy_digest
    from agent_shield.aarm.receipts import digest

    document = policy()
    first = policy_digest(document)
    assert first == policy_digest(policy()) == digest(document.model_dump(mode="json", exclude_none=True))
    document.rules[0].decision = "ask"
    assert policy_digest(document) != first
    assert policy_digest(document) == digest(document.model_dump(mode="json", exclude_none=True))
    # The digest of a value is that of its canonical form, floats written as text.
    assert digest({"b": 1.5, "a": [1, "é"]}) == digest({"a": [1, "é"], "b": 1.5})
