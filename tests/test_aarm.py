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
    assert "lost" not in m.context.summary()


def test_the_context_holds_so_many_entries_and_says_what_left(tmp_path) -> None:
    from agent_shield.aarm.context import ENTRIES_HELD, SessionContext

    assert SessionContext().limit == ENTRIES_HELD == 10_000
    m = mediator(tmp_path, context=SessionContext(limit=4))
    doc = policy(context=[{"name": "after a secret", "after": ["sensitive"], "decision": "deny"}])
    first = m.evaluate(action("read", "read", "Read the key", path=".env", inside=True), CONTEXT, [doc])
    assert first.decision != "DENY" and "sensitive" in m.context.labels
    hashes = [m.context.head]
    for n in range(5):
        m.context.note(action("read", "read", f"Read {n}", path="a", inside=True), "ALLOW", ())
        hashes.append(m.context.head)
    context = m.context
    # The oldest left, whole; the chain goes on from the last that left, and still verifies.
    assert len(context.entries) == 4 and context.lost == 2 and context.anchor == hashes[1]
    assert [entry.seq for entry in context.entries] == [3, 4, 5, 6] and context.entries[0].prev == hashes[1]
    assert context.verify() == []
    # What was counted stays counted, and a reader is told the context is not whole.
    summary = context.summary()
    assert (summary["entries"], summary["actions"], summary["results"], summary["lost"]) == (6, 6, 0, 2)
    view = context.view()
    assert view["lost"] == 2 and len(view["actions"]) == 4 and view["head"] == hashes[-1]
    # An entry changed afterwards is still found.
    entry = context.entries[1]
    context.entries[1] = type(entry)(**{**entry.__dict__, "decision": "DENY"})
    assert context.verify() == ["entry 4 was changed after it was noted"]
    context.entries[1] = entry
    # What the session carries does not leave with its entries: the rule after a secret still decides.
    sent = m.evaluate(action("fetch", "send", "Post it", url="https://x.example"), CONTEXT, [doc])
    assert sent.decision == "DENY"
    with pytest.raises(ValueError, match="at least two entries"):
        SessionContext(limit=1)


def test_the_drift_is_read_over_what_a_document_may_name(tmp_path) -> None:
    from agent_shield.aarm.context import DISTANCES_HELD, drift_of
    from agent_shield.policy.aarm import Drift, Intent

    assert Intent(drift=Drift(soft=0.9, hard=0.95), window=DISTANCES_HELD).window == 100
    with pytest.raises(ValueError):
        Intent(drift=Drift(soft=0.9, hard=0.95), window=DISTANCES_HELD + 1)
    m = mediator(tmp_path)
    m.state_intent("read the notes")
    doc = policy(intent={"drift": {"soft": 0.9, "hard": 0.95}, "window": 100})
    for n in range(DISTANCES_HELD + 50):
        m.evaluate(action("read", "read", f"read the notes {n}", path="notes", inside=True), CONTEXT, [doc])
    assert len(m.context.distances) == DISTANCES_HELD
    assert drift_of(m.context.distances, 100) == sum(m.context.distances) / 100
    assert drift_of(m.context.distances, 3) == sum(list(m.context.distances)[-3:]) / 3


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


# -- the canonical form, whatever the value is made of ------------------------------------------


def _values() -> dict:
    import datetime
    import enum
    from collections import OrderedDict
    from types import MappingProxyType

    class Name(str):
        pass

    class Ratio(float):
        pass

    class Level(enum.IntEnum):
        LOW = 1

    class Pair(tuple):
        pass

    return {
        "plain": {"b": [1, "two", None, True], "a": {"n": 3}},
        "float": {"x": 1.5, "y": [0.1, -0.0]},
        "float_subclass": {"x": Ratio(2.5)},
        "str_subclass": {"k": Name("v"), Name("key"): 1},
        "int_keys": {1: "a", 2: {3: "b"}},
        "ordered": OrderedDict([("z", 1), ("a", 2)]),
        "proxy": MappingProxyType({"a": [MappingProxyType({"b": 1})]}),
        "sets": {"s": {3, 1, 2}, "f": frozenset({"b", "a"})},
        "tuples": (1, (2, 3), Pair((4, 5))),
        "enum": {"level": Level.LOW},
        "other": {"when": datetime.date(2026, 1, 2), "b": b"bytes"},
        "unicode": {"é": "ü", "k": "\u2028"},
    }


#: What each value's digest is: a receipt written before reads the same after.
DIGESTS = {
    "plain": "54a20b92e2543d7b08afab4cae9c04d7f9cde759fa72827aa5972ad695eeea43",
    "float": "2db21a46a38a72c0facc3402d6e2a619fda281fd74f5296f21a59b40bcc0c61e",
    "float_subclass": "34fd8bcb6ef56407c140b5465bd804b7ef9e0c0c84d8bb12bdc66d5f25f63328",
    "str_subclass": "d463a359e39617efefe8dec9946280ceaf512a31d390b968015683b1eef46b15",
    "int_keys": "9f31eb4bf46bc950d81022eca2bcd4f85acbfac60c4980f495e39d195e870aa6",
    "ordered": "c2985c5ba6f7d2a55e768f92490ca09388e95bc4cccb9fdf11b15f4d42f93e73",
    "proxy": "c88ec79ca52654d581389421eac76a27c3993c5862182d9c6b92b22570dbcd52",
    "sets": "fd582651debc79879b9b76676d6025394f780d4561259a909bda696c892bb7ad",
    "tuples": "5584688de67fb37df4246e07032010efe7942bb348f16e1ffd7f3101ce6ec47a",
    "enum": "16a5197c426cd95602315f8e3673a9738175687f7f09d44ede8144b2a9be21f3",
    "other": "91843a8e49a864f464838452fc20ed3191732fc7fc1e36c9419d1ee96217fb7e",
    "unicode": "a4dffb048e31cdde7a06eac2183e33850acf3d268c47a3fc19fdf7351b7875e0",
}


def test_a_digest_is_the_same_whatever_the_value_is_made_of() -> None:
    from agent_shield.aarm.receipts import digest

    values = _values()
    assert set(values) == set(DIGESTS)
    for name, value in values.items():
        assert digest(value) == DIGESTS[name], name


def test_the_canonical_form_refuses_a_float_and_a_key_that_is_not_a_string_however_deep() -> None:
    from agent_shield.aarm.receipts import ReceiptError, canonical

    values = _values()
    assert canonical(values["plain"]) == b'{"a":{"n":3},"b":[1,"two",null,true]}'
    assert canonical(values["ordered"]) == b'{"a":2,"z":1}'
    for name in ("float", "float_subclass"):
        with pytest.raises(ReceiptError, match="no floating-point number"):
            canonical(values[name])
    with pytest.raises(ReceiptError, match="no floating-point number"):
        canonical({"a": [{"b": (1, 2.0)}]})
    with pytest.raises(ReceiptError, match="keys are strings"):
        canonical(values["int_keys"])
    with pytest.raises(ReceiptError, match="keys are strings"):
        canonical({"a": [{"b": {2: 1}}]})
    assert canonical(values["str_subclass"]) == b'{"k":"v","key":1}'


# -- appending to the file log: its end is read once, then known ---------------------------------


def test_a_log_reads_its_end_once_and_again_only_when_another_wrote(tmp_path, monkeypatch) -> None:
    from agent_shield.aarm import receipts as module

    read: list[int] = []
    real = module._tail

    def counted(path, count):
        read.append(count)
        return real(path, count)

    monkeypatch.setattr(module, "_tail", counted)
    signer = LocalSigner(tmp_path / "key")
    path = tmp_path / "receipts.jsonl"
    first, second = ReceiptLog(path), ReceiptLog(path)
    for number in range(5):
        first.append({"id": f"a{number}"}, signer)
    assert len(read) <= 1  # the end of the file is known after the first append
    second.append({"id": "b0"}, signer)  # another writer: it reads the end, once
    before = len(read)
    first.append({"id": "a5"}, signer)  # the file moved under the first: it reads the end again
    assert len(read) == before + 1
    first.append({"id": "a6"}, signer)
    assert len(read) == before + 1
    rows = ReceiptLog(path).rows()
    assert [row["id"] for row in rows] == ["a0", "a1", "a2", "a3", "a4", "b0", "a5", "a6"]
    assert [row["seq"] for row in rows] == list(range(1, 9))
    assert ReceiptLog(path).verify({signer.key_id: signer.public_key()}).ok


def test_a_log_started_again_under_a_writer_is_chained_from_its_new_end(tmp_path) -> None:
    signer = LocalSigner(tmp_path / "key")
    path = tmp_path / "receipts.jsonl"
    log = ReceiptLog(path)
    for number in range(3):
        log.append({"id": f"a{number}"}, signer)
    path.unlink()
    other = ReceiptLog(path)
    other.append({"id": "new0"}, signer)
    log.append({"id": "a3"}, signer)
    rows = ReceiptLog(path).rows()
    assert [(row["id"], row["seq"]) for row in rows] == [("new0", 1), ("a3", 2)]
    assert ReceiptLog(path).verify({signer.key_id: signer.public_key()}).ok
    # Emptied in place: the chain starts again at its beginning.
    path.write_text("")
    log.append({"id": "a4"}, signer)
    assert [(row["id"], row["seq"]) for row in ReceiptLog(path).rows()] == [("a4", 1)]
