# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM's seven components: the class of each action, results in the context, the exporters, the report."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from agent_shield.aarm import (
    CONTEXT_ALLOW,
    CONTEXT_DEFER,
    CONTEXT_DENY,
    FORBIDDEN,
    PERMITTED,
    AgentIdentity,
    FileDeferrals,
    LocalSigner,
    Mediator,
    ReceiptLog,
    selftest,
    verify,
)
from agent_shield.aarm import components as components_module
from agent_shield.aarm.export import (
    EXPORT_FILE,
    EXPORT_URL,
    SCHEMA,
    FileExporter,
    HttpExporter,
    configured_exporters,
    export_state,
)
from agent_shield.cli import app
from agent_shield.policy import Context, Policy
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


RULES = Policy.model_validate(
    {
        "scope": "organization",
        "rules": [
            {"name": "deletes", "decision": "deny", "classes": ["delete"]},
            {"name": "buys", "decision": "deny", "classes": ["buy"]},
            {"name": "the rest", "decision": "allow", "classes": ["read", "send", "execute", "write"]},
        ],
        "aarm": {
            "context": [
                {"name": "no send after a secret", "decision": "deny", "after": ["sensitive"], "classes": ["send"]},
                {"name": "buy once confirmed", "decision": "allow", "after": ["confirmed:order"], "classes": ["buy"]},
                {"name": "hold a", "decision": "allow", "after": ["did:execute"], "classes": ["write"]},
                {"name": "hold b", "decision": "deny", "after": ["did:execute"], "classes": ["write"]},
            ]
        },
    }
)


def test_every_receipt_says_how_the_policy_engine_classed_the_action(tmp_path) -> None:
    m = mediator(tmp_path)
    read = m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    assert read.classification == PERMITTED and read.receipt["classification"] == PERMITTED
    forbidden = m.evaluate(action("other", "delete", "Delete", tool="fs___rm"), CONTEXT, [RULES])
    assert forbidden.classification == FORBIDDEN
    # A refusal the static policy gives until the context confirms.
    assert m.evaluate(action("other", "buy", "Buy", tool="shop___buy"), CONTEXT, [RULES]).classification == FORBIDDEN
    m.carry("confirmed:order")
    assert (
        m.evaluate(action("other", "buy", "Buy", tool="shop___buy"), CONTEXT, [RULES]).classification == CONTEXT_ALLOW
    )
    secret = m.evaluate(action("read", "read", "Read .env", path=".env", inside=True), CONTEXT, [RULES])
    assert secret.goes_on
    sent = m.evaluate(action("other", "send", "Send", tool="mail___send"), CONTEXT, [RULES])
    assert sent.classification == CONTEXT_DENY and sent.receipt["classification"] == CONTEXT_DENY
    m.evaluate(action("execute", "execute", "List", command="ls"), CONTEXT, [RULES])
    held = m.evaluate(action("edit", "write", "Write a", path="a", inside=True), CONTEXT, [RULES])
    assert held.classification == CONTEXT_DEFER
    assert verify(m.receipts.rows(), {m.signer.key_id: m.signer.public_key()}).ok


def test_a_resolution_keeps_the_class_of_what_it_resolves(tmp_path) -> None:
    asks = Policy.model_validate(
        {"scope": "organization", "rules": [{"name": "writes", "decision": "ask", "classes": ["write"]}]}
    )
    m = mediator(tmp_path)
    asked = m.evaluate(action("edit", "write", "Write a", path="a", inside=True), CONTEXT, [asks])
    approved = m.step_up_resolved(asked, True, by="eric", context=CONTEXT, policies=[asks])
    assert approved.receipt["classification"] == asked.classification == PERMITTED


def test_what_an_action_gave_back_enters_the_contexts_chain(tmp_path) -> None:
    m = mediator(tmp_path)
    out = m.evaluate(action("execute", "execute", "Env", command="env"), CONTEXT, [RULES])
    m.completed(out, {"stdout": "AWS_SECRET_ACCESS_KEY=abcdEFGH1234abcdEFGH1234"})
    kinds = [entry.kind for entry in m.context.entries]
    assert kinds == ["action", "result"]
    result = m.context.entries[-1]
    assert result.output and "sensitive" in result.labels and result.prev == m.context.entries[0].hash
    # The output itself is not kept: its digest is.
    assert "AWS_SECRET" not in json.dumps(m.context.view())
    assert m.context.verify() == []
    assert m.context.summary()["results"] == 1
    # A result changed afterwards is found.
    object.__setattr__(result, "output", "0" * 64)
    assert m.context.verify()


def test_a_file_exporter_writes_one_event_per_receipt(tmp_path) -> None:
    exporter = FileExporter(tmp_path / "siem" / "aarm.jsonl")
    m = mediator(tmp_path, exporters=(exporter,))
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    m.evaluate(action("execute", "execute", "Print", command="echo hunter2-argument"), CONTEXT, [RULES])
    lines = [json.loads(line) for line in (tmp_path / "siem" / "aarm.jsonl").read_text().splitlines()]
    assert [line["decision"] for line in lines] == ["ALLOW", "ALLOW"]
    assert all(line["schema"] == SCHEMA and line["hash"] and line["classification"] for line in lines)
    assert exporter.counts.to_json()["delivered"] == 2


def test_an_http_exporter_posts_off_the_actions_path_and_counts_what_fails(tmp_path) -> None:
    posted: list[tuple[str, dict, dict]] = []

    def post(url, body, headers):
        posted.append((url, json.loads(body), dict(headers)))

    exporter = HttpExporter("https://siem.example/collector?index=aarm", token="t0ken", post=post)  # noqa: S106
    m = mediator(tmp_path, exporters=(exporter,))
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    exporter.flush()
    assert posted[0][1]["decision"] == "ALLOW" and posted[0][2]["Authorization"] == "Bearer t0ken"
    assert exporter.destination == "https://siem.example/collector"

    def broken(url, body, headers):
        raise OSError("refused")

    failing = HttpExporter("https://siem.example/collector", post=broken)
    m2 = mediator(tmp_path / "second", exporters=(failing,))
    out = m2.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    failing.flush()
    # The collector is down: the action went on and its receipt is kept.
    assert out.goes_on and len(m2.receipts.rows()) == 1
    assert failing.counts.to_json() == {"delivered": 0, "failed": 1, "last_error": "refused"}


def test_the_environment_names_the_exporters(tmp_path) -> None:
    assert configured_exporters({}) == ()
    made = configured_exporters({EXPORT_FILE: str(tmp_path / "e.jsonl"), EXPORT_URL: "https://c.example/in"})
    assert [exporter.kind for exporter in made] == ["file", "http"]
    # The same configuration gives the same exporters: their counts are one.
    assert configured_exporters({EXPORT_FILE: str(tmp_path / "e.jsonl"), EXPORT_URL: "https://c.example/in"}) is made
    state = export_state(made)
    assert [row["kind"] for row in state] == ["opentelemetry", "file", "http"]
    assert configured_exporters({}) == ()


def test_the_seven_components_claim_every_conformance_test() -> None:
    assert [component.id for component in components_module.COMPONENTS] == [
        "mediation",
        "context",
        "policy",
        "approval",
        "deferral",
        "receipts",
        "telemetry",
    ]
    assert components_module.untested() == []
    titles = {title for _, _, title, _, _ in selftest.TESTS}
    for component in components_module.COMPONENTS:
        assert set(component.tests) <= titles


def test_the_report_gives_each_component_its_tests_and_its_state(tmp_path) -> None:
    m = mediator(tmp_path)
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    m.evaluate(action("other", "delete", "Delete", tool="fs___rm"), CONTEXT, [RULES])
    m.evaluate(action("execute", "execute", "List", command="ls"), CONTEXT, [RULES])
    m.evaluate(action("edit", "write", "Write a", path="a", inside=True), CONTEXT, [RULES])
    rows = m.receipts.rows()
    state = components_module.state_of(rows, verified=True, exporters=[])
    assert state["mediation"]["actions"] == 4
    assert state["policy"]["decisions"] == {"ALLOW": 2, "DENY": 1, "DEFER": 1}
    assert state["policy"]["classifications"][CONTEXT_DEFER] == 1
    assert state["deferral"] == {
        "suspended": 1,
        "waiting": 1,
        "resolved": 0,
        "by_reason": {"conflicting context": 1},
    }
    assert state["receipts"]["receipts"] == 4 and state["receipts"]["key_id"] == m.signer.key_id
    report = components_module.report(selftest.run(), state)
    assert report["passed"] == 7 and report["level"] == "AARM Extended"
    assert all(row["status"] == "pass" and row["tests"] for row in report["components"])
    # Without the tests a component says so, never that it passes.
    assert {row["status"] for row in components_module.report(None, state)["components"]} == {"na"}


def test_the_cli_lists_the_components(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AGENT_SHIELD_HOME", str(tmp_path))
    result = CliRunner().invoke(app, ["aarm", "components", "--json"])
    assert result.exit_code == 0, result.output
    found = json.loads(result.output)
    assert [row["name"] for row in found["components"]][:2] == ["Action Mediation Layer", "Context Accumulator"]
    assert found["passed"] == 7
    said = CliRunner().invoke(app, ["aarm", "components", "--no-tests"])
    assert said.exit_code == 0 and "Telemetry Exporter" in said.output
