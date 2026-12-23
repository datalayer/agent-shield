# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""`agent-shield dogwood`: a set checked, lowered, replayed, traced, compared, used and assigned."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from agent_shield.cli import app
from agent_shield.policy import dump_policy, load_policies, parse_policy
from agent_shield.policy.dogwood import MAX_TEMPORAL_OPERATORS, MAX_TEMPORAL_POLICIES, MAX_WINDOW_SECONDS
from agent_shield.policy.dogwood_trace import parse_trace, trace_line, trace_of_audit
from agent_shield.policy.examples import ACCOUNTING_DOGWOOD, DRAFT_ACTION, POST_ACTION, POSTS_AN_HOUR, example
from agent_shield.saas.layers import checked
from tests.test_policies_cli import ORG, Iam, iam  # noqa: F401 - the fixture is used by name

pytest.importorskip("cedarpy")

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
LEO = 'Datalayer::User::"leo"'
BOOKS = 'Datalayer::Runtime::"books"'


def dogwood(*words: str, input: str | None = None):  # noqa: A002 - CliRunner's own name
    return runner.invoke(app, ["dogwood", *words], input=input)


@pytest.fixture
def set_file(tmp_path: Path) -> Path:
    path = tmp_path / "accounting.dw"
    path.write_text(ACCOUNTING_DOGWOOD, encoding="utf-8")
    return path


def _trace(tmp_path: Path) -> Path:
    """A post refused, a draft, its response, the post of that entry permitted, another entry's refused."""
    lines = [
        trace_line(0, "request", POST_ACTION, LEO, BOOKS, "r1", {"entryId": "e1"}),
        trace_line(10, "request", DRAFT_ACTION, LEO, BOOKS, "r2", {"invoice": "inv-7"}),
        trace_line(11, "response", DRAFT_ACTION, LEO, BOOKS, "r2", {"invoice": "inv-7"}, {"entryId": "e1"}),
        trace_line(20, "request", POST_ACTION, LEO, BOOKS, "r3", {"entryId": "e1"}),
        trace_line(30, "request", POST_ACTION, LEO, BOOKS, "r4", {"entryId": "e2"}),
    ]
    path = tmp_path / "trace.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# -- check, lower --------------------------------------------------------------------------


def test_check_says_the_counts_of_a_set_that_holds(set_file: Path):
    done = dogwood("check", str(set_file))
    assert done.exit_code == 0, done.output
    assert done.stdout.splitlines()[0] == "OK: 3 policies, 2 temporal, 2 temporal clauses, 3 temporal operators"
    assert "  an entry is posted only once drafted within the hour: 1 temporal operator, windows 1h" in done.stdout


def test_check_says_each_broken_quota_and_exits_2(tmp_path: Path):
    path = tmp_path / "wide.dw"
    path.write_text(
        'permit (principal, action == Datalayer::Action::"a___b", resource)\n'
        'when temporal { formerly within 2d Datalayer::Action::"a___c"::response{ eventResource: resource } };\n'
    )
    done = dogwood("check", str(path))
    assert done.exit_code == 2
    assert "problem: policy 0 looks back 2d, over the 24-hour window AgentCore allows" in done.stdout
    assert "REFUSED: 1 policies, 1 temporal, 1 temporal clauses, 1 temporal operators" in done.stdout.splitlines()


def test_check_reads_stdin_and_says_a_broken_set_in_json():
    done = dogwood("check", "-", "--format", "json", input="permit (principal, action, resource)")
    assert done.exit_code == 2
    report = json.loads(done.stdout)
    assert report["ok"] is False and report["problems"] == ["policy 0: a policy ends with ';'"]
    assert report["policies"] == 0
    assert dogwood("check", "-", input="permit (principal, action, resource);").exit_code == 0


def test_check_of_an_empty_set_is_a_problem():
    done = dogwood("check", "-", input="  \n")
    assert done.exit_code == 2 and "the policy set is empty" in done.stdout


def test_lower_prints_standard_cedar_with_the_slots(set_file: Path):
    done = dogwood("lower", str(set_file))
    assert done.exit_code == 0
    assert "when { context.dogwood.p1c0 };" in done.stdout and "when { context.dogwood.p2c0 };" in done.stdout
    assert "temporal" not in done.stdout and "formerly" not in done.stdout


# -- replay, compare -------------------------------------------------------------------------


def test_replay_prints_dogwoods_verdict_lines_for_allow_then_deny(set_file: Path, tmp_path: Path):
    done = dogwood("replay", str(set_file), "--trace", str(_trace(tmp_path)))
    assert done.exit_code == 0, done.output
    assert done.stdout.splitlines() == [
        "@0 (time point 0): DENY",
        "@10 (time point 1): ALLOW  [rules: 0]",
        "@20 (time point 2): ALLOW  [rules: 1]",
        "@30 (time point 3): DENY",
    ]


def test_replay_in_json_is_the_shape_the_conformance_script_reads(set_file: Path, tmp_path: Path):
    done = dogwood("replay", str(set_file), "--trace", str(_trace(tmp_path)), "--format", "json")
    verdicts = json.loads(done.stdout)["verdicts"]
    assert [(v["timestamp"], v["verdict"]) for v in verdicts] == [
        (0, "deny"),
        (10, "allow"),
        (20, "allow"),
        (30, "deny"),
    ]
    # Dogwood's own names: what `dogwood replay --format json` writes.
    assert verdicts[2] == {"index": 2, "timestamp": 20, "verdict": "allow", "determining_rules": [1], "errors": []}


def test_replay_holds_the_posts_an_hour(set_file: Path, tmp_path: Path):
    lines = [trace_line(0, "request", DRAFT_ACTION, LEO, BOOKS, "d")]
    lines.append(trace_line(1, "response", DRAFT_ACTION, LEO, BOOKS, "d", output={"entryId": "e1"}))
    lines += [
        trace_line(10 + n, "request", POST_ACTION, LEO, BOOKS, f"p{n}", {"entryId": "e1"})
        for n in range(POSTS_AN_HOUR + 1)
    ]
    path = tmp_path / "many.log"
    path.write_text("\n".join(lines) + "\n")
    said = dogwood("replay", str(set_file), "--trace", str(path)).stdout.splitlines()
    assert [line.split(": ")[1].split()[0] for line in said[1:]] == ["ALLOW"] * POSTS_AN_HOUR + ["DENY"]
    assert said[-1].endswith("DENY  [rules: 2]")


def test_replay_refuses_an_unreadable_trace_or_set_with_exit_2(set_file: Path, tmp_path: Path):
    bad = tmp_path / "bad.log"
    bad.write_text("@0 nothing\n")
    done = dogwood("replay", str(set_file), "--trace", str(bad))
    assert done.exit_code == 2 and "line 1:" in done.output
    back = tmp_path / "back.log"
    back.write_text(
        trace_line(5, "request", POST_ACTION, LEO, BOOKS, "a")
        + "\n"
        + trace_line(5, "request", POST_ACTION, LEO, BOOKS, "b")
        + "\n"
    )
    assert "timestamps increase" in dogwood("replay", str(set_file), "--trace", str(back)).output
    broken = tmp_path / "broken.dw"
    broken.write_text("forbid (principal, action, resource)")
    assert dogwood("replay", str(broken), "--trace", str(_trace(tmp_path))).exit_code == 2


def test_compare_without_dogwoods_cli_says_how_to_build_it(set_file: Path, tmp_path: Path):
    done = dogwood(
        "compare", str(set_file), "--trace", str(_trace(tmp_path)), "--dogwood-bin", str(tmp_path / "no-dogwood")
    )
    assert done.exit_code == 2 and "cargo build -p dogwood-cli" in done.output


def test_compare_runs_the_reference_and_says_each_disagreement(set_file: Path, tmp_path: Path):
    # A stand-in for Dogwood's CLI: it allows every request, as its JSON says.
    fake = tmp_path / "dogwood"
    fake.write_text(
        "#!/bin/sh\n"
        'echo \'{"verdicts": ['
        '{"index": 0, "timestamp": 0, "verdict": "allow", "determining_rules": [0], "errors": []}, '
        '{"index": 1, "timestamp": 10, "verdict": "allow", "determining_rules": [2, 0], "errors": []}, '
        '{"index": 2, "timestamp": 20, "verdict": "allow", "determining_rules": [1], "errors": []}, '
        '{"index": 3, "timestamp": 30, "verdict": "allow", "determining_rules": [0], "errors": ["no such field"]}]}\'\n'
    )
    fake.chmod(0o755)
    kept = tmp_path / "kept"
    done = dogwood(
        "compare", str(set_file), "--trace", str(_trace(tmp_path)), "--dogwood-bin", str(fake), "--keep", str(kept)
    )
    assert done.exit_code == 1
    # At @30 Cedar allowed with an error beside it: a deny for both.
    assert done.stdout.splitlines() == [
        "@0: Dogwood says ALLOW, the Shield says DENY",
        "@10: both say ALLOW, Dogwood by rules 0, 2, the Shield by rule 0",
    ]
    assert sorted(p.name for p in kept.iterdir()) == ["events.dwschema", "policy.dw", "schema.cedarschema", "trace.log"]
    schema = (kept / "schema.cedarschema").read_text()
    assert 'action "odoo___odoo_accounting_post_journal_entry" appliesTo' in schema
    assert "input: { entryId: String }" in schema and "entity User;" in schema and "entity Runtime;" in schema


# -- the audit as a trace -------------------------------------------------------------------


def _cedar(action: str) -> dict[str, str]:
    return {"principal": LEO, "action": action, "resource": BOOKS}


AUDIT = [
    {"ts": "2026-12-20T09:00:00.000+00:00", "event": "session", "session": "s1", "what": "new", "by": "shield"},
    {
        "ts": "2026-12-20T09:00:01.000+00:00",
        "event": "tool_call",
        "session": "s1",
        "tool_call_id": "c1",
        "class": "write",
        "decision": "deny",
        "cedar": _cedar(POST_ACTION),
        "by": "policy",
    },
    {
        "ts": "2026-12-20T09:00:10.000+00:00",
        "event": "tool_call",
        "session": "s1",
        "tool_call_id": "c2",
        "class": "write",
        "decision": "ask",
        "cedar": _cedar(DRAFT_ACTION),
        "by": "policy",
    },
    {
        "ts": "2026-12-20T09:00:10.200+00:00",
        "event": "permission",
        "session": "s1",
        "tool_call_id": "c2",
        "class": "write",
        "decision": "allow",
        "cedar": _cedar(DRAFT_ACTION),
        "by": "person",
    },
    {
        "ts": "2026-12-20T09:00:10.600+00:00",
        "event": "tool_call",
        "session": "s1",
        "tool_call_id": "c2",
        "status": "completed",
        "decision": "ask",
        "by": "agent",
    },
    {
        "ts": "2026-12-20T09:00:20.000+00:00",
        "event": "permission",
        "session": "s1",
        "tool_call_id": "c3",
        "class": "write",
        "decision": "deny",
        "cedar": _cedar(POST_ACTION),
        "by": "person",
    },
    {
        "ts": "2026-12-20T09:00:21.000+00:00",
        "event": "tool_call",
        "session": "s1",
        "tool_call_id": "c4",
        "class": "read",
        "decision": "allow",
        "by": "policy",
    },
]


def test_the_audit_becomes_a_trace_as_the_history_keeps_it():
    traced = trace_of_audit(AUDIT)
    events = parse_trace(traced.text)
    assert [(e.kind, e.action, e.logged["requestId"]) for e in events] == [
        ("error", POST_ACTION, "c1"),
        ("request", DRAFT_ACTION, "c2"),
        ("response", DRAFT_ACTION, "c2"),
        ("error", POST_ACTION, "c3"),
    ]
    # The response came 0.6 s after the request: a whole second later in the trace.
    assert [e.ts - events[0].ts for e in events] == [0, 9, 10, 19]
    assert traced.unnamed == 1 and traced.moved == 1 and traced.session == "s1"


def test_trace_writes_the_file_and_says_what_it_could_not_carry(tmp_path: Path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("".join(json.dumps(row) + "\n" for row in AUDIT))
    out = tmp_path / "s1.log"
    done = runner.invoke(app, ["dogwood", "trace", "--audit", str(audit), "--out", str(out)])
    assert done.exit_code == 0, done.output
    assert len(out.read_text().splitlines()) == 4
    assert "decisions left out, their rows naming no Cedar call: 1" in done.output
    assert "the audit keeps no call's input or output" in done.output


def test_trace_asks_which_session_when_the_audit_holds_several(tmp_path: Path):
    other = {**AUDIT[1], "session": "s2"}
    audit = tmp_path / "audit.jsonl"
    audit.write_text("".join(json.dumps(row) + "\n" for row in [*AUDIT, other]))
    done = runner.invoke(app, ["dogwood", "trace", "--audit", str(audit)])
    assert done.exit_code == 2 and "name one with --session (s1, s2)" in done.output
    done = runner.invoke(app, ["dogwood", "trace", "--audit", str(audit), "--session", "s2"])
    assert done.exit_code == 0 and done.stdout.count("\n") == 1


# -- use, assign ---------------------------------------------------------------------------


def test_use_puts_the_set_into_the_document_and_clear_takes_it_out(set_file: Path, tmp_path: Path):
    policy = tmp_path / "agent-shield.yaml"
    policy.write_text("scope: session\nrules:\n  - {name: reads, decision: allow, classes: [read]}\n")
    done = dogwood("use", str(set_file), "--policy", str(policy), "--mode", "log_only")
    assert done.exit_code == 0, done.output
    kept = load_policies(policy)[0].policy
    assert kept.dogwood is not None and kept.dogwood.mode == "log_only" and kept.rules[0].name == "reads"
    assert yaml.safe_load(policy.read_text())["dogwood"]["policies"] == ACCOUNTING_DOGWOOD
    assert dogwood("use", "--clear", "--policy", str(policy)).exit_code == 0
    assert load_policies(policy)[0].policy.dogwood is None
    assert dogwood("use", "--clear", "--policy", str(policy)).exit_code == 1


def test_use_refuses_a_broken_set_and_leaves_the_file(tmp_path: Path):
    policy = tmp_path / "agent-shield.yaml"
    policy.write_text("scope: session\n")
    broken = tmp_path / "broken.dw"
    broken.write_text("permit (principal, action, resource) when temporal { formerly within 1h x };")
    done = dogwood("use", str(broken), "--policy", str(policy))
    assert done.exit_code == 2 and "dogwood" in done.output
    assert policy.read_text() == "scope: session\n"
    assert dogwood("use", "--policy", str(policy)).exit_code == 2  # neither a set nor --clear


def test_assign_puts_the_set_into_an_organizations_shield_document_it_keeps(iam: Iam, set_file: Path):  # noqa: F811
    iam.kept[f"organization/{ORG}"] = {
        "rules": {"maxCallsPerMinute": 60, "shield": {"scope": "organization", "network": {"fetch": ["a.example"]}}},
        "version": 2,
    }
    done = dogwood("assign", str(set_file), "--org", "books", "--yes")
    assert done.exit_code == 0, done.output
    kept = iam.kept[f"organization/{ORG}"]
    assert kept["version"] == 3 and kept["rules"]["maxCallsPerMinute"] == 60
    shield = kept["rules"]["shield"]
    assert shield["network"] == {"fetch": ["a.example"]}
    assert shield["dogwood"] == {"policies": ACCOUNTING_DOGWOOD, "mode": "enforce"}
    assert dogwood("assign", "--clear", "--org", "books", "--yes").exit_code == 0
    assert "dogwood" not in iam.kept[f"organization/{ORG}"]["rules"]["shield"]


def test_assign_writes_a_shield_document_where_a_layer_has_none(iam: Iam, set_file: Path):  # noqa: F811
    done = dogwood("assign", str(set_file), "--agent", "a-books", "--mode", "log_only", "--yes")
    assert done.exit_code == 0, done.output
    assert iam.kept["agent/a-books"]["rules"]["shield"]["scope"] == "session"
    done = dogwood("assign", str(set_file), "--team", "collaborators", "--org", "books", "--dry-run")
    assert done.exit_code == 0 and "dry run" in done.output and "team/t-collab" not in iam.kept
    assert '+ shield: {"scope": "team", "dogwood"' in done.output


def test_assign_refuses_me_and_clearing_what_is_not_there(iam: Iam, set_file: Path):  # noqa: F811
    done = dogwood("assign", str(set_file), "--me", "--yes")
    assert done.exit_code == 2 and "a person's own layer holds no Shield document" in done.output
    assert dogwood("assign", "--clear", "--org", "books", "--yes").exit_code == 1
    assert iam.calls == [("GET", "/api/iam/v1/memberships"), ("GET", f"/api/iam/v1/mcp-policies/organization/{ORG}")]


# -- run and server with --dogwood ----------------------------------------------------------


def test_run_refuses_a_second_set_and_a_broken_one(set_file: Path, tmp_path: Path):
    carrying = tmp_path / "carrying.yaml"
    carrying.write_text(
        dump_policy(parse_policy({"scope": "session", "dogwood": {"policies": ACCOUNTING_DOGWOOD}}, "x"))
    )
    done = runner.invoke(app, ["run", "--policy", str(carrying), "--dogwood", str(set_file), "--", "true"])
    assert done.exit_code == 2 and "already holds a dogwood set" in done.output
    plain = tmp_path / "plain.yaml"
    plain.write_text("scope: session\n")
    broken = tmp_path / "broken.dw"
    broken.write_text("permit (principal, action, resource)")
    done = runner.invoke(app, ["run", "--policy", str(plain), "--dogwood", str(broken), "--", "true"])
    assert done.exit_code == 2 and "a policy ends with ';'" in done.output
    done = runner.invoke(
        app, ["run", "--policy", str(plain), "--dogwood", str(set_file), "--dogwood-mode", "loud", "--", "true"]
    )
    assert done.exit_code == 2 and "enforce or log_only" in done.output


def test_serve_refuses_dogwood_beside_a_bridge(set_file: Path):
    done = runner.invoke(app, ["server", "--bridge", "--dogwood", str(set_file), "--", "true"])
    assert done.exit_code == 2 and "--dogwood is a local-only Shield's" in done.output


def test_the_set_given_to_a_run_is_added_to_the_strictest_document(set_file: Path, tmp_path: Path):
    from agent_shield.cli import _with_dogwood

    plain = tmp_path / "plain.yaml"
    plain.write_text("policies:\n  - {scope: session}\n  - {scope: organization}\n")
    loaded = _with_dogwood(load_policies(plain), set_file, "log_only")
    assert [item.policy.scope for item in loaded] == ["organization", "session"]
    assert loaded[0].policy.dogwood is not None and loaded[0].policy.dogwood.mode == "log_only"
    assert loaded[0].origin.endswith(f"+ {set_file}") and loaded[1].policy.dogwood is None


# -- the example and the browser's constants ---------------------------------------------------


def test_the_dogwood_example_is_a_valid_organization_shield_document():
    found = example("shield-dogwood")
    assert found.scope == "organization"
    rules = checked(found.rules, "organization")
    policy = parse_policy(rules["shield"], "the example")
    assert policy.dogwood is not None and len(policy.dogwood.parsed.policies) == 3
    assert yaml.safe_load(found.document()) == found.rules
    assert "    policies: |\n" in found.document()


def test_the_browsers_quotas_are_the_parsers():
    said = (ROOT / "src" / "dogwoodForm.ts").read_text(encoding="utf-8")

    def constant(name: str) -> str:
        hit = re.search(rf"export const {name} = ([^;]+);", said)
        assert hit, name
        return hit.group(1).strip()

    assert constant("MAX_TEMPORAL_POLICIES") == str(MAX_TEMPORAL_POLICIES) == "20"
    assert constant("MAX_TEMPORAL_OPERATORS") == str(MAX_TEMPORAL_OPERATORS) == "3"
    assert constant("MAX_WINDOW_SECONDS") == "24 * 3600" and MAX_WINDOW_SECONDS == 24 * 3600


def test_the_browsers_example_is_a_set_the_shield_reads():
    from agent_shield.policy.dogwood import validate

    said = (ROOT / "src" / "dogwoodForm.ts").read_text(encoding="utf-8")
    hit = re.search(r"export const DOGWOOD_EXAMPLE = `([^`]*)`;", said)
    assert hit
    assert validate(hit.group(1)) == ([], [])
    assert len(parse_policy({"scope": "team", "dogwood": {"policies": hit.group(1)}}, "x").dogwood.parsed.policies) == 2
