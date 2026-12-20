# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Dogwood's reference beside the Shield: what is read alike, how it is reached, and what the commands say.

The last part runs the interpreter itself and is skipped without the binding
(``datalayer-agent-shield-dogwood``).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agent_shield.cli import app
from agent_shield.policy import dogwood_reference, evaluate, parse_set
from agent_shield.policy.cedar import CedarCall, Dec, Ext, Uid, cedar_value
from agent_shield.policy.dogwood_reference import EventsLeftOut, Reference, ReferenceMissing, verdicts_of_json
from agent_shield.policy.dogwood_trace import (
    TraceRefused,
    literal,
    parse_trace,
    plain,
    replay,
    trace_line,
    trace_schema,
    unkept_fields,
)

pytest.importorskip("cedarpy")

runner = CliRunner()
ANN, BOX = 'Ns::User::"ann"', 'Ns::Res::"box"'


def event(ts: int, action: str, kind: str = "request", given: str = "{ }", extra: str = "") -> str:
    context = f" request_context(input: {given})" if kind == "request" else ""
    return (
        f"@{ts} scope(principal: {ANN}, resource: {BOX}){context} "
        f'Ns::Action::"{action}"::{kind}(input: {given}, callerPrincipal: {ANN}, callerResource: {BOX}{extra})\n'
    )


def allowed_after(condition: str, *lines: str) -> bool:
    """Whether the last request of a trace is allowed by the one policy the condition guards."""
    parsed = parse_set(f"permit (principal, action, resource) when temporal {{ {condition} }};")
    return replay(parsed, parse_trace("".join(lines)))[-1].allowed


# -- values, as Dogwood compares them ---------------------------------------------------------


@pytest.mark.parametrize(
    ("then", "now", "same"),
    [
        ("1.5", "1.50", True),  # a decimal is its number
        ("1.5", 'decimal("1.5000")', True),
        ("1.5", '"1.5"', False),
        ('["a", "b"]', '["b", "a", "b"]', True),  # an array is a set
        ('["a"]', '["a", "b"]', False),
        ("[1]", "[true]", False),
        ("1", "true", False),
        ("{ a: 1, b: null }", "{ a: 1 }", True),  # a null is absent
        (ANN, ANN, True),
        (ANN, literal(ANN), False),  # an entity is never the string of the same text
    ],
)
def test_values_are_equal_when_dogwood_says_so(then: str, now: str, same: bool):
    condition = 'formerly within 1h Ns::Action::"a"::response{ input.x: context.input.x }'
    found = allowed_after(
        condition, event(0, "a", "response", f"{{ x: {then} }}"), event(1, "b", given=f"{{ x: {now} }}")
    )
    assert found is same


def test_a_count_takes_equal_values_once():
    condition = 'count for (x: decimal). where (formerly within 1h Ns::Action::"a"::request{ input.x: x }) == 1'
    condition = f"({condition.removesuffix(' == 1')}) == 1"
    assert allowed_after(condition, event(0, "a", given="{ x: 2.5 }"), event(1, "a", given="{ x: 2.50 }"))


def test_a_decimal_literal_matches_a_tools_number():
    from agent_shield.policy.temporal import _same

    assert _same(Dec("0.5"), 0.5) and not _same(Dec("0.5"), "0.5") and _same(2, 2.0)


def test_cedar_is_given_the_typed_values():
    assert cedar_value({"d": Dec("1.5"), "e": Uid(ANN), "t": Ext("datetime", "2026-12-20"), "n": None}) == {
        "d": {"__extn": {"fn": "decimal", "arg": "1.5"}},
        "e": {"__entity": {"type": "Ns::User", "id": "ann"}},
        "t": {"__extn": {"fn": "datetime", "arg": "2026-12-20"}},
    }


def test_the_trace_reader_reads_dogwoods_values():
    given = (
        r'{ at: datetime("2026-12-20T00:00:00Z"), from: ip("10.0.0.1"), d: decimal("1.5"), no: null, s: "\x41\u{e9}" }'
    )
    [one] = parse_trace(event(0, "a", given=given))
    assert plain(one.logged["input"]) == {
        "at": Ext("datetime", "2026-12-20T00:00:00Z"),
        "from": Ext("ip", "10.0.0.1"),
        "d": Dec("1.5"),
        "no": None,
        "s": "Aé",
    }
    assert literal(Ext("ip", "10.0.0.1")) == 'ip("10.0.0.1")'


# -- what the Shield cannot answer is refused, not answered -----------------------------------


def test_replay_refuses_a_field_no_event_of_the_shield_carries(tmp_path: Path):
    text = 'forbid (principal, action, resource) when temporal { formerly within 1h Ns::Action::"a"::request{ sessionId: "s" } };'
    parsed = parse_set(text)
    assert unkept_fields(parsed) == ["sessionId"]
    with pytest.raises(TraceRefused, match="the set reads sessionId of an event"):
        replay(parsed, parse_trace(event(0, "a")))
    path = tmp_path / "s.dw"
    path.write_text(text)
    done = runner.invoke(app, ["dogwood", "check", str(path)])
    assert done.exit_code == 0 and "warning: the set reads sessionId of an event" in done.stdout


def test_a_trace_with_an_entity_hierarchy_is_refused():
    line = event(0, "a").replace(" request_context", f' entities({BOX}: {{ }} in [Ns::Folder::"f"]) request_context')
    with pytest.raises(TraceRefused, match="no entity hierarchy"):
        parse_trace(line)


#: A field some events carry, an event with none, and a call with no input at all.
PARTIAL = (
    event(0, "a", given='{ x: "1", y: 2 }')
    + event(1, "a", "error", '{ x: "1" }')
    + f'@2 scope(principal: {ANN}, resource: {BOX}) Ns::Action::"a"::error(callerPrincipal: {ANN}, callerResource: {BOX})\n'
    + event(3, "a", given='{ x: "1" }')
)
PARTIAL_SET = """permit (principal, action, resource)
when temporal { formerly within 1h Ns::Action::"a"::error{ input.x: context.input.x } };"""


def test_the_schema_of_a_trace_makes_optional_what_some_events_lack():
    schema = trace_schema(PARTIAL_SET, parse_trace(PARTIAL))
    assert "input?: { x: String, y?: Long }" in schema


@pytest.mark.parametrize("tail", [" garbage", " // later", ")", " " + event(1, "a").strip()])
def test_a_line_holds_one_event_and_nothing_after_it(tail: str):
    with pytest.raises(TraceRefused, match="line 2: .*after the event"):
        parse_trace(event(0, "a") + event(1, "a").strip() + tail + "\n")


def test_a_null_and_a_tools_number_are_written_and_read_back():
    line = trace_line(
        0, "request", 'Ns::Action::"a"', ANN, BOX, "k", {"x": None, "rate": 0.5, "n": 3.0, "l": [None, 1]}
    )
    assert parse_trace(line)[0].logged["input"] == {"x": None, "rate": Dec("0.5"), "n": 3, "l": [1]}


@pytest.mark.parametrize(
    ("given", "said"),
    [
        (('{ x: ["a"] }', "{ x: [] }"), "x: Set<String>"),
        (("{ x: [] }", "{ x: [1] }"), "x: Set<Long>"),
        (("{ x: null }", "{ x: 1 }"), "x?: Long"),
        (("{ x: { a: 1, b: null } }", "{ x: { a: 2, c: true } }"), "x: { a: Long, b?: String, c?: Bool }"),
        (("{ x: [{ a: 1 }, { b: 2 }] }", "{ x: [] }"), "x: Set<{ a?: Long, b?: Long }>"),
        (("{ x: null }", "{ }"), "x?: String"),
        (("{ }", "{ x: 1 }"), "x?: Long"),
    ],
)
def test_a_schema_is_what_every_event_says_of_a_field(given: tuple[str, str], said: str):
    for pair in (given, given[::-1]):
        events = parse_trace(event(0, "a", given=pair[0]) + event(1, "a", given=pair[1]))
        assert said in trace_schema("permit (principal, action, resource);", events)


def test_a_field_of_two_types_has_no_schema():
    events = parse_trace(event(0, "a", given="{ x: { y: 1 } }") + event(1, "a", given='{ x: { y: "1" } }'))
    with pytest.raises(TraceRefused, match="input.x.y: Long in one event, String in another"):
        trace_schema("permit (principal, action, resource);", events)


@pytest.mark.parametrize(
    ("value", "same"), [(0.5, True), (0.50, True), (0.25, False), (0.12345, False), ("0.5", False)]
)
def test_a_number_is_one_value_to_cedar_and_to_the_temporal_clauses(value: object, same: bool):
    call = CedarCall(principal=ANN, action='Ns::Action::"a"', resource=BOX, context={"input": {"x": value}})
    plain_set = 'permit (principal, action, resource) when { context.input.x == decimal("0.5") };'
    temporal_set = """permit (principal, action, resource)
when temporal { formerly within 1h Ns::Action::"a"::request{ input.x: decimal("0.5") } };"""
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert [evaluate(parse_set(text), call, [], now).allowed for text in (plain_set, temporal_set)] == [same, same]


def test_a_whole_number_is_a_long_to_both():
    call = CedarCall(principal=ANN, action='Ns::Action::"a"', resource=BOX, context={"input": {"x": 5.0}})
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for condition in ("when { context.input.x > 3 }", "when temporal { context.input.x > 3 }"):
        parsed = parse_set(f"permit (principal, action, resource) {condition};")
        assert evaluate(parsed, call, [], now).allowed, condition


def test_an_escape_the_parser_does_not_read_is_said(tmp_path: Path):
    path = tmp_path / "e.dw"
    path.write_text(r'permit (principal, action, resource) when temporal { context.input.x == "a\'b" };')
    for command in (["check"], ["lower"]):
        done = runner.invoke(app, ["dogwood", *command, str(path)])
        assert done.exit_code == 2 and "write the character itself" in done.output


# -- reaching the reference -------------------------------------------------------------------


def test_without_binding_or_cli_the_reference_is_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(dogwood_reference, "binding", lambda: None)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ReferenceMissing, match="pip install datalayer-agent-shield-dogwood"):
        Reference()
    path = tmp_path / "p.dw"
    path.write_text("permit (principal, action, resource);")
    assert runner.invoke(app, ["dogwood", "check", str(path)]).exit_code == 0  # the Shield needs neither
    done = runner.invoke(app, ["dogwood", "check", str(path), "--reference"])
    assert done.exit_code == 2 and "is not installed" in done.output


def test_the_clis_json_is_read_with_an_error_a_deny():
    said = {"index": 0, "timestamp": 3, "verdict": "allow", "determining_rules": [1], "errors": ["no such attribute"]}
    [verdict] = verdicts_of_json(json.dumps({"verdicts": [said]}))
    assert not verdict.allowed and verdict.rules == () and verdict.errors == ("no such attribute",)
    assert verdict.lines() == ["@3 (time point 0): DENY", "    error: no such attribute"]
    with pytest.raises(EventsLeftOut, match="leaves 1 event of the trace out, the first the event 2, @7: bad"):
        verdicts_of_json('{"verdicts": [], "rejected": [{"position": 2, "timestamp": 7, "reason": "bad"}]}')
    with pytest.raises(TraceRefused, match="not its verdicts"):
        verdicts_of_json("nothing")


def test_options_of_the_reference_are_refused_without_it(tmp_path: Path):
    path = tmp_path / "p.dw"
    path.write_text("permit (principal, action, resource);")
    assert "go with --reference" in runner.invoke(app, ["dogwood", "check", str(path), "--dogwood-bin", "x"]).output
    trace = tmp_path / "t.log"
    trace.write_text(event(0, "a"))
    words = ["dogwood", "replay", str(path), "--trace", str(trace)]
    assert "go with --engine reference" in runner.invoke(app, [*words, "--dogwood-bin", "x"]).output
    assert "--engine is shield or reference" in runner.invoke(app, [*words, "--engine", "other"]).output


# -- the interpreter itself -------------------------------------------------------------------


@pytest.fixture
def files(tmp_path: Path) -> tuple[str, str]:
    pytest.importorskip("agent_shield_dogwood")
    policies = tmp_path / "p.dw"
    policies.write_text(
        'permit (principal, action == Ns::Action::"a", resource);\n'
        'permit (principal, action == Ns::Action::"b", resource)\n'
        'when temporal { formerly within 1h Ns::Action::"a"::request{ input.x: context.input.x } };\n'
    )
    trace = tmp_path / "t.log"
    trace.write_text(
        event(0, "b", given="{ x: 1 }") + event(1, "a", given="{ x: 1 }") + event(2, "b", given="{ x: 1 }")
    )
    return str(policies), str(trace)


def test_check_with_the_reference(files: tuple[str, str], tmp_path: Path):
    done = runner.invoke(app, ["dogwood", "check", files[0], "--reference"])
    assert done.exit_code == 0 and "read by Dogwood 1.2.1 (the binding) too, its syntax alone" in done.stdout
    # A set the Shield's own parser lets through: the schema says the field does not exist.
    schema = tmp_path / "s.cedarschema"
    schema.write_text(
        'namespace Ns { entity User; entity Res; action "a", "b" appliesTo '
        "{ principal: [User], resource: [Res], context: { input: { y: Long } } }; }"
    )
    done = runner.invoke(app, ["dogwood", "check", files[0], "--reference", "--policy-schema", str(schema)])
    assert done.exit_code == 2 and "problem: Dogwood: " in done.stdout


def test_check_says_where_dogwood_stops(files: tuple[str, str], tmp_path: Path):
    path = tmp_path / "filter.dw"
    path.write_text(
        "permit (principal, action, resource)\n"
        'when temporal { exists (x: Long). (x > 1 && Ns::Action::"a"::request{ input.x: x }) };\n'
    )
    assert runner.invoke(app, ["dogwood", "check", str(path)]).exit_code == 0
    done = runner.invoke(app, ["dogwood", "check", str(path), "--reference", "--format", "json"])
    report = json.loads(done.stdout)
    assert done.exit_code == 2 and report["reference"] == "Dogwood 1.2.1 (the binding)"
    assert report["problems"][0].startswith("Dogwood: ")


def test_both_engines_replay_alike(files: tuple[str, str]):
    words = ["dogwood", "replay", files[0], "--trace", files[1]]
    shield = runner.invoke(app, words)
    reference = runner.invoke(app, [*words, "--engine", "reference"])
    assert shield.exit_code == reference.exit_code == 0, reference.output
    assert shield.stdout == reference.stdout
    assert shield.stdout.splitlines() == [
        "@0 (time point 0): DENY",
        "@1 (time point 1): ALLOW  [rules: 0]",
        "@2 (time point 2): ALLOW  [rules: 1]",
    ]
    as_json = [
        runner.invoke(app, [*words, "--format", "json", *more]).stdout for more in ([], ["--engine", "reference"])
    ]
    assert as_json[0] == as_json[1]


def test_compare_uses_the_binding(files: tuple[str, str]):
    done = runner.invoke(app, ["dogwood", "compare", files[0], "--trace", files[1]])
    assert done.exit_code == 0, done.output
    assert "Dogwood 1.2.1 (the binding) and the Shield agree on the 3 requests" in done.output


def test_compare_takes_a_trace_whose_events_lack_fields(tmp_path: Path):
    pytest.importorskip("agent_shield_dogwood")
    policies, trace = tmp_path / "set.dw", tmp_path / "trace.log"
    policies.write_text(PARTIAL_SET, encoding="utf-8")
    trace.write_text(PARTIAL, encoding="utf-8")
    done = runner.invoke(app, ["dogwood", "compare", str(policies), "--trace", str(trace)])
    assert done.exit_code == 0 and "agree on the 2 requests" in done.output, done.output


DURATIONS = """namespace Ns {
  entity User, Res;
  action "a", "b" appliesTo { principal: User, resource: Res, context: { input: { x: duration }, output?: {} } };
}"""


@pytest.mark.parametrize(("now", "same"), [('duration("1h")', True), ('duration("60m")', False)])
def test_an_extension_value_in_a_temporal_clause_is_its_text_as_in_dogwood(now: str, same: bool):
    """Dogwood's validator refuses these types there, and its interpreter compares them as written."""
    reference = pytest.importorskip("agent_shield_dogwood")
    condition = 'formerly within 1h Ns::Action::"a"::response{ input.x: context.input.x }'
    policies = f"permit (principal, action, resource) when temporal {{ {condition} }};"
    trace = event(0, "a", "response", '{ x: duration("1h") }') + event(1, "b", given=f"{{ x: {now} }}")
    assert [v.allowed for v in replay(parse_set(policies), parse_trace(trace))] == [same]
    assert [v.allowed for v in reference.replay(policies, trace, DURATIONS).verdicts] == [same]
    refused = reference.check(policies, policy_schema=DURATIONS)
    assert not refused.ok and "do not support" in " ".join(d.message for d in refused.diagnostics)
