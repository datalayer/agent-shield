# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The binding: each function, its positions, its limits, its errors."""

from __future__ import annotations

import threading
import time
from importlib.metadata import version

import agent_shield_dogwood as dogwood
import pytest
from agent_shield_dogwood import _native

SCHEMA = """\
namespace Ns {
  entity User;
  entity Res;
  action "approve", "pay" appliesTo {
    principal: [User],
    resource: [Res],
    context: { input: { claim: String }, output?: { ok: Bool } }
  };
}
"""
APPROVED = """\
permit (principal, action == Ns::Action::"approve", resource);

permit (principal, action == Ns::Action::"pay", resource)
when temporal {
    formerly within 1h Ns::Action::"approve"::response{ input.claim: context.input.claim }
};
"""


def line(ts: int, action: str, kind: str, claim: str, who: str = "ann", extra: str = "") -> str:
    scope = f'scope(principal: Ns::User::"{who}", resource: Ns::Res::"r")'
    context = f' request_context(input: {{ claim: "{claim}" }})' if kind == "request" else ""
    return (
        f'@{ts} {scope}{context} Ns::Action::"{action}"::{kind}(input: {{ claim: "{claim}" }}{extra}, '
        f'callerPrincipal: Ns::User::"{who}", callerResource: Ns::Res::"r", requestId: "q{ts}")\n'
    )


TRACE = (
    line(0, "pay", "request", "c1")
    + line(10, "approve", "request", "c1")
    + line(11, "approve", "response", "c1", extra=", output: { ok: true }")
    + line(20, "pay", "request", "c1")
    + line(30, "pay", "request", "c2")
    + line(40, "pay", "request", "c1", who="bob")
    + line(3611, "pay", "request", "c1")
    + line(3612, "pay", "request", "c1")
)


def test_the_module_says_what_it_holds():
    assert dogwood.DOGWOOD_VERSION == "1.2.1" and len(dogwood.DOGWOOD_REVISION) == 40
    assert dogwood.__version__ == version("datalayer-agent-shield-dogwood")


def test_replay_gives_a_verdict_per_decision_with_its_rules():
    done = dogwood.replay(APPROVED, TRACE, SCHEMA)
    said = [(v.index, v.position, v.timestamp, v.allowed, v.rules, v.errors) for v in done.verdicts]
    assert said == [
        (0, 0, 0, False, (), ()),
        (1, 1, 10, True, (0,), ()),
        (2, 3, 20, True, (1,), ()),
        (3, 4, 30, False, (), ()),
        (4, 5, 40, False, (), ()),  # another person's history
        (5, 6, 3611, True, (1,), ()),  # the window is closed at its edge
        (6, 7, 3612, False, (), ()),
    ]
    assert done.rejected == ()
    assert repr(done.verdicts[2]) == "Verdict(index=2, timestamp=20, allowed=True, rules=(1,), errors=0)"


def test_a_decision_with_an_error_is_a_deny():
    policies = 'permit (principal, action, resource);\nforbid (principal, action, resource) when { context.input.claim like "x*" };'
    trace = line(0, "pay", "request", "c").replace('request_context(input: { claim: "c" })', "request_context()")
    [verdict] = dogwood.replay(policies, trace, SCHEMA).verdicts
    assert not verdict.allowed and verdict.errors and verdict.rules == ()


def test_a_history_event_the_schema_does_not_admit_is_said():
    bad = line(0, "approve", "response", "c1", extra=', output: { ok: "yes" }')
    done = dogwood.replay(APPROVED, bad + line(5, "pay", "request", "c1"), SCHEMA)
    assert [(r.position, r.timestamp) for r in done.rejected] == [(0, 0)] and done.rejected[0].reason
    assert [v.allowed for v in done.verdicts] == [False]


def test_check_counts_and_says_what_it_did():
    found = dogwood.check(APPROVED)
    assert (found.ok, found.validated, found.policies, found.temporal_policies, found.temporal_blocks) == (
        True,
        False,
        2,
        1,
        1,
    )
    assert found.diagnostics == ()
    assert dogwood.check(APPROVED, policy_schema=SCHEMA).validated


def test_a_syntax_error_has_its_position_in_characters():
    # Characters of two, three and four bytes before the error.
    text = '// é 発 🌲\npermit (principal, action, resource)\nwhen { "é" == };\n'
    found = dogwood.check(text)
    assert not found.ok and found.policies == 0
    first = found.diagnostics[0]
    assert (first.severity, first.source, first.line) == ("error", "policies", 3)
    assert first.start is not None and first.end is not None and first.column is not None
    assert first.start == sum(len(one) + 1 for one in text.split("\n")[:2]) + first.column - 1
    assert str(first).startswith("policies line 3, column ")


def test_a_type_error_is_found_with_the_schema_alone():
    text = 'permit (principal, action == Ns::Action::"pay", resource)\nwhen { context.input.amount > 3 };'
    assert dogwood.check(text).ok
    found = dogwood.check(text, policy_schema=SCHEMA)
    assert not found.ok and found.diagnostics[0].severity == "error"
    assert "amount" in found.diagnostics[0].message


def test_an_error_in_the_schema_is_the_schemas():
    with pytest.raises(dogwood.DogwoodError) as refused:
        dogwood.lower(APPROVED, "namespace Ns {\n  entity User\n  nonsense")
    assert isinstance(refused.value, ValueError)
    first = refused.value.diagnostics[0]
    assert first.source in ("policy_schema", None) and first.message
    assert str(refused.value) == str(first)


def test_a_bad_trace_is_refused_with_its_line():
    with pytest.raises(dogwood.DogwoodError, match="line 2"):
        dogwood.replay(APPROVED, TRACE.splitlines()[0] + "\n@x nothing()\n", SCHEMA)


def test_lower_names_the_temporal_fields():
    made = dogwood.lower(APPROVED, SCHEMA)
    assert not made.self_contained and len(made.temporal_fields) == 1
    assert made.temporal_fields[0] in made.cedar_policies and made.temporal_fields[0] in made.cedar_schema
    assert made.decision_kinds == ("request",)
    assert "temporal {" not in made.cedar_policies
    assert dogwood.lower("permit (principal, action, resource);", SCHEMA).self_contained


def test_format_lays_out_and_leaves_what_it_cannot_read():
    tidy = dogwood.format("permit(principal,action,resource)when{true};")
    assert tidy != "permit(principal,action,resource)when{true};" and dogwood.check(tidy).ok
    assert dogwood.format(tidy) == tidy
    assert dogwood.format("permit (") == "permit ("


def test_a_text_over_a_limit_is_refused_before_dogwood_runs():
    with pytest.raises(dogwood.InputTooLarge, match="the policy set is"):
        dogwood.check(" " * (dogwood.MAX_POLICY_BYTES + 1))
    with pytest.raises(dogwood.InputTooLarge, match="the policy schema is"):
        dogwood.lower(APPROVED, " " * (dogwood.MAX_SCHEMA_BYTES + 1))
    with pytest.raises(dogwood.InputTooLarge, match="the trace is"):
        dogwood.replay(APPROVED, " " * (dogwood.MAX_TRACE_BYTES + 1), SCHEMA)
    with pytest.raises(dogwood.InputTooLarge, match="20001 events"):
        dogwood.replay(APPROVED, "x\n" * (dogwood.MAX_TRACE_EVENTS + 1), SCHEMA)


def test_deep_texts_are_refused_and_the_process_lives():
    for text in ("permit (principal, action, resource) when { " + "(" * 50_000, "{" * 100_000):
        assert not dogwood.check(text).ok
    deep = "[" * 50_000 + "]" * 50_000
    with pytest.raises(dogwood.DogwoodError):
        dogwood.replay(APPROVED, f'@0 Ns::Action::"pay"::request(input: {deep})', SCHEMA)


@pytest.mark.filterwarnings("ignore")
def test_a_panic_is_an_exception():
    with pytest.raises(dogwood.EnginePanic, match="a wrong turn"):
        _native._panic("a wrong turn")
    assert issubclass(dogwood.EnginePanic, RuntimeError)
    assert dogwood.check(APPROVED).ok


def test_the_answers_are_frozen():
    verdict = dogwood.replay(APPROVED, TRACE, SCHEMA).verdicts[0]
    with pytest.raises(AttributeError):
        verdict.allowed = True  # type: ignore[misc]


def test_the_gil_is_released_while_dogwood_runs():
    trace = "".join(line(n, "approve", "request", f"c{n}") for n in range(3000))
    trace += line(3000, "pay", "request", "none")
    worst = 0.0
    thread = threading.Thread(target=dogwood.replay, args=(APPROVED, trace, SCHEMA))
    started = time.perf_counter()
    thread.start()
    while thread.is_alive():
        before = time.perf_counter()
        time.sleep(0.001)
        worst = max(worst, time.perf_counter() - before)
    took = time.perf_counter() - started
    # Held throughout, one sleep would have lasted the whole call.
    assert worst < max(0.5 * took, 0.1)
