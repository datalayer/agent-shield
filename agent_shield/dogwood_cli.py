# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""`agent-shield dogwood`: Dogwood policy sets checked, lowered, replayed, used and assigned.

Dogwood (github.com/dogwood-policy/dogwood) is Cedar plus ``when temporal``
conditions over a session's earlier events. Its reference CLI reads a set
(``.dw``), a trace of events and the schemas, and prints a verdict per
request. These commands read the same files with the Shield's own parser and
evaluator:

- ``check`` and ``lower`` read a set as the Shield does (AgentCore's quotas
  held) and give its lowering to standard Cedar;
- ``replay`` decides a Dogwood trace and prints Dogwood's own verdict lines,
  or the JSON its CLI writes; ``--engine reference`` has Dogwood decide it;
- ``trace`` writes the Shield's audit of a session as a Dogwood trace;
- ``compare`` runs Dogwood's reference and the Shield on the same inputs;
- ``use`` puts a set into the local policy document; ``assign`` into the
  Shield document of an organization, a team or an agent on Datalayer.

Dogwood's reference is the binding ``agent_shield_dogwood`` when it is
installed, else the ``dogwood`` CLI (``agent_shield.policy.dogwood_reference``).
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

import typer
import yaml

from agent_shield.audit import AuditLog
from agent_shield.config import POLICY_FILE, find_policy_file, home
from agent_shield.policies_cli import IamUrl, Me, Org, Team, Yes, _keep, _layers, _read, _target, refuse, say
from agent_shield.policy import PolicyRefused, dump_policy, load_policies, parse_policy
from agent_shield.policy.dogwood import (
    DogwoodSet,
    _SetReader,
    cedar_problem,
    count_operators,
    lower,
    parse_set,
    quota_problems,
)
from agent_shield.policy.dogwood_reference import Reference, ReferenceMissing, event_schema_for
from agent_shield.policy.dogwood_trace import (
    TraceEvent,
    TraceRefused,
    Verdict,
    parse_trace,
    replay,
    trace_of_audit,
    trace_schema,
    unkept_fields,
)
from agent_shield.policy.files import dump_yaml
from agent_shield.saas.layers import SHIELD_SCOPE

dogwood_app = typer.Typer(
    name="dogwood",
    help=(
        "Dogwood policy sets: check one, lower it to Cedar, replay a trace, write the audit as a trace, "
        "compare with Dogwood's own answers, use one locally or assign it on Datalayer."
    ),
    short_help="Check, replay and assign Dogwood policy sets.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)

MODES = ("enforce", "log_only")
Mode = typer.Option("enforce", "--mode", help="enforce (what the set denies is refused) or log_only (recorded only).")
Format = typer.Option("human", "--format", help="human, or json.")
SetFile = typer.Argument(..., help="The Dogwood policy set (.dw); - reads it from stdin.")
TraceFile = typer.Option(..., "--trace", help="The trace: one Dogwood event per line.")
DogwoodBin = typer.Option(
    None,
    "--dogwood-bin",
    help="Dogwood's CLI, used instead of the binding; default: the binding, else dogwood on PATH.",
)
PolicySchema = typer.Option(
    None, "--policy-schema", help="The Cedar schema Dogwood reads; default: one written from the set and the trace."
)
EventSchema = typer.Option(
    None, "--event-schema", help="The event schema Dogwood reads; default: AgentCore's names when they are used."
)


def _text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    file = Path(path)
    if not file.is_file():
        refuse(f"no policy set {path}")
    return file.read_text(encoding="utf-8")


def _mode(mode: str) -> str:
    if mode not in MODES:
        refuse(f"--mode is enforce or log_only, not {mode!r}")
    return mode


def _format(said: str) -> str:
    if said not in ("human", "json"):
        refuse(f"--format is human or json, not {said!r}")
    return said


def _why(refused: ValueError) -> str:
    """Why a set is not read: a ``DogwoodRefused`` says it; the parser's string decoder does not."""
    if isinstance(refused, json.JSONDecodeError):
        return (
            "a string holds an escape the Shield does not read (\\', \\x41, \\u{…}, which Cedar takes): "
            f"write the character itself ({refused.doc})"
        )
    return str(refused)


def _parsed(text: str, path: str) -> DogwoodSet:
    try:
        return parse_set(text)
    except ValueError as refused:
        refuse(f"{path}: {_why(refused)}")
    raise AssertionError  # pragma: no cover


def _trace(path: Path) -> list[TraceEvent]:
    if not path.is_file():
        refuse(f"no trace {path}")
    try:
        return parse_trace(path.read_text(encoding="utf-8"))
    except TraceRefused as refused:
        refuse(f"{path}: {refused}")
    raise AssertionError  # pragma: no cover


def _reference(binary: str | None) -> Reference:
    try:
        return Reference(binary)
    except ReferenceMissing as missing:
        refuse(str(missing))
    raise AssertionError  # pragma: no cover


def _schema(path: Path | None) -> str | None:
    if path is None:
        return None
    if not path.is_file():
        refuse(f"no schema {path}")
    return path.read_text(encoding="utf-8")


# -- reading a set ---------------------------------------------------------------------------


@dogwood_app.command("check")
def dogwood_check(
    path: str = SetFile,
    as_format: str = Format,
    reference: bool = typer.Option(False, "--reference", help="Have Dogwood's reference interpreter read it too."),
    dogwood_bin: Optional[str] = DogwoodBin,
    policy_schema: Optional[Path] = typer.Option(
        None, "--policy-schema", help="With --reference: the Cedar schema to check the types against."
    ),
    event_schema: Optional[Path] = EventSchema,
) -> None:
    """Read a set as the Shield does: its grammar, AgentCore's quotas, and its Cedar."""
    text = _text(path)
    asked = _reference(dogwood_bin) if reference else None
    if asked is None and (dogwood_bin or policy_schema or event_schema):
        refuse("--dogwood-bin, --policy-schema and --event-schema go with --reference")
    problems: list[str] = []
    warnings: list[str] = []
    policies: list[Any] = []
    if not text.strip():
        problems.append("the policy set is empty: deny by default would refuse everything")
    else:
        try:
            # The set's policies read without the quotas, so each broken quota is its own problem.
            policies = _SetReader(text).policies()
        except ValueError as refused:
            problems.append(_why(refused))
    if policies:
        problems += quota_problems(policies)
        warnings += [
            f"the set reads {field} of an event, which the Shield's events do not carry: the predicate never matches"
            for field in unkept_fields(DogwoodSet(text=text, policies=tuple(policies)))
        ]
        said = cedar_problem(lower(policies))
        if said == "unavailable":
            warnings.append(
                "cedarpy is not installed: the temporal clauses and the quotas were checked, the Cedar was not"
            )
        elif said is not None:
            problems.append(f"Cedar refuses the lowered set: {said}")
    if asked is not None:
        try:
            findings = asked.check(text, _schema(policy_schema), _schema(event_schema) or event_schema_for(text))
        except TraceRefused as refused:
            refuse(str(refused))
        for finding in findings:
            (problems if finding.severity == "error" else warnings).append(f"Dogwood: {finding.sentence()}")
    temporal = [policy for policy in policies if policy.temporal]
    report: dict[str, Any] = {
        "file": path,
        "ok": not problems,
        "problems": problems,
        "warnings": warnings,
        "policies": len(policies),
        "temporal_policies": len(temporal),
        "temporal_clauses": sum(len(c.conditions()) for p in policies for c in p.clauses),
        "operators": sum(count_operators(cond) for p in policies for c in p.clauses for cond in c.conditions()),
        "ids": [policy.name for policy in policies],
    }
    if asked is not None:
        report["reference"] = asked.name
    if _format(as_format) == "json":
        typer.echo(json.dumps(report, indent=2))
    else:
        for problem in problems:
            typer.echo(f"problem: {problem}")
        for warning in warnings:
            typer.echo(f"warning: {warning}")
        if policies:
            typer.echo(
                f"{'OK' if not problems else 'REFUSED'}: {report['policies']} policies, "
                f"{report['temporal_policies']} temporal, {report['temporal_clauses']} temporal clauses, "
                f"{report['operators']} temporal operators"
            )
            if asked is not None:
                typer.echo(f"  read by {asked.name} too" + ("" if policy_schema else ", its syntax alone: no schema"))
            for policy in temporal:
                typer.echo(
                    f"  {policy.name}: {policy.operators} temporal operator{'' if policy.operators == 1 else 's'}, "
                    f"windows {', '.join(w.text for w in policy.windows()) or 'none'}"
                )
    if problems:
        raise typer.Exit(2)


@dogwood_app.command("lower")
def dogwood_lower(path: str = SetFile) -> None:
    """Print the set as standard Cedar: each temporal clause a context.dogwood slot."""
    text = _text(path)
    try:
        policies = _SetReader(text).policies() if text.strip() else []
    except ValueError as refused:
        refuse(f"{path}: {_why(refused)}")
    if not policies:
        refuse(f"{path}: the policy set is empty")
    typer.echo(lower(policies))


# -- traces ----------------------------------------------------------------------------------


@dogwood_app.command("replay")
def dogwood_replay(
    path: str = SetFile,
    trace: Path = TraceFile,
    as_format: str = Format,
    engine: str = typer.Option("shield", "--engine", help="shield (what decides a session), or reference (Dogwood)."),
    dogwood_bin: Optional[str] = DogwoodBin,
    policy_schema: Optional[Path] = PolicySchema,
    event_schema: Optional[Path] = EventSchema,
) -> None:
    """Decide each request of a Dogwood trace with the Shield, as dogwood replay prints it."""
    chosen = _format(as_format)
    if engine not in ("shield", "reference"):
        refuse(f"--engine is shield or reference, not {engine!r}")
    if engine == "shield" and (dogwood_bin or policy_schema or event_schema):
        refuse("--dogwood-bin, --policy-schema and --event-schema go with --engine reference")
    text = _text(path)
    try:
        if engine == "reference":
            asked, events_text = _reference(dogwood_bin), _trace_text(trace)
            schemas = _schemas(text, trace, policy_schema, event_schema)
            verdicts = asked.replay(text, events_text, *schemas)
        else:
            verdicts = replay(_parsed(text, path), _trace(trace))
    except TraceRefused as refused:
        refuse(f"{trace}: {refused}")
    if chosen == "json":
        typer.echo(json.dumps({"verdicts": [verdict.to_json() for verdict in verdicts]}, indent=2))
        return
    for verdict in verdicts:
        for line in verdict.lines():
            typer.echo(line)


@dogwood_app.command("trace")
def dogwood_trace(
    audit: Optional[Path] = typer.Option(None, "--audit", help="The audit file; default: ~/.agent-shield/audit.jsonl."),
    session: Optional[str] = typer.Option(None, "--session", help="The session, when the audit holds several."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Where the trace is written; default: stdout."),
) -> None:
    """Write one session of the Shield's audit as a Dogwood trace."""
    log = AuditLog(audit)
    if not log.path.is_file():
        refuse(f"no audit {log.path}")
    try:
        traced = trace_of_audit(log.rows(), session)
    except TraceRefused as refused:
        refuse(f"{log.path}: {refused}")
    if out is None:
        typer.echo(traced.text, nl=False)
    else:
        out.write_text(traced.text, encoding="utf-8")
    say(f"session {traced.session}: {traced.events} events" + (f", written to {out}" if out else ""))
    if traced.unnamed:
        say(f"  decisions left out, their rows naming no Cedar call: {traced.unnamed}")
    if traced.moved:
        say(f"  events placed a second after the one before (a trace counts whole seconds): {traced.moved}")
    say("  the audit keeps no call's input or output: the events carry neither")


@dogwood_app.command("compare")
def dogwood_compare(
    path: str = SetFile,
    trace: Path = TraceFile,
    dogwood_bin: Optional[str] = DogwoodBin,
    policy_schema: Optional[Path] = PolicySchema,
    event_schema: Optional[Path] = EventSchema,
    keep: Optional[Path] = typer.Option(None, "--keep", help="A folder to keep the inputs Dogwood was given in."),
) -> None:
    """Replay a trace with Dogwood's reference and with the Shield, and say where they differ."""
    asked = _reference(dogwood_bin)
    text = _text(path)
    parsed = _parsed(text, path)
    events = _trace(trace)
    try:
        shield = {verdict.timestamp: verdict for verdict in replay(parsed, events)}
        schema_text, events_text = _schemas(text, trace, policy_schema, event_schema)
    except TraceRefused as refused:
        refuse(f"{trace}: {refused}")
    trace_text = _trace_text(trace)
    where = keep or Path(tempfile.mkdtemp(prefix="dogwood-compare-"))
    where.mkdir(parents=True, exist_ok=True)
    (where / "policy.dw").write_text(text, encoding="utf-8")
    (where / "schema.cedarschema").write_text(schema_text, encoding="utf-8")
    (where / "trace.log").write_text(trace_text, encoding="utf-8")
    if events_text is not None:
        (where / "events.dwschema").write_text(events_text, encoding="utf-8")
    try:
        reference = {v.timestamp: v for v in asked.replay(text, trace_text, schema_text, events_text)}
    except TraceRefused as refused:
        say(f"agent-shield: {refused}; the Shield reads it (inputs in {where})")
        raise typer.Exit(1) from None
    differ = 0
    for ts in sorted({*shield, *reference}):
        ours, theirs = shield.get(ts), reference.get(ts)
        if _word(ours) != _word(theirs):
            typer.echo(f"@{ts}: Dogwood says {_word(theirs)}, the Shield says {_word(ours)}")
        elif ours is not None and theirs is not None and ours.rules != theirs.rules:
            typer.echo(
                f"@{ts}: both say {_word(ours)}, Dogwood by {_by(theirs.rules)}, the Shield by {_by(ours.rules)}"
            )
        else:
            continue
        differ += 1
    if differ:
        say(f"{differ} of {len(shield)} requests differ from {asked.name} (inputs in {where})")
        raise typer.Exit(1)
    say(f"{asked.name} and the Shield agree on the {len(shield)} requests (inputs in {where})")


def _trace_text(trace: Path) -> str:
    if not trace.is_file():
        refuse(f"no trace {trace}")
    return trace.read_text(encoding="utf-8")


def _schemas(
    policies: str, trace: Path, policy_schema: Path | None, event_schema: Path | None
) -> tuple[str, str | None]:
    """The Cedar schema and the event schema Dogwood is given: the files named, else written from the inputs."""
    schema = _schema(policy_schema)
    if schema is None:
        schema = trace_schema(policies, _trace(trace))
    return schema, _schema(event_schema) or event_schema_for(_trace_text(trace))


def _word(verdict: Verdict | None) -> str:
    return "nothing" if verdict is None else "ALLOW" if verdict.allowed else "DENY"


def _by(rules: tuple[int, ...]) -> str:
    return f"rule{'' if len(rules) == 1 else 's'} {', '.join(map(str, rules))}" if rules else "no rule"


# -- using a set -----------------------------------------------------------------------------


def _section(text: str, mode: str) -> dict[str, str]:
    return {"policies": text, "mode": _mode(mode)}


@dogwood_app.command("use")
def dogwood_use(
    path: Optional[str] = typer.Argument(None, help="The Dogwood policy set (.dw); - reads it from stdin."),
    mode: str = Mode,
    clear: bool = typer.Option(False, "--clear", help="Remove the document's dogwood section instead."),
    policy: Optional[Path] = typer.Option(None, "--policy", "-p", help="The policy file; default: the one in force."),
    workspace: Optional[Path] = typer.Option(None, "--workspace", "-w", help="Where the policy file is looked for."),
    scope: Optional[str] = typer.Option(None, "--scope", help="The document of a file holding several."),
) -> None:
    """Put a set into the local policy document's dogwood section, or take it out."""
    if bool(path) == clear:
        refuse("name the set to use, or --clear to remove the document's set; not both, not neither")
    base = (workspace or Path.cwd()).resolve()
    file = policy or find_policy_file(base)
    if file is None:
        refuse(f"no {POLICY_FILE} in {base} and none in {home()}: `agent-shield setup` writes the default one")
    try:
        loaded = load_policies(file)
    except PolicyRefused as exc:
        refuse(str(exc))
    chosen = [n for n, item in enumerate(loaded) if scope is None or item.policy.scope == scope]
    if len(chosen) != 1:
        refuse(f"{file} holds {len(chosen)} documents{' of that scope' if scope else ''}: name one with --scope")
    documents = [yaml.safe_load(dump_policy(item.policy)) for item in loaded]
    document = documents[chosen[0]]
    if clear:
        if "dogwood" not in document:
            refuse(f"the {document['scope']} document of {file} holds no dogwood set", 1)
        document.pop("dogwood")
    else:
        document["dogwood"] = _section(_text(str(path)), mode)
    try:
        parse_policy(document, str(file))
    except PolicyRefused as exc:
        refuse(str(exc))
    written = dump_yaml(documents[0] if len(documents) == 1 else {"policies": documents})
    file.write_text(written, encoding="utf-8")
    say(
        f"{file}: the {document['scope']} document "
        + ("holds no dogwood set now" if clear else f"holds {path}, in {mode} mode")
        + "; the file's comments are not kept"
    )


@dogwood_app.command("assign")
def dogwood_assign(
    path: Optional[str] = typer.Argument(None, help="The Dogwood policy set (.dw); - reads it from stdin."),
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = typer.Option("", "--agent", help="An agent, by uid: its own layer's Shield document."),
    mode: str = Mode,
    clear: bool = typer.Option(False, "--clear", help="Remove the dogwood set of the layer's Shield document."),
    yes: bool = Yes,
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the change and keep nothing."),
    iam_url: str = IamUrl,
) -> None:
    """Put a set into the Shield document of an organization, a team or an agent on Datalayer."""
    if me:
        refuse("a person's own layer holds no Shield document: assign the set to --org, --team or --agent")
    if bool(path) == clear:
        refuse("name the set to assign, or --clear to remove the layer's set; not both, not neither")
    section = None if clear else _section(_text(str(path)), mode)
    parsed = None if section is None else _parsed(section["policies"], str(path))
    layers = _layers(iam_url)
    layer = _read(layers, _target(layers, False, org, team, agent))
    scope = layer.subject.scope
    rules = dict(layer.rules)
    shield = dict(rules.get("shield") or {"scope": SHIELD_SCOPE[scope]})
    if section is None:
        if "dogwood" not in shield:
            refuse(f"the Shield document of the {scope} {layer.subject.label} holds no dogwood set", 1)
        shield.pop("dogwood")
    else:
        shield["dogwood"] = section
    kept = sorted(key for key in shield if key not in ("scope", "dogwood"))
    say(
        f"the Shield document of the {scope} {layer.subject.label}: "
        + (
            "its dogwood set removed"
            if parsed is None
            else f"the dogwood set {path} ({len(parsed.policies)} policies, {len(parsed.temporal_policies)} temporal), "
            f"in {mode} mode"
        )
        + (f"; kept as they were: {', '.join(kept)}" if kept else "")
    )
    if set(shield) == {"scope"}:
        rules.pop("shield", None)  # a Shield document saying nothing but its scope narrows nothing
    else:
        rules["shield"] = shield
    _keep(layers, layer, rules, yes=yes, dry_run=dry_run)


__all__ = ["dogwood_app"]
