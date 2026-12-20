# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""``agent-shield aarm``: verify, from a terminal, what AARM asks of the Shield.

- ``selftest`` runs AARM's twenty-one conformance tests against this Shield;
- ``status`` says what is in force here: the key, the log, what waits;
- ``verify`` verifies a log of receipts offline, from the public key alone;
- ``receipts`` lists the latest decisions;
- ``key`` prints the public key a verifier needs;
- ``deferrals`` and ``resolve`` are a resolver's side of a suspended action.
"""

from __future__ import annotations

import getpass
import json
from pathlib import Path
from typing import Any

import typer

from . import selftest as selftest_module
from .deferral import DeferralError, FileDeferrals
from .receipts import (
    LocalSigner,
    ReceiptLog,
    b64,
    default_key_path,
    default_receipts_path,
    public_keys,
    publish_key,
    unb64,
    verify,
)

aarm_app = typer.Typer(
    name="aarm",
    help="Run AARM's conformance tests, verify receipts, resolve what is suspended.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)

_MARK = {"pass": "✓", "fail": "✗", "na": "-"}


def _say(text: str) -> None:
    typer.echo(text)


@aarm_app.command("selftest")
def selftest(
    as_json: bool = typer.Option(
        False, "--json", help="The result as JSON: every test, and AARM's record per requirement."
    ),
    records: bool = typer.Option(False, "--records", help="Only AARM's records: {id, status, notes} per requirement."),
) -> None:
    """Run AARM's conformance tests against this Shield."""
    result = selftest_module.run()
    if records:
        _say(json.dumps(selftest_module.records(result), indent=2))
    elif as_json:
        _say(json.dumps(result, indent=2))
    else:
        for requirement in result["requirements"]:
            _say(f"{_MARK[requirement['status']]} {requirement['id']} {requirement['title']} ({requirement['level']})")
            for row in result["rows"]:
                if row["req"] == requirement["id"]:
                    _say(f"    {_MARK[row['status']]} {row['test']}: {row['notes']}")
        _say("")
        level = result["level"] or "no AARM level"
        _say(f"{result['passed']} of {result['tests']} tests passed: {level}.")
        _say("This verifies the mediator. `agent-shield aarm status` says what is in force on this machine.")
    if result["passed"] != result["tests"]:
        raise typer.Exit(1)


def _keys(key: str | None, keys_file: Path | None) -> dict[str, bytes]:
    found = public_keys(path=keys_file) if keys_file else public_keys()
    if key:
        key_id, _, value = key.partition("=")
        if not value:
            raise typer.BadParameter("a key is given as <key id>=<base64 public key>")
        found[key_id] = unb64(value)
    return found


@aarm_app.command("verify")
def verify_log(
    path: Path | None = typer.Argument(None, help="The receipts, one JSON per line; the Shield's own log by default."),
    key: str | None = typer.Option(None, "--key", help="<key id>=<base64 public key> of the agent that signed."),
    keys_file: Path | None = typer.Option(None, "--keys", help="A JSON file of public keys, {key id: base64}."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Verify a log of receipts offline: hashes, signatures and the chain."""
    target = path or default_receipts_path()
    if not target.is_file():
        _say(f"There is no log of receipts at {target}.")
        raise typer.Exit(2)
    rows = ReceiptLog(target).rows()
    result = verify(rows, _keys(key, keys_file))
    if as_json:
        _say(json.dumps(result.to_json(), indent=2))
    elif result.ok:
        _say(f"✓ {result.receipts} receipts verify: none was changed, removed or reordered.")
        _say(f"  signed by {', '.join(result.keys) or 'no key'}; the chain's head is {result.head[:16]}…")
    else:
        _say(f"✗ {len(result.problems)} problems in {result.receipts} receipts:")
        for problem in result.problems[:50]:
            _say(f"  - {problem}")
    if not result.ok:
        raise typer.Exit(1)


@aarm_app.command("receipts")
def receipts(
    last: int = typer.Option(20, "--last", "-n", help="How many of the latest."),
    path: Path | None = typer.Option(None, "--path"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List the latest decisions, as their receipts say them."""
    rows = ReceiptLog(path or default_receipts_path()).rows(last=last)
    if as_json:
        _say(json.dumps(rows, indent=2))
        return
    if not rows:
        _say("No receipt yet: nothing was decided through the mediator on this machine.")
        return
    for row in rows:
        action = row.get("action") or {}
        _say(
            f"{row.get('seq'):>6}  {row.get('ts')}  {row.get('decision'):<8} {action.get('class') or '-':<8} {row.get('reason')}"
        )


@aarm_app.command("key")
def key(
    publish: bool = typer.Option(False, "--publish", help="Also write it to the keys file a verifier reads."),
) -> None:
    """Print the public key of this machine's agent, for a verifier."""
    signer = LocalSigner()
    _say(f"{signer.key_id}={b64(signer.public_key())}")
    if publish:
        _say(f"written to {publish_key(signer)}")


@aarm_app.command("deferrals")
def deferrals(as_json: bool = typer.Option(False, "--json")) -> None:
    """List the actions suspended on this machine, waiting for a resolver."""
    rows = FileDeferrals().pending()
    if as_json:
        _say(json.dumps(rows, indent=2))
        return
    if not rows:
        _say("Nothing is suspended.")
        return
    for row in rows:
        _say(f"{row['id']}  {row.get('class') or '-':<8} {row['title']} — {row['reason']} (until {row['expires_at']})")


@aarm_app.command("resolve")
def resolve(
    deferral_id: str = typer.Argument(..., help="The deferral's id, from `agent-shield aarm deferrals`."),
    outcome: str = typer.Argument(..., help="allow or deny."),
    by: str | None = typer.Option(None, "--by", help="Who resolves it; this account by default."),
    note: str | None = typer.Option(None, "--note", help="Why."),
) -> None:
    """Resolve a suspended action, allow or deny."""
    try:
        row = FileDeferrals().resolve(deferral_id, outcome, by=by or getpass.getuser(), method="cli", note=note)
    except DeferralError as error:
        _say(str(error))
        raise typer.Exit(2) from error
    _say(f"{row['title']}: resolved {row['resolution']['outcome']} by {row['resolution']['by']}.")


@aarm_app.command("status")
def status(as_json: bool = typer.Option(False, "--json")) -> None:
    """Show the agent's key, the log of receipts and what waits."""
    key_path = default_key_path()
    log = ReceiptLog()
    rows = log.rows()
    keys = public_keys()
    signer = LocalSigner() if key_path.is_file() else None
    if signer is not None:
        keys[signer.key_id] = signer.public_key()
    verification = verify(rows, keys) if rows else None
    decisions: dict[str, int] = {}
    for row in rows:
        decisions[str(row.get("decision"))] = decisions.get(str(row.get("decision")), 0) + 1
    found = {
        "key_id": signer.key_id if signer else None,
        "key_path": str(key_path),
        "receipts_path": str(log.path),
        "receipts": len(rows),
        "decisions": decisions,
        "verified": verification.ok if verification else None,
        "problems": list(verification.problems) if verification else [],
        "pending_deferrals": len(FileDeferrals().pending()),
    }
    if as_json:
        _say(json.dumps(found, indent=2))
        return
    _say(f"Agent key      {found['key_id'] or 'none yet: made at the first decision'} ({key_path})")
    _say(f"Receipts       {len(rows)} in {log.path}")
    if decisions:
        _say("               " + ", ".join(f"{n} {d}" for d, n in sorted(decisions.items())))
    if verification is not None:
        _say("Chain          " + ("verified" if verification.ok else f"BROKEN: {verification.problems[0]}"))
    _say(f"Suspended      {found['pending_deferrals']} waiting for a resolver")
    _say("Conformance    run `agent-shield aarm selftest`")


@aarm_app.command("components")
def components(
    as_json: bool = typer.Option(False, "--json", help="The seven components as JSON: tests and state."),
    no_tests: bool = typer.Option(False, "--no-tests", help="Only the state of this machine: do not run the tests."),
) -> None:
    """Show AARM's seven components: what each does, its tests and its state."""
    from . import components as components_module
    from .export import export_state

    key_path = default_key_path()
    rows = ReceiptLog().rows()
    keys = public_keys()
    signer = LocalSigner() if key_path.is_file() else None
    if signer is not None:
        keys[signer.key_id] = signer.public_key()
    verification = verify(rows, keys) if rows else None
    state = components_module.state_of(
        rows,
        verified=verification.ok if verification else None,
        problems=list(verification.problems) if verification else [],
        key_id=signer.key_id if signer else None,
        pending_deferrals=len(FileDeferrals().pending()),
        exporters=export_state(),
    )
    result = components_module.report(None if no_tests else selftest_module.run(), state)
    if as_json:
        _say(json.dumps(result, indent=2))
    else:
        for row in result["components"]:
            _say(f"{_MARK[row['status']]} {row['name']} ({', '.join(row['requirements'])})")
            _say(f"    {row['does']}")
            for test in row["tests"]:
                _say(f"    {_MARK[test['status']]} {test['req']} {test['test']}")
            for line in _state_lines(row["id"], row["state"]):
                _say(f"    · {line}")
        if not no_tests:
            _say("")
            _say(f"{result['passed']} of {len(result['components'])} components pass their tests.")
    if any(row["status"] == "fail" for row in result["components"]):
        raise typer.Exit(1)


def _state_lines(component: str, state: dict[str, Any]) -> list[str]:  # noqa: C901
    """A component's state in sentences."""
    if component == "mediation":
        lines = [
            f"{state['actions']} actions mediated" + (f", the last at {state['last_at']}" if state["last_at"] else "")
        ]
        if state["refused_undecided"]:
            lines.append(f"{state['refused_undecided']} refused because they could not be decided or recorded")
        return lines
    if component == "context":
        lines = [f"{state['sessions']} sessions in the log"]
        if state["last_session_entries"] is not None:
            labels = ", ".join(state["last_session_labels"]) or "no label"
            lines.append(f"the last session's chain holds {state['last_session_entries']} entries ({labels})")
        return lines
    if component == "policy":
        said = ", ".join(f"{n} {d}" for d, n in sorted(state["decisions"].items())) or "no decision yet"
        classed = ", ".join(f"{n} {c.replace('_', ' ')}" for c, n in state["classifications"].items() if n)
        return [said, *([classed] if classed else [])]
    if component == "approval":
        return [
            f"{state['asked']} asked: {state['approved']} approved, {state['refused']} refused, "
            f"{state['timed_out']} left unanswered, {state['waiting']} waiting"
        ]
    if component == "deferral":
        return [f"{state['suspended']} suspended: {state['resolved']} resolved, {state['waiting']} waiting"]
    if component == "receipts":
        chain = "no receipt yet" if state["verified"] is None else "verified" if state["verified"] else "BROKEN"
        return [f"{state['receipts']} receipts, chain {chain}, key {state['key_id'] or 'made at the first decision'}"]
    if component == "telemetry":
        lines = []
        for exporter in state["exporters"] or []:
            if exporter["kind"] == "opentelemetry":
                lines.append("OpenTelemetry: " + ("exporting" if exporter["active"] else "no provider in this process"))
            else:
                failed = f", {exporter['failed']} failed ({exporter['last_error']})" if exporter.get("failed") else ""
                said = f"{exporter['kind']} {exporter['destination']} ({exporter.get('format', 'shield')})"
                lines.append(f"{said}: {exporter['delivered']} delivered{failed}")
        return lines
    return []


__all__ = ["aarm_app"]
