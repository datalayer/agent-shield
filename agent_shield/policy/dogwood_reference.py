# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Dogwood's reference interpreter, when it is there: for checking and comparing, never for enforcing.

Two ways to it, both optional:

- the **binding**, ``agent_shield_dogwood`` (the distribution
  ``datalayer-agent-shield-dogwood``), which holds one release of the
  interpreter and runs it in this process;
- the **CLI**, the ``dogwood`` binary, run as a command over files.

A session is decided by the Shield's own evaluator (``temporal.py``) whether or
not either is installed. Dogwood's README says its interpreter is not intended
for production use, and it keeps the history it is given without authenticating
it. Here it says what the language means: whether a set is one, and what a trace
decides.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from .dogwood_trace import AGENTCORE_EVENT_SCHEMA, TraceRefused, Verdict

#: The distribution that holds the binding.
BINDING = "datalayer-agent-shield-dogwood"


class ReferenceMissing(RuntimeError):
    """Neither the binding nor the CLI is installed, said in a sentence."""


class EventsLeftOut(TraceRefused):
    """Dogwood did not read every event of a trace, so its verdicts are over another history."""


@dataclass(frozen=True)
class Finding:
    """One thing Dogwood says about a set, and where it stands in its text."""

    severity: str
    message: str
    #: The text the position is in (``policies``, ``policy_schema``…); none when Dogwood gives no position.
    source: str | None = None
    line: int | None = None
    column: int | None = None

    def sentence(self) -> str:
        """The finding on one line, its position first."""
        message = " ".join(self.message.split())
        if self.line is None:
            return message
        where = "" if self.source in (None, "policies") else f"{self.source} "
        return f"{where}line {self.line}, column {self.column}: {message}"


def binding() -> ModuleType | None:
    """The binding's module, or ``None`` when it is not installed."""
    try:
        import agent_shield_dogwood
    except ImportError:
        return None
    return agent_shield_dogwood


def event_schema_for(text: str) -> str | None:
    """The event schema a set or a trace needs: AgentCore's when it names AgentCore's fields, else Dogwood's own."""
    return AGENTCORE_EVENT_SCHEMA if "eventPrincipal" in text or "eventResource" in text else None


class Reference:
    """Dogwood's interpreter, through the binding or through its CLI.

    Parameters
    ----------
    binary : str, optional
        Dogwood's CLI, by name or path. Without it the binding is used, else
        ``dogwood`` on ``PATH``.

    Raises
    ------
    ReferenceMissing
        When the CLI named is not found, or when there is neither.
    """

    def __init__(self, binary: str | None = None) -> None:
        self.module = None if binary else binding()
        self.binary = None if self.module else shutil.which(binary or "dogwood")
        if self.module is None and self.binary is None:
            missing = f"Dogwood's CLI {binary!r} is not found" if binary else "Dogwood's reference is not installed"
            raise ReferenceMissing(
                f"{missing}: pip install {BINDING}, or build the CLI in a Dogwood checkout with "
                "`cargo build -p dogwood-cli` and pass --dogwood-bin"
            )

    @property
    def name(self) -> str:
        """Which Dogwood answers, for a sentence."""
        return f"Dogwood {self.module.DOGWOOD_VERSION} (the binding)" if self.module else f"Dogwood ({self.binary})"

    # -- a set -----------------------------------------------------------------------------------

    def check(self, policies: str, schema: str | None = None, event_schema: str | None = None) -> list[Finding]:
        """What Dogwood finds in a set: its syntax, and its types when the Cedar schema is given."""
        if self.module is not None:
            found = self.module.check(policies, policy_schema=schema, event_schema=event_schema)
            return [Finding(d.severity, d.message, d.source, d.line, d.column) for d in found.diagnostics]
        command = ["check-parse"] if schema is None else ["validate"]
        files = {"policy.dw": policies, "schema.cedarschema": schema, "events.dwschema": event_schema}
        done = self._run(command, files)
        report = _json(done.stdout) or _json(done.stderr)
        if report is None:
            raise TraceRefused(f"Dogwood answered something that is not its report: {_said(done)!r}")
        if done.returncode and "message" in report:
            # With a schema beside the set, the CLI does not say which of the two an error's position is in.
            text = policies if schema is None else None
            return [_finding(one, text) for one in (report, *report.get("related", []))]
        return [_finding(one, policies) for one in (*report.get("errors", []), *report.get("warnings", []))]

    # -- a trace ---------------------------------------------------------------------------------

    def replay(self, policies: str, trace: str, schema: str, event_schema: str | None = None) -> list[Verdict]:
        """Dogwood's verdict at each request of a trace.

        A decision with an evaluation error is a deny by no rule, the rule Dogwood
        gives its own bindings and the Shield's; its CLI prints Cedar's decision
        with the error beside it.

        Raises
        ------
        TraceRefused
            When Dogwood refuses the inputs; ``EventsLeftOut`` when an event does not conform to the
            event schema, which Dogwood leaves out of the history and the Shield does not check.
        """
        if self.module is not None:
            try:
                report = self.module.replay(policies, trace, schema, event_schema=event_schema)
            except (self.module.DogwoodError, self.module.InputTooLarge) as refused:
                raise TraceRefused(f"Dogwood refuses the inputs: {refused}") from None
            _all_kept([(one.position, one.timestamp, one.reason) for one in report.rejected])
            return [Verdict(v.timestamp, v.index, v.allowed, v.rules, v.errors) for v in report.verdicts]
        files = {"policy.dw": policies, "schema.cedarschema": schema, "events.dwschema": event_schema}
        done = self._run(["replay"], {**files, "trace.log": trace})
        if done.returncode != 0:
            raise TraceRefused(f"Dogwood refuses the inputs (exit {done.returncode}): {_said(done)}")
        return verdicts_of_json(done.stdout)

    def _run(self, command: list[str], files: dict[str, str | None]) -> subprocess.CompletedProcess[str]:
        options = {
            "schema.cedarschema": "--policy-schema",
            "events.dwschema": "--event-schema",
            "trace.log": "--trace",
        }
        with tempfile.TemporaryDirectory(prefix="dogwood-") as folder:
            words = [str(self.binary), *command, str(Path(folder, "policy.dw")), "--format", "json"]
            for name, text in files.items():
                if text is None:
                    continue
                path = Path(folder, name)
                path.write_text(text, encoding="utf-8")
                if name in options:
                    words += [options[name], str(path)]
            return subprocess.run(words, capture_output=True, text=True, check=False)  # noqa: S603 - the caller's binary


def _said(done: subprocess.CompletedProcess[str]) -> str:
    return (done.stdout + done.stderr).strip().replace("\n", " ")[:600]


def _json(text: str) -> dict[str, Any] | None:
    try:
        found = json.loads(text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _finding(report: dict[str, Any], policies: str | None) -> Finding:
    """A diagnostic of the CLI's JSON, its labels byte offsets in the set when it is given."""
    labels = report.get("labels") or []
    severity, message = str(report.get("severity", "error")), str(report.get("message", ""))
    if not labels or policies is None:
        return Finding(severity, message)
    before = policies.encode()[: int(labels[0]["start"])].decode(errors="ignore")
    return Finding(severity, message, "policies", before.count("\n") + 1, len(before.rpartition("\n")[2]) + 1)


def _all_kept(rejected: Sequence[tuple[int, int, str]]) -> None:
    """A verdict over a history with a hole in it compares nothing: the first event left out is the refusal."""
    if rejected:
        position, timestamp, reason = rejected[0]
        raise EventsLeftOut(
            f"Dogwood leaves {len(rejected)} event{'' if len(rejected) == 1 else 's'} of the trace out, the first "
            f"the event {position}, @{timestamp}: {reason}"
        )


def verdicts_of_json(text: str) -> list[Verdict]:
    """The verdicts ``dogwood replay --format json`` wrote."""
    try:
        report = json.loads(text)
        _all_kept([(r["position"], r["timestamp"], r["reason"]) for r in report.get("rejected", [])])
        verdicts: list[Verdict] = []
        for n, one in enumerate(report["verdicts"]):
            errors = tuple(str(error) for error in one.get("errors", ()))
            rules = () if errors else tuple(sorted(one.get("determining_rules", ())))
            verdicts.append(
                Verdict(
                    int(one["timestamp"]), one.get("index", n), one["verdict"] == "allow" and not errors, rules, errors
                )
            )
        return verdicts
    except TraceRefused:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise TraceRefused(f"Dogwood answered something that is not its verdicts: {text[:200]!r}") from None


__all__ = [
    "BINDING",
    "EventsLeftOut",
    "Finding",
    "Reference",
    "ReferenceMissing",
    "binding",
    "event_schema_for",
    "verdicts_of_json",
]
