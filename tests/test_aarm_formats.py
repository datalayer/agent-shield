# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A receipt's event in the format a SIEM parses: OCSF, ECS and CEF (AARM R8)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from agent_shield.__version__ import __version__
from agent_shield.aarm import formats
from agent_shield.aarm.export import (
    EXPORT_FILE,
    EXPORT_FORMAT,
    FileExporter,
    HttpExporter,
    configured_exporters,
    export_state,
)

AT = datetime(2026, 12, 9, 10, 30, 0, 250000, tzinfo=timezone.utc)
MILLIS = int(AT.timestamp() * 1000)


def row(decision: str = "DENY", **more: object) -> dict[str, object]:
    return {
        "event": "receipt",
        "ts": AT.isoformat(timespec="milliseconds"),
        "receipt": "r-1",
        "seq": 7,
        "session": "s-1",
        "decision": decision,
        "classification": "forbidden",
        "decided_by": "organization",
        "kind": "execute",
        "class": "shell",
        "tool": "bash",
        "agent": "agent-1",
        "key_id": "k-1",
        "requester": "user:alice",
        "policy_hash": "p" * 8,
        "prev": "0" * 8,
        "hash": "h" * 8,
        "reason": "rm -rf is refused by the organization",
        "host": "gateway",
        **more,
    }


def test_the_shields_own_event_is_the_row_with_its_schema() -> None:
    event = json.loads(formats.line_of(row()))
    assert event["schema"] == formats.SCHEMA == "datalayer.shield.aarm.receipt/1"
    assert event["decision"] == "DENY" and event["ts"].startswith("2026-12-09T10:30:00.250")


def test_an_ocsf_event_is_an_api_activity_with_the_action_and_the_disposition() -> None:
    event = json.loads(formats.line_of(row(), "ocsf"))
    # The class, its category and the type computed from them (class * 100 + activity).
    assert (event["class_uid"], event["category_uid"], event["activity_id"], event["type_uid"]) == (6003, 6, 99, 600399)
    assert event["activity_name"] == "execute"
    # Every attribute the class requires.
    for required in (
        "time",
        "metadata",
        "type_uid",
        "activity_id",
        "src_endpoint",
        "actor",
        "category_uid",
        "api",
        "severity_id",
        "class_uid",
    ):
        assert required in event, required
    assert event["time"] == MILLIS
    assert event["metadata"]["version"] == "1.10.0"
    assert event["metadata"]["product"] == {"name": "Agent Shield", "vendor_name": "Datalayer", "version": __version__}
    assert event["metadata"]["profiles"] == ["security_control", "ai_operation"]
    assert (event["metadata"]["uid"], event["metadata"]["sequence"], event["metadata"]["correlation_uid"]) == (
        "r-1",
        7,
        "s-1",
    )
    assert (event["action_id"], event["action"], event["disposition_id"], event["disposition"]) == (
        2,
        "Denied",
        2,
        "Blocked",
    )
    assert event["severity_id"] == 3
    assert event["actor"] == {
        "app_name": "gateway",
        "user": {"uid": "alice", "type": "user"},
        "session": {"uid": "s-1"},
    }
    assert event["api"] == {"operation": "bash", "service": {"name": "gateway"}, "request": {"uid": "r-1"}}
    assert event["src_endpoint"] == {"svc_name": "gateway"}
    assert event["ai_agent"] == {"uid": "agent-1"}
    assert event["ai_capability"] == {"name": "bash", "type_id": 1, "type": "Tool"}
    assert event["policy"] == {"uid": "p" * 8, "is_applied": True}
    assert event["message"] == event["status_detail"] == "rm -rf is refused by the organization"
    # What OCSF has no attribute for is kept, under unmapped.
    kept = event["unmapped"]["aarm"]
    assert kept["classification"] == "forbidden" and kept["hash"] == "h" * 8 and kept["prev"] == "0" * 8
    assert kept["key_id"] == "k-1" and kept["class"] == "shell" and kept["decision"] == "DENY"


@pytest.mark.parametrize(
    ("decision", "action", "disposition", "kind", "outcome", "severity"),
    [
        ("ALLOW", (1, "Allowed"), (1, "Allowed"), "allowed", "success", 1),
        ("DENY", (2, "Denied"), (2, "Blocked"), "denied", "failure", 6),
        ("MODIFY", (4, "Modified"), (99, "Modified"), "allowed", "success", 3),
        ("STEP_UP", (99, "Step up"), (23, "Challenge"), "info", "unknown", 4),
        ("DEFER", (99, "Deferred"), (14, "Delayed"), "info", "unknown", 4),
    ],
)
def test_the_five_decisions_in_each_format(decision, action, disposition, kind, outcome, severity) -> None:
    ocsf = formats.ocsf_event(row(decision))
    assert (ocsf["action_id"], ocsf["action"]) == action
    assert (ocsf["disposition_id"], ocsf["disposition"]) == disposition
    ecs = formats.ecs_event(row(decision))
    assert ecs["event"]["type"] == [kind] and ecs["event"]["outcome"] == outcome
    assert ecs["event"]["action"] == "aarm-" + decision.lower().replace("_", "-")
    cef = formats.cef_line(row(decision))
    assert cef.split("|")[4] == f"aarm.{decision}" and cef.split("|")[6] == str(severity)
    assert f" act={decision} outcome={outcome} " in cef


def test_an_ecs_event_is_an_api_event_with_the_agent_and_the_tool() -> None:
    event = json.loads(formats.line_of(row(), "ecs"))
    assert event["@timestamp"] == "2026-12-09T10:30:00.250+00:00"
    assert event["ecs"] == {"version": "9.6.0"}
    assert event["event"] == {
        "kind": "event",
        "category": ["api"],
        "type": ["denied"],
        "action": "aarm-deny",
        "outcome": "failure",
        "provider": "agent-shield",
        "module": "agent_shield",
        "dataset": "agent_shield.aarm",
        "id": "r-1",
        "reason": "rm -rf is refused by the organization",
        "hash": "h" * 8,
        "sequence": 7,
    }
    assert event["message"] == "rm -rf is refused by the organization"
    assert event["user"] == {"id": "alice"} and event["related"] == {"user": ["alice"]}
    assert event["rule"] == {"ruleset": "organization"}
    assert event["gen_ai"] == {"agent": {"id": "agent-1"}, "tool": {"name": "bash"}}
    assert event["service"] == {"name": "gateway", "type": "agent-shield"}
    assert event["observer"] == {"vendor": "Datalayer", "product": "Agent Shield", "version": __version__}
    kept = event["datalayer"]["shield"]["aarm"]
    assert kept["classification"] == "forbidden" and kept["policy_hash"] == "p" * 8 and kept["prev"] == "0" * 8


def test_a_cef_line_has_the_standards_header_and_its_keys() -> None:
    line = formats.line_of(row(), "cef")
    assert "\n" not in line
    header = line.split("|", 7)
    assert header[:7] == ["CEF:0", "Datalayer", "Agent Shield", __version__, "aarm.DENY", "Action denied", "6"]
    extension = header[7]
    for said in (
        f"rt={MILLIS}",
        "act=DENY",
        "outcome=failure",
        "externalId=r-1",
        "reason=forbidden",
        "msg=rm -rf is refused by the organization",
        "cat=shell",
        "destinationServiceName=bash",
        "suid=alice",
        "deviceProcessName=gateway",
        "cn1=7 cn1Label=sequence",
        "cs1=s-1 cs1Label=session",
        "cs2=agent-1 cs2Label=agent",
        "cs3=pppppppp cs3Label=policyHash",
        "cs4=hhhhhhhh cs4Label=receiptHash",
        "cs5=00000000 cs5Label=previousReceiptHash",
        "cs6=organization cs6Label=decidedBy",
    ):
        assert said in extension, said


def test_cef_escapes_what_the_standard_says() -> None:
    line = formats.cef_line(row(reason="a=b \\ c | d\nsecond line", tool="x=y"))
    # In an extension: the equal sign and the backslash, a new line as \n; a pipe as it is.
    assert "msg=a\\=b \\\\ c | d\\nsecond line" in line
    assert "destinationServiceName=x\\=y" in line
    assert "\n" not in line
    # In the header: the pipe and the backslash.
    assert formats._cef_header("a|b\\c") == "a\\|b\\\\c"


def test_a_row_without_a_time_or_with_an_unknown_decision_is_refused() -> None:
    without = row()
    del without["ts"]
    for name in ("ocsf", "ecs", "cef"):
        with pytest.raises(formats.FormatError, match="no time"):
            formats.line_of(without, name)
        with pytest.raises(formats.FormatError, match="five decisions"):
            formats.line_of(row("MAYBE"), name)
    # The Shield's own event is the row as it is.
    assert json.loads(formats.line_of(without))["receipt"] == "r-1"


def test_an_unknown_format_is_refused_when_the_exporters_are_made(tmp_path) -> None:
    with pytest.raises(ValueError, match="splunk is not an event format"):
        formats.known("splunk")
    with pytest.raises(ValueError, match="not an event format"):
        configured_exporters({EXPORT_FILE: str(tmp_path / "e.log"), EXPORT_FORMAT: "splunk"})
    assert formats.known(None) == formats.known("") == "shield"
    assert formats.known(" OCSF ") == "ocsf"


def test_the_exporters_write_the_format_named(tmp_path) -> None:
    made = configured_exporters({EXPORT_FILE: str(tmp_path / "siem" / "aarm.cef"), EXPORT_FORMAT: "cef"})
    assert [exporter.format for exporter in made] == ["cef"]
    made[0](row())
    assert (tmp_path / "siem" / "aarm.cef").read_text(encoding="utf-8").startswith("CEF:0|Datalayer|Agent Shield|")
    assert export_state(made)[1]["format"] == "cef"

    posts: list[tuple[bytes, dict[str, str]]] = []
    exporter = HttpExporter(
        "https://siem.example/in", post=lambda url, body, headers: posts.append((body, dict(headers))), format="ocsf"
    )
    exporter(row("ALLOW"))
    exporter.flush()
    assert json.loads(posts[0][0])["class_uid"] == 6003 and posts[0][1]["Content-Type"] == "application/json"
    lines = HttpExporter("https://siem.example/in", post=lambda *said: None, format="cef")
    assert lines._headers["Content-Type"] == "text/plain; charset=utf-8"

    # A row a format cannot say is counted, and nothing is written.
    strict = FileExporter(tmp_path / "strict.json", format="ecs")
    with pytest.raises(formats.FormatError):
        strict(row("MAYBE"))
    assert strict.counts.to_json()["failed"] == 1 and not (tmp_path / "strict.json").exists()


def test_a_mediators_receipts_go_out_in_the_format(tmp_path) -> None:
    from tests.test_aarm_components import CONTEXT, RULES, action, mediator

    exporter = FileExporter(tmp_path / "out.ocsf.json", format="ocsf")
    m = mediator(tmp_path, exporters=(exporter,))
    m.evaluate(action("read", "read", "Read a", path="a", inside=True), CONTEXT, [RULES])
    events = [json.loads(line) for line in (tmp_path / "out.ocsf.json").read_text().splitlines()]
    assert len(events) == 1 and exporter.counts.to_json() == {"delivered": 1, "failed": 0, "last_error": None}
    event = events[0]
    assert (event["class_uid"], event["action"], event["disposition"]) == (6003, "Allowed", "Allowed")
    # The receipt's own time, and its place in the chain.
    assert event["time"] > 0 and event["unmapped"]["aarm"]["hash"] and event["metadata"]["uid"]
