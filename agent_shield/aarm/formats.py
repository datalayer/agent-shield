# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A receipt's event in the format a SIEM already parses: OCSF, ECS or CEF (AARM R8).

An exporter writes one event per receipt (:mod:`.export`). By default it is
the Shield's own JSON (``shield``); ``AGENT_SHIELD_AARM_EXPORT_FORMAT`` names
another one:

=========  ====================================================================
``ocsf``   Open Cybersecurity Schema Framework 1.10.0: an **API Activity**
           event (class 6003) with the ``security_control`` profile (the
           action and the disposition) and the ``ai_operation`` profile (the
           agent and the tool).
``ecs``    Elastic Common Schema 9.6.0: an ``api`` event, ``allowed`` or
           ``denied``, with the agent and the tool under ``gen_ai``.
``cef``    ArcSight Common Event Format, one ``CEF:0`` line with keys of the
           standard's dictionary.
=========  ====================================================================

The five decisions, in each format:

=========  ===================  ===================  ==================  =========  ===
Decision   OCSF action          OCSF disposition     ECS type, outcome   CEF act    Sev
=========  ===================  ===================  ==================  =========  ===
ALLOW      1 Allowed            1 Allowed            allowed, success    ALLOW      1
DENY       2 Denied             2 Blocked            denied, failure     DENY       6
MODIFY     4 Modified           99 Modified          allowed, success    MODIFY     3
STEP_UP    99 Step up           23 Challenge         info, unknown       STEP_UP    4
DEFER      99 Deferred          14 Delayed           info, unknown       DEFER      4
=========  ===================  ===================  ==================  =========  ===

What a format has no field for — the class of the action, the hash chain, the
signing key, the drift — is kept under the format's own place for it:
``unmapped`` in OCSF, ``datalayer.shield.aarm`` in ECS, the custom strings
(``cs1``…``cs6``) in CEF. Nothing is dropped and nothing is added: an event
carries what the receipt's telemetry row does, never an output.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from agent_shield.__version__ import __version__

#: The Shield's own event, the default.
SHIELD = "shield"
OCSF = "ocsf"
ECS = "ecs"
CEF = "cef"

#: The event's schema in the Shield's own format: what a SIEM's parser keys on.
SCHEMA = "datalayer.shield.aarm.receipt/1"

OCSF_VERSION = "1.10.0"
ECS_VERSION = "9.6.0"

VENDOR = "Datalayer"
PRODUCT = "Agent Shield"

#: OCSF's API Activity class, in the Application Activity category; the activity is "Other", named by the action's kind.
OCSF_CLASS_UID = 6003
OCSF_CATEGORY_UID = 6
OCSF_ACTIVITY_OTHER = 99

#: Decision → (action_id, action, disposition_id, disposition, severity_id) in OCSF.
OCSF_DECISIONS: dict[str, tuple[int, str, int, str, int]] = {
    "ALLOW": (1, "Allowed", 1, "Allowed", 1),
    "DENY": (2, "Denied", 2, "Blocked", 3),
    "MODIFY": (4, "Modified", 99, "Modified", 2),
    "STEP_UP": (99, "Step up", 23, "Challenge", 2),
    "DEFER": (99, "Deferred", 14, "Delayed", 2),
}

#: Decision → (event.type, event.outcome) in ECS.
ECS_DECISIONS: dict[str, tuple[str, str]] = {
    "ALLOW": ("allowed", "success"),
    "DENY": ("denied", "failure"),
    "MODIFY": ("allowed", "success"),
    "STEP_UP": ("info", "unknown"),
    "DEFER": ("info", "unknown"),
}

#: Decision → (name, severity 0-10) in CEF.
CEF_DECISIONS: dict[str, tuple[str, int]] = {
    "ALLOW": ("Action allowed", 1),
    "DENY": ("Action denied", 6),
    "MODIFY": ("Action modified", 3),
    "STEP_UP": ("Action held for an approval", 4),
    "DEFER": ("Action deferred", 4),
}

#: The row's keys each format has a field for; the rest goes to the format's place for what it does not know.
MAPPED = frozenset(
    {"event", "receipt", "seq", "session", "decision", "tool", "agent", "requester", "reason", "ts", "host"}
)


class FormatError(ValueError):
    """A receipt's row a format cannot say: no time, or a decision AARM does not have."""


def _decision(row: Mapping[str, Any]) -> str:
    decision = str(row.get("decision") or "")
    if decision not in OCSF_DECISIONS:
        raise FormatError(f"{decision or 'no decision'} is not one of AARM's five decisions")
    return decision


def _time(row: Mapping[str, Any]) -> datetime:
    said = row.get("ts")
    if not said:
        raise FormatError("the receipt's row has no time (ts)")
    at = datetime.fromisoformat(str(said))
    return at if at.tzinfo else at.replace(tzinfo=timezone.utc)


def _millis(at: datetime) -> int:
    return int(at.timestamp() * 1000)


def _requester(row: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The requester as (type, id): the row says them as ``type:id``."""
    said = row.get("requester")
    if not said:
        return None, None
    kind, _, uid = str(said).partition(":")
    return (kind or None, uid or None) if uid else (None, kind)


def _rest(row: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in row.items() if key not in MAPPED}


def _host(row: Mapping[str, Any]) -> str:
    return str(row.get("host") or "agent-shield")


def shield_event(row: Mapping[str, Any]) -> dict[str, Any]:
    """The Shield's own event: the row, its schema named."""
    return {"schema": SCHEMA, **dict(row)}


def ocsf_event(row: Mapping[str, Any]) -> dict[str, Any]:
    """The row as an OCSF 1.10.0 API Activity event (class 6003), profiles security_control and ai_operation."""
    decision = _decision(row)
    action_id, action, disposition_id, disposition, severity_id = OCSF_DECISIONS[decision]
    kind, uid = _requester(row)
    host = _host(row)
    operation = str(row.get("tool") or row.get("kind") or "action")
    actor: dict[str, Any] = {"app_name": host}
    if uid:
        actor["user"] = {"uid": uid, **({"type": kind} if kind else {})}
    if row.get("session"):
        actor["session"] = {"uid": row["session"]}
    event: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "class_name": "API Activity",
        "category_uid": OCSF_CATEGORY_UID,
        "category_name": "Application Activity",
        "activity_id": OCSF_ACTIVITY_OTHER,
        "activity_name": str(row.get("kind") or "action"),
        "type_uid": OCSF_CLASS_UID * 100 + OCSF_ACTIVITY_OTHER,
        "time": _millis(_time(row)),
        "severity_id": severity_id,
        "action_id": action_id,
        "action": action,
        "disposition_id": disposition_id,
        "disposition": disposition,
        "metadata": {
            "version": OCSF_VERSION,
            "profiles": ["security_control", "ai_operation"],
            "product": {"name": PRODUCT, "vendor_name": VENDOR, "version": __version__},
            "log_name": "aarm",
            "event_code": decision,
        },
        "actor": actor,
        "api": {"operation": operation, "service": {"name": host}},
        "src_endpoint": {"svc_name": host},
        "unmapped": {"aarm": {"decision": decision, **_rest(row)}},
    }
    if row.get("receipt"):
        event["metadata"]["uid"] = row["receipt"]
        event["api"]["request"] = {"uid": row["receipt"]}
    if row.get("seq") is not None:
        event["metadata"]["sequence"] = row["seq"]
    if row.get("session"):
        event["metadata"]["correlation_uid"] = row["session"]
    if row.get("reason"):
        event["message"] = row["reason"]
        event["status_detail"] = row["reason"]
    if row.get("agent"):
        event["ai_agent"] = {"uid": row["agent"]}
    if row.get("tool"):
        event["ai_capability"] = {"name": row["tool"], "type_id": 1, "type": "Tool"}
    if row.get("policy_hash"):
        event["policy"] = {"uid": row["policy_hash"], "is_applied": True}
    return event


def ecs_event(row: Mapping[str, Any]) -> dict[str, Any]:
    """The row as an ECS 9.6.0 event: category ``api``, type ``allowed``, ``denied`` or ``info``."""
    decision = _decision(row)
    kind, outcome = ECS_DECISIONS[decision]
    _, uid = _requester(row)
    described: dict[str, Any] = {
        "kind": "event",
        "category": ["api"],
        "type": [kind],
        "action": f"aarm-{decision.lower().replace('_', '-')}",
        "outcome": outcome,
        "provider": "agent-shield",
        "module": "agent_shield",
        "dataset": "agent_shield.aarm",
    }
    for key, field in (("receipt", "id"), ("reason", "reason"), ("hash", "hash"), ("seq", "sequence")):
        if row.get(key) is not None:
            described[field] = row[key]
    event: dict[str, Any] = {
        "@timestamp": _time(row).isoformat(timespec="milliseconds"),
        "ecs": {"version": ECS_VERSION},
        "event": described,
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": __version__},
        "service": {"name": _host(row), "type": "agent-shield"},
        "datalayer": {"shield": {"aarm": {"decision": decision, **_rest(row)}}},
    }
    if row.get("reason"):
        event["message"] = row["reason"]
    if uid:
        event["user"] = {"id": uid}
        event["related"] = {"user": [uid]}
    if row.get("decided_by"):
        event["rule"] = {"ruleset": row["decided_by"]}
    generated: dict[str, Any] = {}
    if row.get("agent"):
        generated["agent"] = {"id": row["agent"]}
    if row.get("tool"):
        generated["tool"] = {"name": row["tool"]}
    if generated:
        event["gen_ai"] = generated
    return event


def _cef_header(value: Any) -> str:
    """A header field: a backslash and a pipe escaped, on one line."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_value(value: Any) -> str:
    """An extension's value: a backslash and an equal sign escaped, a new line as ``\\n``."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\r", "\\n")
    )


#: The custom strings of a CEF line, in order: (the row's key, its label).
CEF_CUSTOM_STRINGS: tuple[tuple[str, str], ...] = (
    ("session", "session"),
    ("agent", "agent"),
    ("policy_hash", "policyHash"),
    ("hash", "receiptHash"),
    ("prev", "previousReceiptHash"),
    ("decided_by", "decidedBy"),
)


def cef_line(row: Mapping[str, Any]) -> str:
    """The row as one ``CEF:0`` line: the header, then keys of the standard's dictionary."""
    decision = _decision(row)
    name, severity = CEF_DECISIONS[decision]
    _, uid = _requester(row)
    header = "|".join(
        (
            "CEF:0",
            _cef_header(VENDOR),
            _cef_header(PRODUCT),
            _cef_header(__version__),
            _cef_header(f"aarm.{decision}"),
            _cef_header(name),
            str(severity),
        )
    )
    pairs: list[tuple[str, Any]] = [
        ("rt", _millis(_time(row))),
        ("act", decision),
        ("outcome", ECS_DECISIONS[decision][1]),
    ]
    for key, field in (
        ("receipt", "externalId"),
        ("classification", "reason"),
        ("reason", "msg"),
        ("class", "cat"),
        ("tool", "destinationServiceName"),
    ):
        if row.get(key) is not None:
            pairs.append((field, row[key]))
    if uid:
        pairs.append(("suid", uid))
    pairs.append(("deviceProcessName", _host(row)))
    if row.get("seq") is not None:
        pairs.extend((("cn1", row["seq"]), ("cn1Label", "sequence")))
    for index, (key, label) in enumerate(CEF_CUSTOM_STRINGS, start=1):
        if row.get(key) is not None:
            pairs.extend(((f"cs{index}", row[key]), (f"cs{index}Label", label)))
    return header + "|" + " ".join(f"{key}={_cef_value(value)}" for key, value in pairs)


def _json(event: Mapping[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"))


#: Each format: how a row is said on one line, and the content type of that line.
FORMATS: dict[str, tuple[Callable[[Mapping[str, Any]], str], str]] = {
    SHIELD: (lambda row: _json(shield_event(row)), "application/json"),
    OCSF: (lambda row: _json(ocsf_event(row)), "application/json"),
    ECS: (lambda row: _json(ecs_event(row)), "application/json"),
    CEF: (cef_line, "text/plain; charset=utf-8"),
}


def known(name: str | None) -> str:
    """The format a name says, the Shield's own when none is named; an unknown one is refused."""
    said = (name or "").strip().lower() or SHIELD
    if said not in FORMATS:
        raise ValueError(f"{said} is not an event format: {', '.join(FORMATS)}")
    return said


def line_of(row: Mapping[str, Any], name: str = SHIELD) -> str:
    """A row as one line in the named format."""
    return FORMATS[known(name)][0](row)


def content_type_of(name: str = SHIELD) -> str:
    """The content type of a line in the named format."""
    return FORMATS[known(name)][1]


__all__ = [
    "CEF",
    "ECS",
    "ECS_VERSION",
    "FORMATS",
    "OCSF",
    "OCSF_VERSION",
    "SCHEMA",
    "SHIELD",
    "FormatError",
    "cef_line",
    "content_type_of",
    "ecs_event",
    "known",
    "line_of",
    "ocsf_event",
    "shield_event",
]
