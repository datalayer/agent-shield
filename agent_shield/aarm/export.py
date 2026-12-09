# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The telemetry exporter: every receipt as a structured event, where a SIEM or a SOAR reads it (AARM R8).

A receipt's telemetry form (:func:`.receipts.telemetry_row`) carries
identifiers, digests and the decision's sentence with secrets redacted —
never an output. The mediator hands it to its exporters after the receipt is written:

* OpenTelemetry, always (:func:`agent_shield.tracing.observe_receipt`): a
  span event and a count by decision, for a collector that forwards them;
* a **file** of JSON lines (:class:`FileExporter`), which a SIEM's agent
  tails — Splunk's forwarder, Elastic's Filebeat, a Wazuh agent;
* an **HTTP collector** (:class:`HttpExporter`): one JSON event per POST,
  with a bearer token — an HTTP event collector of a SIEM, a SOAR's webhook.

The environment names the two last ones (:func:`configured_exporters`):

=============================================  ==================================
``AGENT_SHIELD_AARM_EXPORT_FILE``              A path: one JSON event per line.
``AGENT_SHIELD_AARM_EXPORT_URL``               An ``https`` URL the events are posted to.
``AGENT_SHIELD_AARM_EXPORT_TOKEN``             Its bearer token.
``AGENT_SHIELD_AARM_EXPORT_TOKEN_HEADER``      The header that carries it (``Authorization``).
``AGENT_SHIELD_AARM_EXPORT_FORMAT``            ``shield`` (default), ``ocsf``, ``ecs`` or ``cef``.
=============================================  ==================================

The format is the event's shape (:mod:`.formats`): the Shield's own JSON, an
OCSF API Activity event, an ECS event, or a CEF line. A format the Shield
does not know is refused when the exporters are made, not at the first event.

Telemetry is a copy. The receipt is the record: an exporter that fails
never stops an action and never loses a receipt — it counts what it could
not deliver (:func:`export_state`), and the page that shows the exporter
says so.
"""

from __future__ import annotations

import fcntl
import logging
import os
import queue
import threading
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_shield.aarm.formats import SCHEMA, SHIELD, content_type_of, known, line_of, shield_event

logger = logging.getLogger(__name__)

EXPORT_FILE = "AGENT_SHIELD_AARM_EXPORT_FILE"
EXPORT_URL = "AGENT_SHIELD_AARM_EXPORT_URL"
EXPORT_TOKEN = "AGENT_SHIELD_AARM_EXPORT_TOKEN"  # noqa: S105
EXPORT_TOKEN_HEADER = "AGENT_SHIELD_AARM_EXPORT_TOKEN_HEADER"  # noqa: S105
EXPORT_FORMAT = "AGENT_SHIELD_AARM_EXPORT_FORMAT"

#: Events an HTTP exporter holds while its collector is slow; past it an event is dropped and counted.
QUEUE_SIZE = 1000


def event_of(row: Mapping[str, Any]) -> dict[str, Any]:
    """A telemetry row as the Shield's own event: the row, its schema named."""
    return shield_event(row)


@dataclass
class Counts:
    """What an exporter delivered and what it could not."""

    delivered: int = 0
    failed: int = 0
    last_error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def ok(self) -> None:
        with self.lock:
            self.delivered += 1

    def error(self, error: BaseException | str) -> None:
        with self.lock:
            self.failed += 1
            self.last_error = str(error)[:200]

    def to_json(self) -> dict[str, Any]:
        with self.lock:
            return {"delivered": self.delivered, "failed": self.failed, "last_error": self.last_error}


class FileExporter:
    """One event per line in its format, appended under a lock: what a SIEM's agent tails."""

    kind = "file"

    def __init__(self, path: Path | str, *, format: str = SHIELD) -> None:  # noqa: A002
        self.path = Path(path).expanduser()
        self.format = known(format)
        self.counts = Counts()

    @property
    def destination(self) -> str:
        return str(self.path)

    def __call__(self, row: Mapping[str, Any]) -> None:
        try:
            line = line_of(row, self.format)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                handle.write(line + "\n")
            self.counts.ok()
        except Exception as error:
            self.counts.error(error)
            raise


Post = Callable[[str, bytes, Mapping[str, str]], None]


def _post(url: str, body: bytes, headers: Mapping[str, str]) -> None:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
        if response.status >= 300:
            raise OSError(f"the collector answered {response.status}")


class HttpExporter:
    """One event per POST to a collector, in its format: a worker sends, the action never waits."""

    kind = "http"

    def __init__(
        self,
        url: str,
        *,
        token: str | None = None,
        token_header: str = "Authorization",  # noqa: S107
        post: Post = _post,
        format: str = SHIELD,  # noqa: A002
    ) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError(f"{EXPORT_URL} is not an http(s) URL")
        self.url = url
        self.format = known(format)
        self.counts = Counts()
        self._post = post
        self._headers = {"Content-Type": content_type_of(self.format)}
        if token:
            self._headers[token_header] = f"Bearer {token}" if token_header == "Authorization" else token  # noqa: S105
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=QUEUE_SIZE)
        self._worker: threading.Thread | None = None
        self._started = threading.Lock()

    @property
    def destination(self) -> str:
        """The collector, without its query: a token in a URL is not shown."""
        return self.url.split("?", 1)[0]

    def __call__(self, row: Mapping[str, Any]) -> None:
        try:
            body = line_of(row, self.format).encode("utf-8")
        except Exception as error:
            self.counts.error(error)
            raise
        try:
            self._queue.put_nowait(body)
        except queue.Full:
            self.counts.error("the collector is behind: the event was dropped (its receipt is kept)")
            return
        with self._started:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, name="shield-aarm-export", daemon=True)
                self._worker.start()

    def _run(self) -> None:
        while True:
            try:
                body = self._queue.get(timeout=30)
            except queue.Empty:
                return
            try:
                self._post(self.url, body, self._headers)
                self.counts.ok()
            except Exception as error:
                self.counts.error(error)
            finally:
                self._queue.task_done()

    def flush(self) -> None:
        """Wait for what is queued: a test's, and a process's before it ends."""
        self._queue.join()


_configured: tuple[tuple[str, str, str, str, str], tuple[Any, ...]] | None = None
_lock = threading.Lock()


def configured_exporters(environ: Mapping[str, str] | None = None) -> tuple[Any, ...]:
    """The exporters the environment names, made once per configuration so every mediator shares their counts."""
    global _configured
    env = os.environ if environ is None else environ
    key = (
        env.get(EXPORT_FILE, "").strip(),
        env.get(EXPORT_URL, "").strip(),
        env.get(EXPORT_TOKEN, "").strip(),
        env.get(EXPORT_TOKEN_HEADER, "").strip() or "Authorization",
        known(env.get(EXPORT_FORMAT)),
    )
    with _lock:
        if _configured is not None and _configured[0] == key:
            return _configured[1]
        made: list[Any] = []
        if key[0]:
            made.append(FileExporter(key[0], format=key[4]))
        if key[1]:
            made.append(HttpExporter(key[1], token=key[2] or None, token_header=key[3], format=key[4]))
        _configured = (key, tuple(made))
        return _configured[1]


def _otel_ready() -> bool:
    try:
        from agent_shield.tracing import _otel

        return _otel() is not None
    except Exception:
        return False


def export_state(exporters: tuple[Any, ...] | None = None) -> list[dict[str, Any]]:
    """Where receipts are exported and how it goes: OpenTelemetry, then each configured destination."""
    rows: list[dict[str, Any]] = [
        {
            "kind": "opentelemetry",
            "destination": "the process's OpenTelemetry provider",
            "active": _otel_ready(),
        }
    ]
    for exporter in configured_exporters() if exporters is None else exporters:
        if not hasattr(exporter, "counts"):
            continue
        rows.append(
            {
                "kind": exporter.kind,
                "destination": exporter.destination,
                "format": getattr(exporter, "format", SHIELD),
                "active": True,
                **exporter.counts.to_json(),
            }
        )
    return rows


__all__ = [
    "EXPORT_FILE",
    "EXPORT_FORMAT",
    "EXPORT_TOKEN",
    "EXPORT_TOKEN_HEADER",
    "EXPORT_URL",
    "SCHEMA",
    "Counts",
    "FileExporter",
    "HttpExporter",
    "configured_exporters",
    "event_of",
    "export_state",
]
