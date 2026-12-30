# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A managed host's receipts, sent to the Datalayer MCP gateway, which keeps them.

A host writes each signed, chained receipt to its log; in a pod, that file
ends with the pod. On a managed host the receipts are also sent to the
gateway, which keeps them:

- ``POST {gateway}/api/mcp/v1/aarm/receipts`` with ``{"log": <this log's id>,
  "receipts": [...]}``, 1 to 100 receipts in the order of their ``seq``,
  exactly as the Shield wrote them, with the host's own credential;
- answered ``200 {"stored", "already", "refused": [{"id", "reason"}]}``; the
  route is idempotent by receipt id.

**Off the action's path.** A worker thread sends, in batches of up to 100;
a decision never waits for the gateway: writing a receipt only wakes the
worker (:class:`SentReceiptLog`). **Nothing is dropped**: the log is the
record while a receipt is unsent; a small cursor beside it
(``receipts.gateway.json``) holds the last ``seq`` the gateway answered for,
so what it has not answered is sent again from the log — after an outage,
after the process restarts, and at shutdown (:meth:`ReceiptSender.flush`, a
bounded wait). **A refused receipt** is counted and logged with the
gateway's sentence, and not sent again. The cursor also holds what was sent,
refused and the last error (:func:`gateway_state`), so a person sees that
receipts reach the gateway.

Whether a host is managed, and where its gateway is, are the host's to say:
nothing here reads the environment. This module imports the standard
library and the receipt log only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_shield.aarm.receipts import ReceiptLog, Signer

logger = logging.getLogger(__name__)

#: The gateway's route that keeps a host's receipts.
RECEIPTS_PATH = "/api/mcp/v1/aarm/receipts"
#: The most receipts one request carries.
BATCH = 100
#: The cursor's name, beside the log.
CURSOR_NAME = "receipts.gateway.json"
#: How long the worker waits for a new receipt before reading the log again
#: (another process of the machine may append to the same log).
POLL_SECONDS = 30.0
#: The longest pause after a failed request.
RETRY_MOST_SECONDS = 60.0
#: How long a host that stops waits for its receipts to reach the gateway.
SHUTDOWN_SECONDS = 10.0
#: How many refusals the cursor keeps, the latest last.
REFUSALS_KEPT = 20

#: One request: the URL, the body, the headers, the timeout; answers the status and the body.
Post = Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]]


class ReceiptGatewayUnconfigured(RuntimeError):
    """A managed host that was not given the gateway's address: its receipts would reach nobody."""


def cursor_path(log_path: Path) -> Path:
    """Where the cursor of a log is: beside it."""
    return log_path.with_name(CURSOR_NAME)


def gateway_base(endpoint: str) -> str:
    """The gateway's base from its MCP endpoint (``…/mcp``)."""
    return endpoint.split("?", 1)[0].rstrip("/").removesuffix("/mcp")


def log_id_of(first: Mapping[str, Any]) -> str:
    """A log's id for the gateway: opaque, and stable for the log — from its first receipt's hash."""
    return "log-" + hashlib.sha256(str(first["hash"]).encode("ascii")).hexdigest()[:32]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fresh_state(gateway: str) -> dict[str, Any]:
    return {
        "gateway": gateway,
        "log": None,
        "first": None,
        "acknowledged": 0,
        "offset": 0,
        "sent": 0,
        "stored": 0,
        "already": 0,
        "refused": 0,
        "refusals": [],
        "last_error": None,
        "last_sent_at": None,
        "updated": None,
    }


def _read_state(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    found = json.loads(path.read_text(encoding="utf-8"))
    return found if isinstance(found, dict) else None


def _first_line(log_path: Path) -> dict[str, Any] | None:
    with log_path.open("rb") as handle:
        for raw in handle:
            if raw.strip():
                if not raw.endswith(b"\n"):
                    return None
                found = json.loads(raw)
                return found if isinstance(found, dict) else None
    return None


def _post(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
    """One POST over HTTP: the status and the body, an error status included; unreachable raises."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")  # noqa: S310 - http(s) only
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:  # noqa: S310 - http(s) only, checked
            return int(answer.status), answer.read()
    except urllib.error.HTTPError as error:
        return int(error.code), error.read()
    except (urllib.error.URLError, OSError, TimeoutError) as error:
        reason = getattr(error, "reason", None) or error
        raise RuntimeError(f"The gateway could not be reached at {url} ({reason}).") from None


class ReceiptSender:
    """Send one log's receipts to the gateway, from a cursor kept beside it (see the module).

    Parameters
    ----------
    log_path : Path
        The log, as the Shield writes it.
    gateway : str
        The gateway's base URL (no ``/mcp``; :func:`gateway_base`).
    credential : callable
        The host's credential, read at each request.
    post : callable, optional
        One request, in the network's place (a test's).
    """

    def __init__(
        self,
        log_path: Path,
        gateway: str,
        credential: Callable[[], str],
        *,
        post: Post = _post,
        timeout: float = 10.0,
    ) -> None:
        gateway = gateway.strip().rstrip("/")
        if not gateway.startswith(("https://", "http://")):
            raise ReceiptGatewayUnconfigured(
                f"The receipts cannot be sent: the gateway's address is http(s), not {gateway!r}."
            )
        self.log_path = log_path
        self.cursor = cursor_path(log_path)
        self.gateway = gateway
        self.url = gateway + RECEIPTS_PATH
        self.credential = credential
        self.timeout = timeout
        self._post = post
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._pause = 0.0
        self.state: dict[str, Any] = _read_state(self.cursor) or _fresh_state(gateway)
        self.state["gateway"] = gateway

    # -- the cursor ----------------------------------------------------------------------

    def _save(self) -> None:
        self.state["updated"] = _now()
        self.cursor.parent.mkdir(parents=True, exist_ok=True)
        written = self.cursor.with_name(self.cursor.name + ".tmp")
        written.write_text(json.dumps(self.state, indent=2) + "\n", encoding="utf-8")
        os.replace(written, self.cursor)

    def _same_log(self) -> bool:
        """Whether the log is still the one the cursor counts; a log started again starts it again."""
        if not self.log_path.is_file():
            return self.state["first"] is None
        first = _first_line(self.log_path)
        if first is None:
            return self.state["first"] is None
        if self.state["first"] is None:
            self.state["first"] = str(first["hash"])
            self.state["log"] = log_id_of(first)
            return True
        return self.state["first"] == str(first["hash"]) and (self.log_path.stat().st_size >= int(self.state["offset"]))

    def pending(self, most: int = BATCH) -> tuple[list[dict[str, Any]], int]:
        """The next receipts the gateway has not answered for, in order, and the offset after them."""
        if not self._same_log():
            logger.warning("The receipt log %s was started again: its receipts are sent from its first", self.log_path)
            self.state = _fresh_state(self.state["gateway"])
            self._same_log()
        if not self.log_path.is_file():
            return [], int(self.state["offset"])
        rows: list[dict[str, Any]] = []
        offset = int(self.state["offset"])
        acknowledged = int(self.state["acknowledged"])
        with self.log_path.open("rb") as handle:
            handle.seek(offset)
            for raw in handle:
                if not raw.endswith(b"\n"):
                    # A line still being written: read at the next pass.
                    break
                if raw.strip():
                    row = json.loads(raw)
                    if int(row.get("seq", 0)) > acknowledged:
                        if len(rows) == most:
                            break
                        rows.append(row)
                offset += len(raw)
        return rows, offset

    # -- one request ---------------------------------------------------------------------

    def send_once(self) -> int:
        """Send the next batch; how many receipts the gateway answered for (0: nothing waits).

        Raises
        ------
        RuntimeError
            The gateway could not be reached or did not answer 200 for the
            batch, in a sentence; the cursor did not move.
        """
        with self._lock:
            rows, offset = self.pending()
            if not rows:
                return 0
            token = self.credential()
            if not token:
                raise RuntimeError("The host holds no credential to send its receipts with.")
            body = json.dumps({"log": self.state["log"], "receipts": rows}).encode("utf-8")
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            status, answer = self._post(self.url, body, headers, self.timeout)
            try:
                said = json.loads(answer) if answer else {}
            except ValueError:
                said = None
            if status != 200:
                detail = str(said.get("detail") or "") if isinstance(said, dict) else ""
                raise RuntimeError(f"The gateway answered {status}" + (f": {detail}" if detail else "."))
            if not isinstance(said, dict):
                raise RuntimeError("The gateway answered something that is not JSON: the receipts are sent again.")
            stored = int(said.get("stored") or 0)
            already = int(said.get("already") or 0)
            refused = [item for item in said.get("refused") or [] if isinstance(item, dict)]
            if stored + already + len(refused) != len(rows):
                raise RuntimeError(
                    f"The gateway answered for {stored + already + len(refused)} of the "
                    f"{len(rows)} receipts sent: they are sent again."
                )
            seq_of = {str(row.get("id")): row.get("seq") for row in rows}
            for item in refused:
                reason = str(item.get("reason") or "no reason said")
                name = str(item.get("id"))
                logger.error("The gateway refused the receipt %s (seq %s): %s", name, seq_of.get(name), reason)
                self.state["refusals"].append({"id": name, "seq": seq_of.get(name), "reason": reason})
            self.state["refusals"] = self.state["refusals"][-REFUSALS_KEPT:]
            self.state["acknowledged"] = int(rows[-1]["seq"])
            self.state["offset"] = offset
            self.state["sent"] += len(rows)
            self.state["stored"] += stored
            self.state["already"] += already
            self.state["refused"] += len(refused)
            self.state["last_error"] = None
            self.state["last_sent_at"] = _now()
            self._save()
            return len(rows)

    def _failed(self, error: BaseException) -> None:
        with self._lock:
            sentence = str(error)[:300]
            if sentence != self.state.get("last_error"):
                logger.warning("Receipts not sent to the gateway yet: %s", sentence)
            self.state["last_error"] = sentence
            self._save()

    def drain(self) -> None:
        """Send until nothing waits; a failure is kept in the cursor and paused on."""
        while not self._stop.is_set():
            try:
                if self.send_once() == 0:
                    self._pause = 0.0
                    return
            except Exception as error:  # kept, said, sent again
                self._failed(error)
                self._pause = min(max(self._pause * 2, 1.0), RETRY_MOST_SECONDS)
                return

    # -- the worker ----------------------------------------------------------------------

    def wake(self) -> None:
        """A receipt was written: the worker sends it (never in the caller's thread)."""
        self._wake.set()

    def start(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="aarm-receipts-gateway", daemon=True)
        self._worker.start()
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(self._pause or POLL_SECONDS)
            self._wake.clear()
            if self._stop.is_set():
                return
            self.drain()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def flush(self, seconds: float = SHUTDOWN_SECONDS) -> bool:
        """Send what waits, for at most ``seconds``; whether nothing waits after.

        What is still unsent is in the log, and the next process of this
        log sends it.
        """
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.timeout = max(0.5, min(self.timeout, deadline - time.monotonic()))
            try:
                if self.send_once() == 0:
                    return True
            except Exception as error:  # kept, said; the log keeps them
                self._failed(error)
                time.sleep(max(0.0, min(1.0, deadline - time.monotonic())))
        return not self.pending(1)[0]


class SentReceiptLog(ReceiptLog):
    """The Shield's log on a managed host: each receipt written wakes the sender, and is sent by its worker."""

    def __init__(self, path: Path | None = None, *, sender: ReceiptSender, persist: bool = True) -> None:
        super().__init__(path, persist=persist)
        self.sender = sender

    def append(self, body: Mapping[str, Any], signer: Signer) -> dict[str, Any]:
        receipt = super().append(body, signer)
        self.sender.wake()
        return receipt


def gateway_state(log_path: Path) -> dict[str, Any] | None:
    """What reached the gateway from a log: ``None`` when nothing of this machine sends.

    Read from the cursor, which the sending process writes: sent, already
    there, refused (the latest refusals with their sentence), waiting (in
    the log past the cursor) and the last error.
    """
    state = _read_state(cursor_path(log_path))
    if state is None:
        return None
    waiting = 0
    if log_path.is_file():
        acknowledged = int(state.get("acknowledged") or 0)
        first = _first_line(log_path)
        same = first is not None and state.get("first") == str(first.get("hash"))
        waiting = sum(1 for row in ReceiptLog(log_path).rows() if not same or int(row.get("seq", 0)) > acknowledged)
    return {
        "kind": "gateway",
        "destination": str(state.get("gateway") or "") + RECEIPTS_PATH,
        "log": state.get("log"),
        "sent": int(state.get("sent") or 0),
        "stored": int(state.get("stored") or 0),
        "already": int(state.get("already") or 0),
        "refused": int(state.get("refused") or 0),
        "refusals": list(state.get("refusals") or []),
        "waiting": waiting,
        "acknowledged": int(state.get("acknowledged") or 0),
        "last_error": state.get("last_error"),
        "last_sent_at": state.get("last_sent_at"),
    }


__all__ = [
    "BATCH",
    "CURSOR_NAME",
    "RECEIPTS_PATH",
    "SHUTDOWN_SECONDS",
    "Post",
    "ReceiptGatewayUnconfigured",
    "ReceiptSender",
    "SentReceiptLog",
    "cursor_path",
    "gateway_base",
    "gateway_state",
    "log_id_of",
]
