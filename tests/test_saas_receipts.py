# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A managed host's receipts, sent to the Datalayer MCP gateway, which keeps them.

Off the action's path (a worker, batches of up to 100, in the order of their
``seq``), with the host's own credential; the log stays the record while a
receipt is unsent, and a cursor beside it says what the gateway answered for,
so nothing is dropped — across an outage, a restart and a shutdown. A refused
receipt is counted with the gateway's sentence and not sent again.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest

from agent_shield.aarm import LocalSigner, ReceiptLog
from agent_shield.saas.receipts import (
    RECEIPTS_PATH,
    ReceiptGatewayUnconfigured,
    ReceiptSender,
    SentReceiptLog,
    cursor_path,
    gateway_base,
    gateway_state,
)

GATEWAY = "https://mcp.example"


class Gateway:
    """The gateway's route, as its contract says it: idempotent by receipt id."""

    def __init__(self, *, refuse: dict[str, str] | None = None) -> None:
        self.kept: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.refuse = refuse or {}
        self.status = 200
        self.miscount = False
        self.threads: list[threading.Thread] = []

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        said = json.loads(body)
        self.threads.append(threading.current_thread())
        self.requests.append({"url": url, "authorization": headers.get("Authorization"), **said})
        if self.status != 200:
            return self.status, json.dumps({"detail": "the gateway is down"}).encode()
        stored = already = 0
        refused = []
        for receipt in said["receipts"]:
            if receipt["id"] in self.refuse:
                refused.append({"id": receipt["id"], "reason": self.refuse[receipt["id"]]})
            elif receipt["id"] in self.kept:
                already += 1
            else:
                self.kept[receipt["id"]] = receipt
                stored += 1
        if self.miscount:
            stored -= 1
        return 200, json.dumps({"stored": stored, "already": already, "refused": refused}).encode()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "receipts.jsonl"


@pytest.fixture
def signer(tmp_path: Path) -> LocalSigner:
    return LocalSigner(tmp_path / "key")


def write(log: ReceiptLog, signer: LocalSigner, count: int, start: int = 0) -> None:
    for number in range(start, start + count):
        log.append({"id": f"receipt-{number:04d}", "decision": "allow", "reason": "a test"}, signer)


def sender(path: Path, gateway: Any, token: str = "host-token") -> ReceiptSender:  # noqa: S107
    return ReceiptSender(path, GATEWAY, lambda: token, post=gateway)


def drain(held: ReceiptSender) -> None:
    while held.send_once():
        pass


def test_batches_of_a_hundred_in_order_with_the_hosts_credential(path, signer) -> None:
    gateway = Gateway()
    write(ReceiptLog(path), signer, 250)
    drain(sender(path, gateway))
    assert [len(item["receipts"]) for item in gateway.requests] == [100, 100, 50]
    assert [r["seq"] for item in gateway.requests for r in item["receipts"]] == list(range(1, 251))
    assert {item["url"] for item in gateway.requests} == {GATEWAY + RECEIPTS_PATH}
    assert {item["authorization"] for item in gateway.requests} == {"Bearer host-token"}
    # One log, one opaque id, the same in every request; each receipt exactly as the Shield wrote it.
    assert len({item["log"] for item in gateway.requests}) == 1
    assert gateway.kept["receipt-0000"] == ReceiptLog(path).rows()[0]
    state = gateway_state(path)
    assert state is not None and (state["sent"], state["stored"], state["waiting"]) == (250, 250, 0)
    assert state["kind"] == "gateway" and state["destination"] == GATEWAY + RECEIPTS_PATH


def test_nothing_is_dropped_by_an_outage_or_a_restart(path, signer) -> None:
    gateway = Gateway()
    log = ReceiptLog(path)
    write(log, signer, 5)
    gateway.status = 503
    held = sender(path, gateway)
    with pytest.raises(RuntimeError, match="503: the gateway is down"):
        held.send_once()
    held.drain()
    state = gateway_state(path)
    assert state is not None and state["waiting"] == 5 and "503" in state["last_error"]
    # The process restarts: a new sender reads the cursor and the log.
    gateway.status = 200
    write(log, signer, 2, start=5)
    drain(sender(path, gateway))
    assert sorted(gateway.kept) == [f"receipt-{n:04d}" for n in range(7)]
    # Again: only what the gateway did not answer for is sent.
    before = len(gateway.requests)
    write(log, signer, 1, start=7)
    drain(sender(path, gateway))
    assert [r["seq"] for r in gateway.requests[before]["receipts"]] == [8]
    state = gateway_state(path)
    assert state is not None and (state["waiting"], state["last_error"]) == (0, None)


def test_a_refused_receipt_is_counted_with_its_sentence_and_not_sent_again(path, signer, caplog) -> None:
    gateway = Gateway(refuse={"receipt-0001": "Its signature is not the agent's key."})
    log = ReceiptLog(path)
    write(log, signer, 3)
    held = sender(path, gateway)
    drain(held)
    write(log, signer, 1, start=3)
    drain(held)
    sent = [r["id"] for item in gateway.requests for r in item["receipts"]]
    assert sent.count("receipt-0001") == 1
    state = gateway_state(path)
    assert state is not None and (state["sent"], state["stored"], state["refused"]) == (4, 3, 1)
    assert state["refusals"] == [{"id": "receipt-0001", "seq": 2, "reason": "Its signature is not the agent's key."}]
    assert "Its signature is not the agent's key." in caplog.text


def test_an_answer_that_does_not_account_for_the_batch_moves_nothing(path, signer) -> None:
    gateway = Gateway()
    gateway.miscount = True
    write(ReceiptLog(path), signer, 2)
    held = sender(path, gateway)
    with pytest.raises(RuntimeError, match="answered for 1 of the 2"):
        held.send_once()
    assert held.state["acknowledged"] == 0
    with pytest.raises(RuntimeError, match="not JSON"):
        sender(path, lambda *said: (200, b"<html>")).send_once()
    with pytest.raises(RuntimeError, match="no credential"):
        sender(path, Gateway(), token="").send_once()


def test_a_log_started_again_is_sent_from_its_first_receipt(path, signer) -> None:
    gateway = Gateway()
    write(ReceiptLog(path), signer, 3)
    drain(sender(path, gateway))
    first_log = gateway.requests[-1]["log"]
    path.unlink()
    write(ReceiptLog(path), signer, 2, start=10)
    drain(sender(path, gateway))
    assert [r["seq"] for r in gateway.requests[-1]["receipts"]] == [1, 2]
    assert gateway.requests[-1]["log"] != first_log


def test_a_receipt_written_wakes_the_worker_and_the_append_never_waits(path, signer) -> None:
    gateway = Gateway()
    held = sender(path, gateway)
    held.start()
    log = SentReceiptLog(path, sender=held)
    write(log, signer, 2)
    deadline = time.monotonic() + 5
    while len(gateway.kept) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    held.stop()
    assert sorted(gateway.kept) == ["receipt-0000", "receipt-0001"]
    # Sent by the worker, never by the thread that wrote the receipt.
    assert gateway.threads and all(thread is not threading.current_thread() for thread in gateway.threads)

    def slow(*said: Any) -> tuple[int, bytes]:
        time.sleep(1.0)
        return 503, b"{}"

    waiting = sender(path, slow)
    waiting.start()
    started = time.monotonic()
    write(SentReceiptLog(path, sender=waiting), signer, 3, start=2)
    assert time.monotonic() - started < 0.5
    waiting.stop()


def test_the_shutdown_waits_a_bounded_time_and_the_log_keeps_the_rest(path, signer) -> None:
    def down(*said: Any) -> tuple[int, bytes]:
        raise RuntimeError("The gateway could not be reached at https://mcp.example (refused).")

    write(ReceiptLog(path), signer, 4)
    held = sender(path, down)
    started = time.monotonic()
    assert held.flush(1.5) is False
    assert time.monotonic() - started < 4
    state = gateway_state(path)
    assert state is not None and state["waiting"] == 4 and "could not be reached" in state["last_error"]
    gateway = Gateway()
    assert sender(path, gateway).flush(5) is True and len(gateway.kept) == 4


def test_where_the_gateway_is_and_where_the_cursor_is(tmp_path) -> None:
    assert cursor_path(tmp_path / "receipts.jsonl") == tmp_path / "receipts.gateway.json"
    assert gateway_base("https://mcp.example/api/mcp/v1/mcp?x=1") == "https://mcp.example/api/mcp/v1"
    assert gateway_base("https://mcp.example/") == "https://mcp.example"
    assert gateway_state(tmp_path / "receipts.jsonl") is None  # nothing of this machine sends
    with pytest.raises(ReceiptGatewayUnconfigured, match="http\\(s\\)"):
        ReceiptSender(tmp_path / "receipts.jsonl", "mcp.example", lambda: "t")


class _Kept(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    status = 200

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Kept.seen.append((self.path, self.headers.get("Authorization"), len(body["receipts"])))
        answer = json.dumps(
            {"stored": len(body["receipts"]), "already": 0, "refused": []}
            if self.status == 200
            else {"detail": "not yours"}
        ).encode()
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        return None


def test_over_http_the_route_is_asked_with_the_credential_and_an_error_is_said(path, signer) -> None:
    server = HTTPServer(("127.0.0.1", 0), _Kept)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        write(ReceiptLog(path), signer, 3)
        held = ReceiptSender(path, f"http://127.0.0.1:{server.server_port}", lambda: "host-token")
        _Kept.seen, _Kept.status = [], 200
        assert held.send_once() == 3
        assert _Kept.seen == [(RECEIPTS_PATH, "Bearer host-token", 3)]
        write(ReceiptLog(path), signer, 1, start=3)
        _Kept.status = 403
        with pytest.raises(RuntimeError, match="The gateway answered 403: not yours"):
            held.send_once()
    finally:
        server.shutdown()
        server.server_close()
    with pytest.raises(RuntimeError, match="could not be reached"):
        ReceiptSender(path, "http://127.0.0.1:9", lambda: "t", timeout=1).send_once()
