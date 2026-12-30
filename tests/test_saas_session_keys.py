# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A session's key on Datalayer: IAM certifies it once, with the runtime's credential, for the runtime's own agent."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agent_shield.aarm import ReceiptLog, verify
from agent_shield.aarm.receipts import ReceiptError, SessionSigner, certified, unb64
from agent_shield.host import SessionKeys
from agent_shield.saas import SESSION_KEY_PATH, IamSessionKeys, SessionKeyUnavailable, session_key_url

from .fixtures.session_key_fixture import ISSUED, ISSUER

IAM = "https://iam.example"


class Iam:
    """IAM's route, as its contract says it: the agent's key certifies the key it is handed."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status = 200
        self.answer: Any = None

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        said = json.loads(body)
        self.requests.append({"url": url, "authorization": headers.get("Authorization"), **said})
        if self.status != 200:
            return self.status, json.dumps({"detail": "A runtime asks for the keys of its own agent alone."}).encode()
        if self.answer is not None:
            return 200, self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()
        agent = url.split("/agents/")[1].split("/")[0]
        certificate = certified(
            agent, said["session"], unb64(said["public_key"]), ISSUER, seconds=said["seconds"], now=ISSUED
        )
        return 200, json.dumps({"certificate": certificate}).encode()


def test_iam_certifies_a_sessions_key_once_and_the_receipts_verify_against_the_agents_key() -> None:
    iam = Iam()
    tokens = iter(["token-1", "token-2"])
    keys = IamSessionKeys(IAM + "/", lambda: next(tokens), post=iam)
    assert isinstance(keys, SessionKeys)
    signer = SessionSigner("agent-1", "agent-1:s-1", keys.issue, clock=lambda: ISSUED)
    asked = iam.requests[0]
    assert asked["url"] == "https://iam.example/api/iam/v1/agents/agent-1/aarm/session-key"
    assert asked["authorization"] == "Bearer token-1"
    assert asked["session"] == "agent-1:s-1" and asked["seconds"] == 3600
    assert unb64(asked["public_key"]) == signer.public_key()
    log = ReceiptLog(persist=False)
    for n in range(10):
        log.append(
            {
                "id": f"r{n}",
                "ts": ISSUED.isoformat(timespec="milliseconds"),
                "session": "agent-1:s-1",
                "agent": {"id": "agent-1", "key_id": signer.key_id},
            },
            signer,
        )
    assert len(iam.requests) == 1 and verify(log.rows(), {ISSUER.key_id: ISSUER.public}).ok
    # The credential is read at each question: a runtime's token is renewed under it.
    SessionSigner("agent-1", "agent-1:s-2", keys.issue, clock=lambda: ISSUED)
    assert iam.requests[1]["authorization"] == "Bearer token-2"


def test_the_agent_is_named_in_the_path_as_iam_names_it() -> None:
    assert SESSION_KEY_PATH == "/api/iam/v1/agents/{agent}/aarm/session-key"
    assert session_key_url(IAM, "user-01ABC") == f"{IAM}/api/iam/v1/agents/user-01ABC/aarm/session-key"
    assert session_key_url(IAM, "a/b c") == f"{IAM}/api/iam/v1/agents/a%2Fb%20c/aarm/session-key"


@pytest.mark.parametrize(
    ("status", "answer", "words"),
    [
        (403, None, "IAM answered 403 for the session's key: A runtime asks for the keys of its own agent alone."),
        (503, None, "IAM answered 503"),
        (200, b"not json", "IAM answered nothing that reads as a certificate"),
        (200, {"certificate": "soon"}, "IAM answered nothing that reads as a certificate"),
        (200, {}, "IAM answered nothing that reads as a certificate"),
    ],
)
def test_what_iam_does_not_certify_is_said_in_a_sentence(status: int, answer: Any, words: str) -> None:
    iam = Iam()
    iam.status, iam.answer = status, answer
    keys = IamSessionKeys(IAM, "token", post=iam)
    with pytest.raises(SessionKeyUnavailable, match=words):
        keys.issue("agent-1", "agent-1:s-1", b"\1" * 32, 3600)
    assert issubclass(SessionKeyUnavailable, ReceiptError)


def test_an_iam_that_cannot_be_reached_and_a_runtime_with_no_credential() -> None:
    def down(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        raise OSError("connection refused")

    with pytest.raises(SessionKeyUnavailable, match="IAM could not be reached for the session's key"):
        IamSessionKeys(IAM, "token", post=down).issue("agent-1", "s", b"\1" * 32, 3600)
    with pytest.raises(SessionKeyUnavailable, match="holds no credential"):
        IamSessionKeys(IAM, lambda: "", post=down).issue("agent-1", "s", b"\1" * 32, 3600)
    with pytest.raises(ValueError, match="http"):
        IamSessionKeys("ftp://iam.example", "token")
    with pytest.raises(ValueError, match="IAM's URL"):
        IamSessionKeys("", "token")


def test_a_certificate_for_something_else_is_refused_by_the_signer() -> None:
    iam = Iam()
    other = certified("agent-2", "agent-2:s-1", b"\2" * 32, ISSUER, now=ISSUED)
    iam.answer = {"certificate": other}
    keys = IamSessionKeys(IAM, "token", post=iam)
    with pytest.raises(ReceiptError, match="another key was certified"):
        SessionSigner("agent-1", "agent-1:s-1", keys.issue, clock=lambda: ISSUED)
