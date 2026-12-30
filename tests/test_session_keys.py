# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A session's receipt key: certified once by the agent's key, signed under locally, verified offline."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from dataclasses import replace
from datetime import datetime, timedelta

import pytest

from agent_shield.aarm import LocalSigner, ReceiptLog, verify, verify_one
from agent_shield.aarm.receipts import (
    MAX_SESSION_KEY_SECONDS,
    SESSION_KEY_DOMAIN,
    SESSION_KEY_SECONDS,
    LocalSessionKeys,
    ReceiptError,
    SessionSigner,
    canonical,
    certificate_hash,
    certificate_problem,
    certified,
    unb64,
)
from agent_shield.decision import Shield, ShieldError

from .fixtures import session_key_fixture as fixture
from .fixtures.session_key_fixture import AGENT, ISSUED, ISSUER, SESSION, SESSION_KEY
from .test_decision import AGENT as SNAPSHOT
from .test_decision import SESSION as SESSION_SNAPSHOT
from .test_decision import call, decide

CASES = fixture.read()


def keys_of(case: dict) -> dict[str, bytes]:
    return {key_id: unb64(value) for key_id, value in case["keys"].items()}


# -- the verifier, held to the shared cases ------------------------------------------------


def test_the_fixture_is_what_its_builder_makes() -> None:
    assert CASES == fixture.build()


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda case: case["name"])
def test_the_shared_cases(case: dict) -> None:
    problem = verify_one(case["receipt"], keys_of(case))
    if case["problem"] is None:
        assert problem is None
    else:
        assert problem is not None and case["problem"] in problem


def test_the_chain_verifies_offline_with_the_agents_key_alone() -> None:
    keys = keys_of(CASES)
    report = verify(CASES["receipts"], keys)
    assert report.ok and report.receipts == 3 and report.keys == (SESSION_KEY.key_id,)
    # One removed, and the chain says so; the receipts themselves still verify.
    broken = verify([CASES["receipts"][0], CASES["receipts"][2]], keys)
    assert not broken.ok and "does not follow" in broken.problems[0]
    # With no key of the agent's, nothing of a session key is taken on its own word.
    assert len(verify(CASES["receipts"], {}).problems) == 3


def test_what_the_agents_key_signs_is_not_a_receipts_hash() -> None:
    certificate = CASES["certificate"]
    unsigned = {k: v for k, v in certificate.items() if k != "sig"}
    assert CASES["domain"].encode() == SESSION_KEY_DOMAIN
    assert certificate_hash(certificate) == hashlib.sha256(SESSION_KEY_DOMAIN + canonical(unsigned)).hexdigest()
    assert certificate_hash(certificate) == CASES["certificate_hash"]
    # A receipt's hash is of its canonical form alone: no receipt hashes to what a certificate is signed over.
    assert certificate_hash(certificate) != hashlib.sha256(canonical(unsigned)).hexdigest()
    assert certificate["kind"] == "aarm-session-key" and certificate["issuer"] == {"key_id": ISSUER.key_id}
    assert certificate["agent"] == AGENT and certificate["session"] == SESSION
    assert certificate_problem(certificate, keys_of(CASES)) is None


def test_a_certificate_has_a_bounded_life() -> None:
    assert CASES["max_seconds"] == MAX_SESSION_KEY_SECONDS == 24 * 3600 and SESSION_KEY_SECONDS == 3600
    for seconds in (0, -1, MAX_SESSION_KEY_SECONDS + 1):
        with pytest.raises(ReceiptError, match="lasts between 1 second and"):
            certified(AGENT, SESSION, SESSION_KEY.public, ISSUER, seconds=seconds, now=ISSUED)
    with pytest.raises(ReceiptError, match="names its agent and its session"):
        certified(AGENT, "", SESSION_KEY.public, ISSUER, now=ISSUED)
    with pytest.raises(ReceiptError, match="Ed25519 public key"):
        certified(AGENT, SESSION, b"short", ISSUER, now=ISSUED)
    # It begins a minute before it was asked for: a runtime's clock is not IAM's to the second.
    made = certified(AGENT, SESSION, SESSION_KEY.public, ISSUER, seconds=600, now=ISSUED)
    assert datetime.fromisoformat(made["not_before"]) == ISSUED - timedelta(seconds=60)
    assert datetime.fromisoformat(made["expires"]) == ISSUED + timedelta(seconds=540)


# -- the signer ----------------------------------------------------------------------------


class Issuer:
    """IAM's part, played by a key held here: it certifies, counts, and says where it was asked from."""

    def __init__(self) -> None:
        self.inner = LocalSessionKeys(ISSUER, clock=lambda: self.now)
        self.now = ISSUED
        self.asked: list[tuple[str, str]] = []
        self.threads: list[str] = []
        self.down = ""

    def issue(self, agent: str, session: str, public_key: bytes, seconds: int) -> dict:
        self.asked.append((agent, session))
        self.threads.append(threading.current_thread().name)
        if self.down:
            raise ReceiptError(self.down)
        return self.inner.issue(agent, session, public_key, seconds)


def test_a_session_signer_signs_locally_under_a_key_asked_for_once() -> None:
    issuer = Issuer()
    signer = SessionSigner(AGENT, SESSION, issuer.issue, clock=lambda: issuer.now)
    assert issuer.asked == [(AGENT, SESSION)]
    log = ReceiptLog(persist=False)
    for n in range(50):
        log.append(
            {
                "id": f"r{n}",
                "ts": issuer.now.isoformat(timespec="milliseconds"),
                "session": SESSION,
                "agent": {"id": AGENT, "key_id": signer.key_id},
            },
            signer,
        )
    assert len(issuer.asked) == 1, "fifty receipts, one question"
    assert log.rows()[0]["sig"]["session_key"] == signer.certificate
    assert verify(log.rows(), {ISSUER.key_id: ISSUER.public}).ok
    assert signer.key_id != ISSUER.key_id and signer.expires == ISSUED + timedelta(seconds=SESSION_KEY_SECONDS - 60)


def test_the_key_ends_with_its_life_and_with_the_session() -> None:
    issuer = Issuer()
    signer = SessionSigner(AGENT, SESSION, issuer.issue, clock=lambda: issuer.now)
    assert not signer.ends_within(300) and signer.ends_within(SESSION_KEY_SECONDS)
    issuer.now = signer.expires
    with pytest.raises(ReceiptError, match="the session's key ended"):
        signer.sign(b"\0" * 32)
    issuer.now = ISSUED
    signer.end()
    with pytest.raises(ReceiptError, match="the session ended: its key signs nothing more"):
        signer.sign(b"\0" * 32)
    assert signer.ends_within(0)


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"session": "agent-1:s-9"}, "another session"),
        ({"agent": "agent-9"}, "another agent"),
        ({"public_key": "AAAA"}, "another key"),
        ({"kind": "x"}, "not a session key"),
        ({"expires": "2029-01-01T00:00:00.000+00:00"}, "ended before it began"),
    ],
)
def test_a_signer_refuses_a_certificate_that_is_not_for_what_it_asked(change: dict, words: str) -> None:
    good = LocalSessionKeys(ISSUER, clock=lambda: ISSUED)

    def issue(agent: str, session: str, public_key: bytes, seconds: int) -> dict:
        return {**good.issue(agent, session, public_key, seconds), **change}

    with pytest.raises(ReceiptError, match=words):
        SessionSigner(AGENT, SESSION, issue, clock=lambda: ISSUED)


def test_a_signer_given_the_agents_keys_checks_the_certificate_whole() -> None:
    forged = LocalSessionKeys(fixture.OTHER_ISSUER, clock=lambda: ISSUED)
    with pytest.raises(ReceiptError, match="no public key was given"):
        SessionSigner(AGENT, SESSION, forged.issue, clock=lambda: ISSUED, keys={ISSUER.key_id: ISSUER.public})
    with pytest.raises(ReceiptError, match="the clock here"):
        SessionSigner(AGENT, SESSION, forged.issue, clock=lambda: ISSUED + timedelta(days=1))


# -- the Shield ----------------------------------------------------------------------------


def a_shield(issuer: Issuer, **more) -> tuple[Shield, ReceiptLog]:
    log = ReceiptLog(persist=False)
    return Shield(session_keys=issuer, receipts=lambda: log, clock=lambda: issuer.now, **more), log


SAID = {"principal": None, "run_as": "ana", "agent": SNAPSHOT, "session": SESSION_SNAPSHOT}


def said(**changes) -> dict:
    from .fixtures.approvals_fixture import ANA

    return {**SAID, "principal": ANA, "call": call("search_messages", {}), **changes}


async def test_a_sessions_key_is_asked_for_once_before_its_first_decision_and_off_the_loop() -> None:
    issuer = Issuer()
    shield, log = a_shield(issuer)
    await asyncio.gather(*(shield.ready(**said()) for _ in range(6)))
    assert issuer.asked == [("agent-1", "agent-1:s-1")]
    assert threading.current_thread().name not in issuer.threads
    for _ in range(20):
        await shield.ready(**said())
        assert shield.decide(**said()).verdict == "allow"
    assert len(issuer.asked) == 1, "twenty receipts and one question to the issuer"
    rows = log.rows()
    assert len(rows) == 20 and all(row["sig"]["session_key"]["session"] == "agent-1:s-1" for row in rows)
    assert verify(rows, {ISSUER.key_id: ISSUER.public}).ok
    # Another session has a key of its own, bound to it.
    other = replace(SESSION_SNAPSHOT, uid="agent-1:s-2")
    await shield.ready(**said(session=other))
    second = shield.decide(**said(session=other))
    assert second.receipt["sig"]["key_id"] != rows[0]["sig"]["key_id"]
    assert second.receipt["sig"]["session_key"]["session"] == "agent-1:s-2"
    assert verify(log.rows(), {ISSUER.key_id: ISSUER.public}).ok


async def test_a_decision_asks_for_no_key_and_refuses_a_session_that_has_none() -> None:
    issuer = Issuer()
    shield, _ = a_shield(issuer)
    refused = shield.decide(**said())
    assert refused.verdict == "deny" and refused.by == "shield" and refused.receipt is None
    assert "the session has no key to sign its receipts under" in refused.reason and "Shield.ready" in refused.reason
    assert issuer.asked == []
    # An issuer that cannot be reached: said in the decision's sentence, and asked again at the next ready.
    issuer.down = "IAM answered 503"
    await shield.ready(**said())
    down = shield.decide(**said())
    assert down.verdict == "deny" and "IAM answered 503" in down.reason and len(shield.mediators) == 0
    issuer.down = ""
    await shield.ready(**said())
    assert shield.decide(**said()).verdict == "allow" and len(issuer.asked) == 2


async def test_the_key_is_renewed_before_it_ends_and_refuses_once_it_ended() -> None:
    issuer = Issuer()
    shield, log = a_shield(issuer)
    await shield.ready(**said())
    first = shield.decide(**said())
    # Five minutes before its end the next ready asks for another: the session goes on under the new key.
    issuer.now = ISSUED + timedelta(seconds=SESSION_KEY_SECONDS - 60 - 299)
    await shield.ready(**said())
    second = shield.decide(**said())
    assert len(issuer.asked) == 2 and second.verdict == "allow"
    assert second.receipt["sig"]["key_id"] != first.receipt["sig"]["key_id"]
    assert second.receipt["context"]["actions"] == 2, "the session is the same: its state stayed"
    assert verify(log.rows(), {ISSUER.key_id: ISSUER.public}).ok
    # With no ready, a key that ended signs nothing: the call is refused.
    issuer.now += timedelta(hours=2)
    ended = shield.decide(**said())
    assert ended.verdict == "deny" and "the session's key ended" in ended.reason


async def test_the_key_leaves_with_the_session() -> None:
    issuer = Issuer()
    shield, _ = a_shield(issuer)
    await shield.ready(**said())
    decided = shield.decide(**said())
    signer = decided._held.mediator.signer
    shield.end_session("agent-1", "agent-1:s-1")
    with pytest.raises(ReceiptError, match="the session ended"):
        signer.sign(b"\0" * 32)
    # The session started again has another key.
    await shield.ready(**said())
    assert shield.decide(**said()).receipt["sig"]["key_id"] != signer.key_id and len(issuer.asked) == 2


async def test_no_key_is_asked_for_a_session_the_shield_would_refuse() -> None:
    issuer = Issuer()
    shield, _ = a_shield(issuer, sessions_per_agent=1)
    await shield.ready(**said())
    other = replace(SESSION_SNAPSHOT, uid="agent-1:s-2")
    await shield.ready(**said(session=other))
    assert len(issuer.asked) == 1
    assert "holds 1 sessions of this agent" in shield.decide(**said(session=other)).reason


def test_a_shield_signs_with_one_key_or_with_session_keys(tmp_path) -> None:
    log = ReceiptLog(persist=False)
    with pytest.raises(ShieldError, match="a signer or session keys, one of the two"):
        Shield(receipts=lambda: log)
    signer = LocalSigner(tmp_path / "key")
    with pytest.raises(ShieldError, match="a signer or session keys, one of the two"):
        Shield(signer=lambda: signer, session_keys=Issuer(), receipts=lambda: log)
    # With a key of its own nothing is asked for: the first decision makes the session, as before.
    assert decide(Shield(signer=lambda: signer, receipts=lambda: log), call("search_messages", {})).verdict == "allow"


async def test_a_key_asked_for_after_another_came_is_not_asked_for_again() -> None:
    issuer = Issuer()
    shield, _ = a_shield(issuer)
    identity = shield._to_key(SNAPSHOT, SESSION_SNAPSHOT)
    assert identity is not None
    await shield._keyed(identity, SESSION_SNAPSHOT.uid)
    signer = shield.mediators.get("agent-1", "agent-1:s-1").mediator.signer
    for _ in range(3):
        await shield._keyed(identity, SESSION_SNAPSHOT.uid)
    assert len(issuer.asked) == 1 and shield.mediators.get("agent-1", "agent-1:s-1").mediator.signer is signer
