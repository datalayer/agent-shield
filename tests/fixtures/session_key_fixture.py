# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The shared cases of a session's receipt key (``session_key_cases.json``), and how they are made.

Every key here is a test key made from a seed the file says: Ed25519 signs
the same bytes the same way, so :func:`build` gives the file again, byte for
byte, and a test holds the two together.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_shield.aarm.receipts import (
    MAX_SESSION_KEY_SECONDS,
    SESSION_KEY_DOMAIN,
    RemoteSigner,
    SessionSigner,
    b64,
    canonical,
    certificate_hash,
    certified,
    key_id_of,
    sealed,
)

PATH = Path(__file__).parent / "session_key_cases.json"
ISSUED = datetime(2030, 1, 1, 12, 0, tzinfo=timezone.utc)
AGENT, SESSION = "agent-1", "agent-1:s-1"


class SeededKey:
    """An Ed25519 key made from one repeated byte: a test key, the same at every run."""

    def __init__(self, seed: int) -> None:
        self.seed = bytes([seed]) * 32
        self._key = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.public = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = key_id_of(self.public)

    def public_key(self) -> bytes:
        return self.public

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def to_json(self) -> dict[str, str]:
        return {"seed": b64(self.seed), "key_id": self.key_id, "public_key": b64(self.public)}


#: The agent's key, as IAM holds it; another agent's; the session's; one an attacker made.
ISSUER, OTHER_ISSUER, SESSION_KEY, ATTACKER = SeededKey(1), SeededKey(2), SeededKey(3), SeededKey(4)


def body(n: int, at: datetime, *, agent: str = AGENT, session: str = SESSION, key_id: str = "") -> dict[str, Any]:
    return {
        "id": f"receipt-{n}",
        "seq": n,
        "ts": at.isoformat(timespec="milliseconds"),
        "session": session,
        "decision": "ALLOW",
        "agent": {"id": agent, "key_id": key_id or SESSION_KEY.key_id, "role": "agent", "privileges": []},
    }


def under(certificate: dict[str, Any], key: SeededKey = SESSION_KEY) -> RemoteSigner:
    """A signer that signs with ``key`` and carries ``certificate``, whatever the certificate says."""
    signer = RemoteSigner(key.public, key.sign, str(certificate.get("key_id") or key.key_id))
    signer.certificate = certificate  # type: ignore[attr-defined]
    return signer


def resigned(certificate: dict[str, Any], issuer: SeededKey, *, domain: bytes = SESSION_KEY_DOMAIN) -> dict[str, Any]:
    """A certificate signed again by ``issuer`` over what it now says."""
    import hashlib

    unsigned = {k: v for k, v in certificate.items() if k != "sig"}
    unsigned["issuer"] = {"key_id": issuer.key_id}
    value = hashlib.sha256(domain + canonical(unsigned)).digest()
    return {**unsigned, "sig": {"alg": "Ed25519", "key_id": issuer.key_id, "value": b64(issuer.sign(value))}}


def build() -> dict[str, Any]:
    certificate = certified(AGENT, SESSION, SESSION_KEY.public, ISSUER, seconds=3600, now=ISSUED)
    signer = under(certificate)
    keys = {ISSUER.key_id: b64(ISSUER.public)}
    inside = ISSUED + timedelta(minutes=5)
    receipts = []
    prev = "0" * 64
    for n in (1, 2, 3):
        receipts.append(sealed(body(n, inside + timedelta(seconds=n)), signer, prev))
        prev = receipts[-1]["hash"]
    good = receipts[0]

    def case(name: str, receipt: dict[str, Any], problem: str | None, known: dict[str, str] | None = None) -> dict:
        return {"name": name, "keys": keys if known is None else known, "receipt": receipt, "problem": problem}

    def one(at: datetime = inside, cert: dict[str, Any] = certificate, key: SeededKey = SESSION_KEY, **said) -> dict:
        return sealed(body(1, at, **said), under(cert, key), "0" * 64)

    longer = resigned(
        {**certificate, "expires": (ISSUED + timedelta(days=2)).isoformat(timespec="milliseconds")}, ISSUER
    )
    too_long = MAX_SESSION_KEY_SECONDS + 1
    stolen = {**certificate, "public_key": b64(ATTACKER.public), "key_id": ATTACKER.key_id}
    cases = [
        case("a receipt signed under the session's key, certified by the agent's", good, None),
        case("the second of the chain", receipts[1], None),
        case(
            "a receipt signed by the agent's own key, with no session key",
            sealed(body(1, inside, key_id=ISSUER.key_id), ISSUER, "0" * 64),
            None,
        ),
        case(
            "a receipt of another session signed under this session's key",
            one(session="agent-1:s-2"),
            "its key is the key of another session",
        ),
        case(
            "a receipt of another agent signed under this agent's session key",
            one(agent="agent-2"),
            "its key is the key of another agent",
        ),
        case(
            "a receipt dated after the key ended",
            one(ISSUED + timedelta(hours=1)),
            "it is dated after its session key ended",
        ),
        case(
            "a receipt dated before the key began",
            one(ISSUED - timedelta(minutes=2)),
            "it is dated before its session key began",
        ),
        case("a receipt with no date", {**good, "ts": None}, "its hash is not that of its content"),
        case(
            "a session key certified by a key that is not the agent's",
            one(cert=resigned(certificate, OTHER_ISSUER)),
            "no public key was given for the key",
        ),
        case(
            "the agent's key is not among the keys given",
            good,
            "no public key was given for the key",
            {OTHER_ISSUER.key_id: b64(OTHER_ISSUER.public)},
        ),
        case(
            "a certificate whose end was moved after it was signed",
            one(cert={**certificate, "expires": (ISSUED + timedelta(hours=20)).isoformat(timespec="milliseconds")}),
            "its session key is not signed by the agent's key",
        ),
        case(
            "a certificate whose key was replaced by another's",
            one(cert=stolen, key=ATTACKER, key_id=ATTACKER.key_id),
            "its session key is not signed by the agent's key",
        ),
        case(
            "a receipt signed by another key than the one certified",
            one(key=ATTACKER),
            "its signature is not the key's",
        ),
        case(
            "a signature that names another key than the certificate",
            {**good, "sig": {**good["sig"], "key_id": ATTACKER.key_id}},
            "its signature names another key than its session key",
        ),
        case(
            "a session key that lasts longer than a session key may",
            one(cert=longer),
            "its session key lasts longer than",
        ),
        case(
            "a certificate that is not a session key's",
            one(cert=resigned({**certificate, "kind": "something-else"}, ISSUER)),
            "its session key is not a session key",
        ),
        case(
            "a certificate signed over its canonical form alone, as a receipt is hashed, without the domain",
            one(cert=resigned(certificate, ISSUER, domain=b"")),
            "its session key is not signed by the agent's key",
        ),
        case(
            "a session key certified by another session's key",
            one(cert=resigned(certificate, SESSION_KEY)),
            "no public key was given for the key",
        ),
        case(
            "a session key given as if it were the agent's key, with no certificate",
            {**good, "sig": {k: v for k, v in good["sig"].items() if k != "session_key"}},
            "no public key was given for the key",
        ),
        case(
            "a certificate that is not an object",
            {**good, "sig": {**good["sig"], "session_key": "trust me"}},
            "its session key is not a session key",
        ),
    ]
    return {
        "about": (
            "A session's receipt key. The agent's key (IAM holds it) signs once a certificate for a key the "
            "Shield made for one session; the Shield signs that session's receipts under it. `certificate` is "
            "one; `certificate_hash` is what the agent's key signed: the SHA-256 of `domain` followed by the "
            "certificate's canonical form without `sig`. `receipts` is a chain signed under it, which verifies "
            "from the genesis with `keys`. Each case is one receipt and the keys a verifier was given "
            "({key_id: base64url}): `problem` is null when it verifies, else words the verifier's sentence "
            "holds. Every key is a test key made from the seed beside it. The Python package and the "
            "TypeScript one read this file and must agree on every line of it."
        ),
        "domain": SESSION_KEY_DOMAIN.decode("utf-8"),
        "max_seconds": MAX_SESSION_KEY_SECONDS,
        "too_long_seconds": too_long,
        "test_keys": {
            "the agent's": ISSUER.to_json(),
            "another agent's": OTHER_ISSUER.to_json(),
            "the session's": SESSION_KEY.to_json(),
            "an attacker's": ATTACKER.to_json(),
        },
        "keys": keys,
        "certificate": certificate,
        "certificate_hash": certificate_hash(certificate),
        "receipts": receipts,
        "cases": cases,
    }


def write() -> None:
    PATH.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def read() -> dict[str, Any]:
    return json.loads(PATH.read_text(encoding="utf-8"))


__all__ = [
    "AGENT",
    "ISSUED",
    "ISSUER",
    "SESSION",
    "SESSION_KEY",
    "SeededKey",
    "SessionSigner",
    "build",
    "read",
    "write",
]

if __name__ == "__main__":
    write()
