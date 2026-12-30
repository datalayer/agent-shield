# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Receipts: every decision, signed by the agent's key and chained to the one before (AARM R5, R6).

A receipt is one JSON object. It says the action (its kind, class, tool and
the digest of its arguments — never the arguments), the decision and what
decided it, who asked (the requester and the delegation chain down to the
agent), the agent's identity with its role and privileges, the policies in
force by version and hash, what the session had accumulated, and — for a
step-up or a deferral — how it was resolved.

Two things make it evidence:

- ``hash`` is the SHA-256 of the receipt's canonical form, and ``prev`` is
  the hash of the receipt before it in the same log: removing, reordering or
  rewriting a receipt breaks the chain;
- ``sig`` is an Ed25519 signature of that hash by the agent's key. Whoever
  holds the public key verifies a log offline (:func:`verify`), with nothing
  of the Shield running.

The canonical form is the JSON Canonicalization Scheme (RFC 8785) for the
values a receipt carries: objects with sorted keys, no insignificant space,
UTF-8, and no floating-point number (a drift is written in thousandths).
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

RECEIPT_VERSION = 1
ALGORITHM = "Ed25519"
GENESIS = "0" * 64


class ReceiptError(ValueError):
    """A receipt that cannot be written or does not verify."""


def canonical(value: Any) -> bytes:
    """The canonical bytes of a receipt's value (RFC 8785 for what a receipt carries)."""
    _no_floats(value)
    return _written(value)


def _written(value: Any) -> bytes:
    """The canonical bytes of a value known to hold no float and no key that is not a string."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _no_floats(value: Any) -> None:  # noqa: C901
    # The plain types first, by their exact type: a receipt is made of them, and asking what a value is
    # an instance of costs several times more. Anything else takes the general way below.
    kind = type(value)
    if kind is str or kind is int or kind is bool or value is None:
        return
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str and not isinstance(key, str):
                raise ReceiptError("a receipt's keys are strings")
            _no_floats(item)
    elif kind is list or kind is tuple:
        for item in value:
            _no_floats(item)
    elif isinstance(value, float):
        raise ReceiptError("a receipt carries no floating-point number: write thousandths")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ReceiptError("a receipt's keys are strings")
            _no_floats(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _no_floats(item)


def _plain(value: Any) -> Any:
    """Any JSON-like value made canonicalizable: a float becomes its shortest text."""
    # The plain types first, by their exact type (see `_no_floats`).
    kind = type(value)
    if kind is str or kind is int or kind is bool or value is None:
        return value
    if kind is dict:
        return {(k if type(k) is str else str(k)): _plain(v) for k, v in value.items()}
    if kind is list or kind is tuple:
        return [_plain(v) for v in value]
    if isinstance(value, float):
        return {"$float": repr(value)}
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(v) for v in (sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value)]
    if isinstance(value, (str, int, bool)):
        return value
    return str(value)


def digest(value: Any) -> str:
    """The SHA-256 of any JSON-like value, in its canonical form."""
    # `_plain` leaves no float and no key that is not a string: the check `canonical` makes is already met.
    return hashlib.sha256(_written(_plain(value))).hexdigest()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Signer(Protocol):
    """Whatever holds the agent's key: a file here, Vault's transit engine on Datalayer."""

    key_id: str

    def public_key(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as error:  # pragma: no cover - a dependency of the package
        raise ReceiptError("signing a receipt needs the 'cryptography' package") from error
    return ed25519


def key_id_of(public_key: bytes) -> str:
    """A key's id: the first 16 hex of its SHA-256, as a receipt names it."""
    return hashlib.sha256(public_key).hexdigest()[:16]


class LocalSigner:
    """An Ed25519 key kept in a file only its owner reads; made the first time it is asked for."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_key_path()
        ed25519 = _ed25519()
        from cryptography.hazmat.primitives import serialization

        if self.path.is_file():
            self._key = ed25519.Ed25519PrivateKey.from_private_bytes(unb64(self.path.read_text("ascii").strip()))
        else:
            self._key = ed25519.Ed25519PrivateKey.generate()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            raw = self._key.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(b64(raw) + "\n")
        self._public = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = key_id_of(self._public)

    def public_key(self) -> bytes:
        return self._public

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


class RemoteSigner:
    """A key somebody else holds (Vault's transit engine, behind IAM): this side only asks for signatures."""

    def __init__(self, public_key: bytes, sign: Callable[[bytes], bytes], key_id: str | None = None) -> None:
        self._public = public_key
        self._sign = sign
        self.key_id = key_id or key_id_of(public_key)

    def public_key(self) -> bytes:
        return self._public

    def sign(self, message: bytes) -> bytes:
        return self._sign(message)


def shield_home() -> Path:
    return Path(os.environ.get("AGENT_SHIELD_HOME", str(Path.home() / ".agent-shield")))


def default_key_path() -> Path:
    return shield_home() / "keys" / "agent.ed25519"


def default_receipts_path() -> Path:
    return shield_home() / "receipts.jsonl"


def sealed(body: Mapping[str, Any], signer: Signer, prev: str) -> dict[str, Any]:
    """A receipt's body with its place in the chain, its hash and its signature."""
    receipt = {**_plain(dict(body)), "v": RECEIPT_VERSION, "prev": prev}
    receipt.pop("hash", None)
    receipt.pop("sig", None)
    # Made plain above, with a version and a hash beside: the check `canonical` makes is already met.
    value = hashlib.sha256(_written(receipt)).hexdigest()
    signature = signer.sign(bytes.fromhex(value))
    receipt["hash"] = value
    receipt["sig"] = {"alg": ALGORITHM, "key_id": signer.key_id, "value": b64(signature)}
    return receipt


@dataclass(frozen=True)
class Verification:
    """What verifying a log found."""

    receipts: int
    problems: tuple[str, ...]
    head: str
    keys: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_json(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "receipts": self.receipts,
            "head": self.head,
            "keys": list(self.keys),
            "problems": list(self.problems),
        }


def verify_one(receipt: Mapping[str, Any], keys: Mapping[str, bytes]) -> str | None:
    """Why one receipt does not verify, or None: its hash is its own and its signature is the key's."""
    signature = receipt.get("sig")
    if not isinstance(signature, Mapping):
        return "it carries no signature"
    body = {k: v for k, v in receipt.items() if k not in ("hash", "sig")}
    try:
        value = hashlib.sha256(canonical(body)).hexdigest()
    except ReceiptError as error:
        return str(error)
    if value != receipt.get("hash"):
        return "its hash is not that of its content: it was changed after it was signed"
    if signature.get("alg") != ALGORITHM:
        return f"its signature is {signature.get('alg')!r}, not {ALGORITHM}"
    key = keys.get(str(signature.get("key_id")))
    if key is None:
        return f"no public key was given for the key {signature.get('key_id')!r}"
    ed25519 = _ed25519()
    from cryptography.exceptions import InvalidSignature

    try:
        ed25519.Ed25519PublicKey.from_public_bytes(key).verify(unb64(str(signature.get("value"))), bytes.fromhex(value))
    except (InvalidSignature, ValueError):
        return "its signature is not the key's"
    agent = receipt.get("agent")
    if isinstance(agent, Mapping) and agent.get("key_id") != signature.get("key_id"):
        return "it is signed by another key than its agent's"
    return None


def verify(receipts: Iterable[Mapping[str, Any]], keys: Mapping[str, bytes], *, prev: str = GENESIS) -> Verification:
    """A log verified offline: every receipt's hash and signature, and the chain from ``prev``."""
    problems: list[str] = []
    count = 0
    seen: set[str] = set()
    for count, receipt in enumerate(receipts, start=1):
        name = f"receipt {receipt.get('seq', count)} ({str(receipt.get('id', ''))[:8]})"
        if receipt.get("prev") != prev:
            problems.append(f"{name}: it does not follow the receipt before it — one was removed, added or reordered")
        problem = verify_one(receipt, keys)
        if problem:
            problems.append(f"{name}: {problem}")
        signature = receipt.get("sig")
        if isinstance(signature, Mapping):
            seen.add(str(signature.get("key_id")))
        prev = str(receipt.get("hash") or prev)
    return Verification(receipts=count, problems=tuple(problems), head=prev, keys=tuple(sorted(seen)))


def _tail(path: Path, count: int) -> list[str]:
    """The last ``count`` lines of ``path`` that hold something, read from its end."""
    with path.open("rb") as handle:
        handle.seek(0, 2)
        end = handle.tell()
        data = b""
        while end > 0 and len([line for line in data.split(b"\n") if line.strip()]) <= count:
            start = max(0, end - 65536)
            handle.seek(start)
            data = handle.read(end - start) + data
            end = start
    lines = data.split(b"\n")
    if end > 0:
        # The read stopped inside the file: its first line is cut, and may start inside a character.
        lines = lines[1:]
    return [line.decode("utf-8") for line in lines if line.strip()][-count:]


def _state(handle: Any) -> tuple[int, int, int]:
    """What says a file is the one left: its inode, its size and its time of change."""
    found = os.fstat(handle.fileno())
    return found.st_ino, found.st_size, found.st_mtime_ns


class ReceiptLog:
    """Receipts appended to a JSON Lines file, each chained to the last line of it."""

    def __init__(self, path: Path | None = None, *, persist: bool = True) -> None:
        self.path = path or default_receipts_path()
        self.persist = persist
        self._memory: list[dict[str, Any]] = []
        self._head: str | None = None
        self._seq: int | None = None
        # The file as this log left it (its inode, size and time of change): while it is the same, the end
        # of the chain is the one held, and the file is not read to find it.
        self._left: tuple[int, int, int] | None = None

    def _last(self) -> tuple[str, int]:
        if not self.persist:
            if self._head is None or self._seq is None:
                return GENESIS, 0
            return self._head, self._seq
        rows = self.rows(last=1)
        return (str(rows[-1]["hash"]), int(rows[-1].get("seq", 0))) if rows else (GENESIS, 0)

    @property
    def head(self) -> str:
        return self._last()[0]

    def append(self, body: Mapping[str, Any], signer: Signer) -> dict[str, Any]:
        """Seal ``body`` onto the last receipt of the log.

        The file is locked while its last line is read and the new one written:
        several processes of one machine (an agent, a proxy, the CLI) keep one chain.
        """
        if not self.persist:
            prev, seq = self._last()
            receipt = sealed({**body, "seq": seq + 1}, signer, prev)
            self._memory.append(receipt)
            self._head, self._seq = receipt["hash"], seq + 1
            return receipt
        try:
            handle = self.path.open("a+", encoding="utf-8")
        except FileNotFoundError:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            handle = self.path.open("a+", encoding="utf-8")
        with handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                if self._left is not None and self._left == _state(handle) and self._head is not None:
                    # Nobody wrote since this log did: the chain's end is the receipt it wrote last.
                    prev, seq = self._head, self._seq or 0
                else:
                    prev, seq = self._last()
                receipt = sealed({**body, "seq": seq + 1}, signer, prev)
                # Sealed from a plain body: the check `canonical` makes is already met.
                handle.write(_written(receipt).decode("utf-8") + "\n")
                handle.flush()
                self._head, self._seq, self._left = receipt["hash"], seq + 1, _state(handle)
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return receipt

    def rows(self, *, last: int | None = None) -> list[dict[str, Any]]:
        if not self.persist:
            return list(self._memory if last is None else self._memory[-last:])
        if not self.path.is_file():
            return []
        if last is not None:
            lines = _tail(self.path, last)
        else:
            lines = [line for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [json.loads(line) for line in lines]

    def verify(self, keys: Mapping[str, bytes]) -> Verification:
        return verify(self.rows(), keys)


def public_keys(rows: Sequence[Mapping[str, Any]] | None = None, *, path: Path | None = None) -> dict[str, bytes]:
    """The public keys a verifier was given: a ``{key_id: base64}`` JSON file."""
    target = path or (shield_home() / "keys" / "public.json")
    if not target.is_file():
        return {}
    return {str(k): unb64(str(v)) for k, v in json.loads(target.read_text("utf-8")).items()}


def publish_key(signer: Signer, *, path: Path | None = None) -> Path:
    """Write the signer's public key beside the others, for whoever verifies."""
    target = path or (shield_home() / "keys" / "public.json")
    known = {k: b64(v) for k, v in public_keys(path=target).items()}
    known[signer.key_id] = b64(signer.public_key())
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(known, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def telemetry_row(receipt: Mapping[str, Any], **labels: Any) -> dict[str, Any]:
    """A receipt as a telemetry event: identifiers, digests and words (AARM R8)."""
    action = receipt.get("action") or {}
    agent = receipt.get("agent") or {}
    requester = receipt.get("requester") or {}
    policy = receipt.get("policy") or {}
    base = receipt.get("base") or {}
    resolution = receipt.get("resolution") or {}
    intent = receipt.get("intent") or {}
    row = {
        "event": "receipt",
        "ts": receipt.get("ts"),
        "receipt": receipt.get("id"),
        "seq": receipt.get("seq"),
        "session": receipt.get("session"),
        "decision": receipt.get("decision"),
        "classification": receipt.get("classification"),
        "decided_by": base.get("decided_by"),
        "kind": action.get("kind"),
        "class": action.get("class"),
        "tool": action.get("tool"),
        "agent": agent.get("id"),
        "key_id": agent.get("key_id"),
        "requester": f"{requester.get('type')}:{requester.get('id')}" if requester else None,
        "policy_hash": policy.get("hash"),
        "prev": receipt.get("prev"),
        "hash": receipt.get("hash"),
        "reason": receipt.get("reason"),
        "resolution": resolution.get("outcome"),
        "resolved_by": resolution.get("by"),
        "drift_permille": intent.get("drift_permille"),
        **labels,
    }
    return {k: v for k, v in row.items() if v is not None}


__all__ = [
    "ALGORITHM",
    "GENESIS",
    "RECEIPT_VERSION",
    "LocalSigner",
    "ReceiptError",
    "ReceiptLog",
    "RemoteSigner",
    "Signer",
    "Verification",
    "b64",
    "canonical",
    "default_key_path",
    "default_receipts_path",
    "digest",
    "key_id_of",
    "public_keys",
    "publish_key",
    "sealed",
    "shield_home",
    "telemetry_row",
    "unb64",
    "verify",
    "verify_one",
]
