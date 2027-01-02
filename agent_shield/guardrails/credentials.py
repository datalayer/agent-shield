# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Credentials are never shown: one redaction for the audit, the receipts and what a model reads.

Two things are redacted, each as :data:`REDACTED`:

- **a secret the process holds**, by its value: every environment variable
  whose name says it is one (:func:`is_secret_name`: ``*_KEY``, ``*_TOKEN``,
  ``*_SECRET``, ``*_PASSWORD``…), and every value given as one
  (:func:`hold`) — an MCP server's expanded header, a deployment's secret;
- **what looks like a credential**, by its shape (:data:`SHAPES`): a private
  key, an AWS key, a GitHub or Slack token, an API key, a signed token, a
  bearer token, a value written after a secret's name.

:func:`redact` is what every string written or shown goes through:
the audit's rows, a receipt's content, and — in a host that runs a model —
its instructions, a tool's description, a tool's result, a tool's error.

What it cannot do: a secret changed before it is said — reversed, encoded —
is matched by no value and by no shape.
"""

from __future__ import annotations

import json
import os
import re
import threading
from base64 import urlsafe_b64decode
from collections.abc import Callable, Iterator, Mapping
from functools import lru_cache
from typing import Any, NamedTuple

#: What a credential becomes in what is written or shown.
REDACTED = "[redacted]"

#: The kind a secret the process holds is said as.
HELD = "a stored secret"

#: A value shorter than this is never held: ``true``, a port, a name — redacting
#: them would redact every word that matches.
MIN_SECRET_LENGTH = 8

#: Most prefixes are a credential's own wherever they are written: after a
#: hyphen (``backup-AKIA…``), or inside a word (``keyAKIA…``). ``sk-`` is not:
#: a random id such as a PAP operation's (``…-sk-…``) or a ``task-…`` holds it,
#: and redacting it lost the operation from the record now and then. There, and
#: for a token shorter than its service makes, the prefix has to start a token.
#:
#: An API key: starting one, any length a test key has; after a hyphen or an
#: underscore, the length keys have; inside a word, what only a key holds.
_API_KEY = (
    r"sk-(?:"
    r"(?<![A-Za-z0-9_\-]sk-)(?:ant-[A-Za-z0-9_\-]{8,}|[A-Za-z0-9_\-]{16,})"
    r"|(?<![A-Za-z0-9]sk-)(?:(?:ant|proj)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9_\-]{32,})"
    r"|ant-[a-z]{3,8}[0-9]{2}-[A-Za-z0-9_\-]{20,}"
    r"|proj-[A-Za-z0-9_\-]{40,}"
    r")"
)
#: What may be a signed token: three texts or more with a dot between them. A try starts where a text does, so
#: that a long one is read once.
_DOTTED = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{10,}(?:\.[A-Za-z0-9_\-]{10,}){2,}")
_BLANKS = b" \t\r\n"
#: A JSON object from its brace to its first name.
_OBJECT = re.compile(rb"\{[ \t\r\n]*\"")
#: How short a token's header may be.
_HEADER = 13


def _decoded(text: str, at: int = 0) -> bytes:
    """What a text in base64 says from a place on."""
    return urlsafe_b64decode(text[at : len(text) - (len(text) - at) % 4])


def _is_json(text: str) -> bool:
    """Whether a text in base64 starts as a JSON object does."""
    return _OBJECT.match(_decoded(text).lstrip(_BLANKS)) is not None


def _header_in(text: str) -> int | None:
    """Where the first JSON header starts in a text that may have a word before it.

    The text is decoded from each of its first four places, which is all the
    ways it can be read, and its objects looked for there: one starts at its
    brace or at a blank before it, where three bytes are four letters.
    """
    found: list[int] = []
    for at in range(4):
        said = _decoded(text, at)
        for match in _OBJECT.finditer(said):
            brace = match.start()
            first = brace
            while first and said[first - 1] in _BLANKS:
                first -= 1
            start = at + (first + 2) // 3 * 4
            if (first + 2) // 3 * 3 <= brace and len(text) - start >= _HEADER:
                found.append(start)
                break
    return min(found, default=None)


def _signed_in(text: str) -> Iterator[tuple[int, int]]:
    """Where the signed tokens of a text are.

    One whose header starts as they do (``eyJ``) is one by its shape. Any
    other, and one written inside a word, is one when its header and what it
    says both are JSON: a host's name has three parts too. Two that run over
    each other are said as one, to the end of the last.
    """
    for run in _DOTTED.finditer(text):
        parts = run.group().split(".")
        offset, start, end = run.start(), -1, -1
        for index, part in enumerate(parts[:-2]):
            at: int | None = None
            if part.startswith("eyJ") and len(part) >= _HEADER:
                at = 0
            elif _is_json(parts[index + 1]):
                at = _header_in(part)
            if at is not None:
                if offset + at >= end:
                    if end >= 0:
                        yield start, end
                    start = offset + at
                end = offset + len(part) + len(parts[index + 1]) + len(parts[index + 2]) + 2
            offset += len(part) + 1
        if end >= 0:
            yield start, end


def _kept_then_redacted(match: re.Match[str]) -> str:
    return match.group(1) + REDACTED


class Shape(NamedTuple):
    """What one kind of credential looks like, and what a text must hold for it to be there."""

    kind: str
    pattern: re.Pattern[str]
    #: One of these, as written…
    as_written: tuple[str, ...] = ()
    #: …or one of these in the text lowered. A pattern is put only to a text that holds one, which costs a
    #: search of the text for a few letters where the pattern costs a try at every position.
    any_case: tuple[str, ...] = ()
    #: Whether the shape is a credential's own (a key's prefix, a key block). The two that are not read
    #: what follows a word — ``Bearer …``, ``token = …`` — which source code and documentation say too.
    precise: bool = True
    #: What says where the shape is, for one its pattern only tells where to look for.
    spans: Callable[[str], Iterator[tuple[int, int]]] | None = None

    def is_in(self, text: str) -> bool:
        if self.spans is not None:
            return next(self.spans(text), None) is not None
        return self.pattern.search(text) is not None

    def redacted_in(self, text: str) -> str:
        if self.spans is None:
            return self.pattern.sub(_kept_then_redacted if self.pattern.groups else REDACTED, text)
        said, at = [], 0
        for start, end in self.spans(text):
            said += [text[at:start], REDACTED]
            at = end
        return "".join((*said, text[at:])) if said else text


#: What a credential looks like, by kind, in the order the patterns are put to a text. Precise patterns
#: only: a check that cries wolf is turned off, and then it checks nothing.
SHAPES: tuple[Shape, ...] = (
    Shape(
        "a private key",
        re.compile(
            r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|\Z)", re.DOTALL
        ),
        ("PRIVATE KEY-----",),
    ),
    Shape("an API key", re.compile(_API_KEY), ("sk-",)),
    Shape("an AWS access key", re.compile(r"A(?:KI|SI)A[0-9A-Z]{16}"), ("AKIA", "ASIA")),
    Shape(
        "a GitHub token",
        re.compile(r"gh[pousr]_(?:[A-Za-z0-9]{36,}|(?<![A-Za-z0-9_\-]gh[pousr]_)[A-Za-z0-9]{16,}\b)"),
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    Shape("a Slack token", re.compile(r"xox[abposr]-[A-Za-z0-9\-]{10,}"), ("xox",)),
    # Not inside a word: four letters that a picture in base64 holds now and then.
    Shape("a Google API key", re.compile(r"AIza(?<![A-Za-z0-9_]AIza)[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_])"), ("AIza",)),
    Shape("a signed token", _DOTTED, (".",), spans=_signed_in),
    Shape("a bearer token", re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.=]{8,}"), (), ("bearer",), False),
    Shape(
        "a secret said by its name",
        re.compile(
            r"(?i)((?:api[_-]?key|secret|token|password|passwd|credential)[A-Za-z0-9_]*\s*[=:]\s*[\"']?)([^\s\"']{4,})"
        ),
        (),
        ("key", "secret", "token", "passw", "credential"),
        False,
    ),
)

#: The order a text is redacted in, which is not the one the kinds are said in: what holds another goes
#: first. A key's letters may be anywhere in a signature, and redacted alone they would leave the rest of
#: the token to be read.
_RANK = {"a private key": 0, "a signed token": 1, "an AWS access key": 3}
_TO_REDACT = tuple(sorted(SHAPES, key=lambda shape: _RANK.get(shape.kind, 2) if shape.precise else 4))

#: The words of a variable's name that make it a secret, as a part of the name
#: (``EARTHDATA_TOKEN``, ``DATALAYER_AGENT_USER_SECRET_<UID>``, ``GH_PAT``)…
_SECRET_WORDS = frozenset(
    {
        "KEY",
        "APIKEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PAT",
        "CREDENTIAL",
        "CREDENTIALS",
        "COOKIE",
        "AUTHORIZATION",
        "JWT",
        "BEARER",
    }
)
#: …or anywhere in it (``MYTOKENVALUE``, ``DBPASSWD``)…
_SECRET_WITHIN = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL")
#: …unless the name ends with a word that says it is not the secret itself:
#: where it is, who it is for, how long it lives (``DATALAYER_API_KEY_URL``,
#: ``AWS_ACCESS_KEY_ID``, ``JWT_TOKEN_TTL``).
_NOT_THE_SECRET = frozenset(
    {
        "URL",
        "URI",
        "HOST",
        "PORT",
        "PATH",
        "FILE",
        "DIR",
        "ID",
        "NAME",
        "USER",
        "USERNAME",
        "TYPE",
        "KIND",
        "TTL",
        "EXPIRY",
        "EXPIRES",
        "LIMIT",
        "LENGTH",
        "ENABLED",
        "DISABLED",
        "VALIDATE",
        "HEADER",
        "SCOPE",
        "SCOPES",
        "ALGORITHM",
        "ALG",
    }
)
#: An id that is the secret: Vault's AppRole ``secret_id``.
_SECRET_ENDINGS = ("SECRET_ID",)
#: Secrets whose names no word above gives away: LinkedIn's session cookie is named after the cookie.
_SECRET_NAMES = frozenset({"LINKEDIN_LI_AT"})
_WORDS = re.compile(r"[^A-Z0-9]+")
#: What a base64 text is made of. A value that starts like a path and holds something else (a dot, a
#: tilde) is a path; one that holds nothing else may be a secret that starts with a slash, and is held.
_BASE64_ONLY = re.compile(r"[A-Za-z0-9+/=_\-]*\Z")

#: An argument or a header that sends a credential: what is expanded into it
#: is held, whatever the variable it came from is called.
SENDS_CREDENTIAL = re.compile(r"authorization|bearer|token|secret|password|api[-_]?key|x-[a-z-]*key", re.IGNORECASE)


@lru_cache(maxsize=4096)
def is_secret_name(name: str) -> bool:
    """Whether a variable's name says its value is a secret."""
    upper = name.upper()
    if upper in _SECRET_NAMES:
        return True
    words = [word for word in _WORDS.split(upper) if word]
    if not words:
        return False
    if words[-1] in _NOT_THE_SECRET and not upper.endswith(_SECRET_ENDINGS):
        return False
    return any(word in _SECRET_WORDS for word in words) or _SECRET_WITHIN.search(upper) is not None


def _secret_value(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) < MIN_SECRET_LENGTH:
        return ""
    if text.startswith(("/", "~", "./")) and not _BASE64_ONLY.match(text):
        # A path names where a secret is, not the secret.
        return ""
    return text


# -- the secrets the process holds -------------------------------------------------------------

_lock = threading.Lock()
_held: set[str] = set()
#: The held set and the environment's secrets as they were when the values below were put in order.
_ordered: tuple[int, tuple[str, ...] | None, tuple[str, ...]] = (-1, None, ())
_changes = 0
#: The process's environment as it was last read, and the secrets it named.
_environment: tuple[dict[Any, Any] | None, tuple[str, ...]] = (None, ())


def hold(value: Any) -> None:
    """Hold ``value`` as a secret: redacted wherever it would be written or shown."""
    global _changes
    text = _secret_value(value)
    if text:
        with _lock:
            if text not in _held:
                _held.add(text)
                _changes += 1


def hold_env(env: Mapping[str, Any]) -> None:
    """Hold the values of ``env`` whose names say they are secrets."""
    for name, value in env.items():
        if is_secret_name(str(name)):
            hold(value)


def hold_expansion(raw: str, name: str, value: str) -> None:
    """Hold what ``${name}`` expanded to in ``raw`` when it is a credential.

    The variable's name says so, or ``raw`` sends one (``Authorization: Bearer ${…}``).
    """
    if value and (is_secret_name(name) or SENDS_CREDENTIAL.search(raw)):
        hold(value)


def release(value: Any) -> None:
    """No longer hold ``value`` (a secret taken back)."""
    global _changes
    text = str(value or "").strip()
    with _lock:
        if text in _held:
            _held.discard(text)
            _changes += 1


def _named(environment: Mapping[str, Any]) -> tuple[str, ...]:
    found = []
    for name, value in environment.items():
        if is_secret_name(str(name)):
            text = _secret_value(value)
            if text:
                found.append(text)
    return tuple(found)


def _of_the_process() -> tuple[str, ...]:
    """The secrets the process's environment names, read again only when the environment changed."""
    global _environment
    data = getattr(os.environ, "_data", None)
    if not isinstance(data, dict):
        return _named(os.environ)
    seen, values = _environment
    if seen is not None and seen == data:
        return values
    values = _named(dict(os.environ))
    _environment = (dict(data), values)
    return values


def _secrets(environment: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Every secret to redact by its value, longest first."""
    global _ordered
    if environment is not None:
        named = _named(environment)
        if not named and not _held:
            return ()
        return tuple(sorted({*_held, *named}, key=lambda text: (-len(text), text)))
    named = _of_the_process()
    changes, of, ordered = _ordered
    if changes == _changes and of is named:
        return ordered
    with _lock:
        changes = _changes
        ordered = tuple(sorted({*_held, *named}, key=lambda text: (-len(text), text)))
    _ordered = (changes, named, ordered)
    return ordered


def held_secrets(*, environment: Mapping[str, Any] | None = None) -> list[str]:
    """Every secret held now, longest first: what was given to :func:`hold` and what the environment names.

    ``environment`` stands for the process's own when given.
    """
    return list(_secrets(environment))


# -- redaction --------------------------------------------------------------------------------


def _lowered(text: str) -> str:
    """The text lowered, to look for what a pattern that ignores case needs; empty when no such look is safe.

    Outside ASCII such a pattern matches letters ``lower`` does not turn into the pattern's own (a long s,
    a Kelvin sign, a dotless i): the pattern is put to the text.
    """
    return text.lower() if text.isascii() else ""


def _may_hold(shape: Shape, text: str, lowered: str | None) -> bool:
    """Whether a text holds what a shape needs: only then is the shape's pattern put to it."""
    for need in shape.as_written:
        if need in text:
            return True
    if not shape.any_case:
        return False
    if not lowered:
        return True
    return any(need in lowered for need in shape.any_case)


def redact(text: str, *, environment: Mapping[str, Any] | None = None, precise: bool = False) -> str:
    """The text with every credential in it replaced by ``[redacted]``.

    The secrets held, by their value, longest first; then what looks like
    one, by its shape. A text that holds none is returned as it is.

    Parameters
    ----------
    text : str
        What is about to be written or shown.
    environment : mapping, optional
        The environment whose secrets are redacted by value, in place of
        the process's own. The values given to :func:`hold` are redacted
        either way.
    precise : bool
        Only the shapes that are a credential's own. What is written to a
        log is redacted by every shape (the default). What a model or a
        person reads — a file, a command's output, documentation — is
        redacted precisely, or ``token = load()`` would lose its right side.
    """
    if not text:
        return text
    for value in _secrets(environment):
        if value in text:
            text = text.replace(value, REDACTED)
    lowered: str | None = None
    for shape in _TO_REDACT:
        if precise and not shape.precise:
            continue
        if lowered is None and shape.any_case:
            lowered = _lowered(text)
        if _may_hold(shape, text, lowered):
            said = shape.redacted_in(text)
            if said is not text:
                text, lowered = said, None
    return text


def redacted(value: Any, *, environment: Mapping[str, Any] | None = None, precise: bool = False) -> Any:
    """``value`` with every credential in it redacted, its shape kept.

    Text, and the text of a list, a tuple or a mapping, is redacted in place
    of its own; any other value that holds one is said as its redacted text.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact(value, environment=environment, precise=precise)
    if isinstance(value, Mapping):
        return {key: redacted(inner, environment=environment, precise=precise) for key, inner in value.items()}
    if isinstance(value, list):
        return [redacted(inner, environment=environment, precise=precise) for inner in value]
    if isinstance(value, tuple):
        return tuple(redacted(inner, environment=environment, precise=precise) for inner in value)
    text = str(value)
    said = redact(text, environment=environment, precise=precise)
    return value if said == text else said


def _text_of(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)


def credentials_in(value: Any, *, environment: Mapping[str, Any] | None = None, precise: bool = False) -> list[str]:
    """The kinds of credential a value holds, each once: a stored secret first, then by shape.

    ``precise`` reads only the shapes that are a credential's own, as :func:`redact` does.
    """
    text = _text_of(value)
    found: list[str] = []
    if any(secret in text for secret in _secrets(environment)):
        found.append(HELD)
    lowered = _lowered(text)
    for shape in SHAPES:
        if precise and not shape.precise:
            continue
        if shape.kind not in found and _may_hold(shape, text, lowered) and shape.is_in(text):
            found.append(shape.kind)
    return found


__all__ = [
    "HELD",
    "MIN_SECRET_LENGTH",
    "REDACTED",
    "SENDS_CREDENTIAL",
    "SHAPES",
    "Shape",
    "credentials_in",
    "held_secrets",
    "hold",
    "hold_env",
    "hold_expansion",
    "is_secret_name",
    "redact",
    "redacted",
    "release",
]
