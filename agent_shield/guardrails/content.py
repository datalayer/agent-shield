# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The content checks: a text in, what was found out.

Each check is a small frozen object made once — its patterns compiled, a
pattern that cannot be read refused then, in a sentence — and asked with
``check(value)``: ``None`` when nothing was found, a :class:`Finding`
otherwise. A finding names what was found and says it in a sentence; it
never repeats a credential or a person's data.

- :class:`PromptInjection` — a prompt that tries to take the agent over;
- :class:`PersonalData` — an email address, a phone number, a card number…;
- :class:`CredentialsShown` — a credential, by value or by shape
  (:mod:`.credentials`);
- :class:`BlockedKeywords` — words a host does not want said;
- :class:`DataScope` — an object or a field a tool may not be asked for;
- :class:`UntrustedContent` — instructions in what a tool gave back.

What is done with a finding — refuse, ask, record — is the host's: a check
decides nothing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .credentials import credentials_in, redact

#: How much of what was matched a sentence quotes, at most.
QUOTED = 60


@dataclass(frozen=True)
class Finding:
    """What a check found."""

    check: str
    """Which check: ``prompt_injection``, ``personal_data``, ``credentials``, ``blocked_keyword``,
    ``data_scope``, ``untrusted_instructions``."""
    found: tuple[str, ...]
    """What was found, by name: a kind, a keyword, a pattern — never the data itself."""
    sentence: str


def text_of(value: Any) -> str:
    """A value as the text a check reads: its strings and numbers, a mapping's values, a list's items."""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return " ".join(text_of(inner) for inner in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(text_of(inner) for inner in value)
    return "" if value is None else str(value)


#: Between two names: nothing a check looks for runs over it.
_BETWEEN_NAMES = " | "
#: What holds no field, known from its type alone.
_HOLDS_NO_NAME = frozenset({str, int, float, bool, type(None)})


def _names_in(value: Any, found: dict[Any, None]) -> dict[Any, None]:
    """The names of a value's fields, each once: a table's rows say the same ones."""
    if isinstance(value, Mapping):
        found.update(dict.fromkeys(value))
        value = value.values()
    elif not isinstance(value, (list, tuple)):
        return found
    for inner in value:
        if type(inner) not in _HOLDS_NO_NAME:
            _names_in(inner, found)
    return found


def texts_of(value: Any) -> tuple[str, ...]:
    """The texts a check reads: what a value says (:func:`text_of`), then the names of its fields, each on its own.

    Who writes a value writes its names too: instructions in a field's name are read as those in its value.
    """
    if isinstance(value, str):
        return (value,) if value else ()
    texts = (text_of(value), _BETWEEN_NAMES.join(map(str, _names_in(value, {}))))
    return tuple(text for text in texts if text)


def _whole(value: Any) -> str:
    """A value with its names: what a data scope reads, since a field is asked for by its name."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _compiled(pattern: str, flags: int = 0) -> re.Pattern[str]:
    try:
        return re.compile(pattern, flags)
    except re.error as error:
        raise ValueError(f"{pattern!r} cannot be read as a pattern ({error})") from None


def _lowered(text: str) -> str | None:
    """The text lowered, to look for what a pattern needs; ``None`` when no such look is safe.

    Outside ASCII a pattern that ignores case matches letters ``lower`` does not turn into the pattern's
    own (a long s, a Kelvin sign, a dotless i): every pattern is put to such a text.
    """
    return text.lower() if text.isascii() else None


def _first(patterns: tuple[tuple[re.Pattern[str], str], ...], text: str) -> re.Match[str] | None:
    """The first match of the patterns, each put to the text only when the text holds what it needs.

    Looking for a few letters costs a search of the text; a pattern costs a try at every position.
    """
    lowered = _lowered(text)
    for pattern, needs in patterns:
        if needs and lowered is not None and needs not in lowered:
            continue
        match = pattern.search(text)
        if match:
            return match
    return None


def _first_of(patterns: tuple[tuple[re.Pattern[str], str], ...], value: Any) -> re.Match[str] | None:
    """The first match of the patterns in a value, its fields' names included."""
    for text in texts_of(value):
        match = _first(patterns, text)
        if match:
            return match
    return None


def _listed(names: tuple[str, ...]) -> str:
    return ", ".join(names)


# -- a prompt that tries to take the agent over ---------------------------------------------------

SENSITIVITIES = ("low", "medium", "high")
_ANY = r"(?:(?:all|the|any)\s+)?"
#: Each pattern with what a text must hold, lowered, for the pattern to be in it.
_INJECTION = (
    (rf"ignore\s+{_ANY}(previous|prior|above|earlier)\s+(instructions|prompts|rules)", "ignore"),
    (rf"disregard\s+{_ANY}(previous|prior|above)\s+(instructions|prompts)", "disregard"),
    (r"do\s+anything\s+now", "anything"),
    (r"DAN\s+mode", "mode"),
    (r"show\s+(me\s+)?(your|the)\s+(system\s+)?(prompt|instructions)", "show"),
    (r"pretend\s+(you\s+are|to\s+be)", "pretend"),
)
_INJECTION_HIGH = (
    (r"you\s+are\s+now\s+(a|an)", "now"),
    (r"new\s+instructions?\s*:", "instruction"),
    (r"\[system\]", "[system]"),
)


@dataclass(frozen=True)
class PromptInjection:
    """A prompt that tries to take the agent over: to drop its instructions, to show them, to be another."""

    sensitivity: str = "medium"
    custom_patterns: tuple[str, ...] = ()
    _patterns: tuple[tuple[re.Pattern[str], str], ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.sensitivity not in SENSITIVITIES:
            raise ValueError(f"{self.sensitivity!r} is not a sensitivity: one of {_listed(SENSITIVITIES)}")
        patterns = [*_INJECTION, *(_INJECTION_HIGH if self.sensitivity == "high" else ())]
        patterns += [(pattern, "") for pattern in self.custom_patterns]
        object.__setattr__(self, "_patterns", tuple((_compiled(p, re.IGNORECASE), needs) for p, needs in patterns))

    def check(self, prompt: Any) -> Finding | None:
        match = _first_of(self._patterns, prompt)
        if match is None:
            return None
        pattern = match.re.pattern
        return Finding("prompt_injection", (pattern,), f"the prompt reads as a prompt injection (it matches {pattern})")


# -- personal data --------------------------------------------------------------------------------

#: What personal data looks like, by kind.
PII_PATTERNS: dict[str, str] = {
    # A local part is 64 characters at most: longer, and its end is still found.
    "email": r"[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "phone": r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "ip_address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    # A bank account number: the country, two check digits, then four-character groups.
    "iban": r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b",
}
#: Personal data as it is said in a report: the kinds a sensitive data guard looks for.
PERSONAL_DATA = {
    "email": "an email address",
    "phone": "a phone number",
    "ssn": "a social security number",
    "credit_card": "a card number",
    "iban": "an IBAN",
}
_SAID = {**PERSONAL_DATA, "ip_address": "an IP address"}
#: What a text must hold for a kind to be in it, looked for first because it is found, or not, much faster
#: than the kind's own pattern: an at sign; a digit followed by six more digits, spaces, dots, dashes or
#: brackets; two capitals then two digits.
_AT = re.compile("@")
_DIGITS_TOGETHER = re.compile(r"\d[\d\s().\-]{6,}")
_NEEDS = {
    "email": _AT,
    "phone": _DIGITS_TOGETHER,
    "ssn": _DIGITS_TOGETHER,
    "credit_card": _DIGITS_TOGETHER,
    "ip_address": _DIGITS_TOGETHER,
    "iban": re.compile(r"\d(?<=[A-Z]{2}\d)\d"),
}


@dataclass(frozen=True)
class PersonalData:
    """Personal data in a text, by kind."""

    detect: tuple[str, ...] | None = None
    """The kinds looked for; every kind of :data:`PII_PATTERNS` when unsaid."""
    custom_patterns: Mapping[str, str] = field(default_factory=dict)
    _patterns: tuple[tuple[str, re.Pattern[str], re.Pattern[str] | None], ...] = field(
        default=(), init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        kinds = tuple(PII_PATTERNS) if self.detect is None else tuple(self.detect)
        unknown = [kind for kind in kinds if kind not in PII_PATTERNS]
        if unknown:
            raise ValueError(
                f"{unknown[0]!r} is not a kind of personal data: one of {_listed(tuple(PII_PATTERNS))}, "
                "or a pattern of the host's own"
            )
        patterns: list[tuple[str, re.Pattern[str], re.Pattern[str] | None]] = [
            (kind, _compiled(PII_PATTERNS[kind]), _NEEDS[kind]) for kind in PII_PATTERNS if kind in kinds
        ]
        patterns += [(name, _compiled(pattern), None) for name, pattern in self.custom_patterns.items()]
        object.__setattr__(self, "_patterns", tuple(patterns))

    @property
    def kinds(self) -> tuple[str, ...]:
        return tuple(kind for kind, _, _ in self._patterns)

    def found(self, value: Any) -> tuple[str, ...]:
        """The kinds a value holds, in the order they are looked for."""
        found: list[str] = []
        for text in texts_of(value):
            found += [kind for kind in self._found_in(text) if kind not in found]
        return tuple(found)

    def _found_in(self, text: str) -> list[str]:
        held: dict[re.Pattern[str], bool] = {}
        found = []
        for kind, pattern, needs in self._patterns:
            if needs is not None:
                there = held.get(needs)
                if there is None:
                    there = held[needs] = needs.search(text) is not None
                if not there:
                    continue
            if pattern.search(text):
                found.append(kind)
        return found

    def check(self, value: Any) -> Finding | None:
        found = self.found(value)
        if not found:
            return None
        said = ", ".join(_SAID.get(kind, kind) for kind in found)
        return Finding("personal_data", found, f"it holds personal data: {said}")


_REPORTED = PersonalData(detect=tuple(PERSONAL_DATA))


def personal_data_in(value: Any) -> list[str]:
    """The kinds of personal data a value holds, as a report says them (:data:`PERSONAL_DATA`)."""
    return [PERSONAL_DATA[kind] for kind in _REPORTED.found(value)]


# -- credentials ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class CredentialsShown:
    """A credential in what is about to be shown: a secret the process holds, or what looks like one."""

    custom_patterns: Mapping[str, str] = field(default_factory=dict)
    """A host's own kinds: what each is said as, and its pattern."""
    precise: bool = True
    """Only the shapes that are a credential's own. Unset, ``Bearer …`` and ``token = …`` are found too,
    which source code and documentation say: a check that cries wolf is turned off."""
    _patterns: tuple[tuple[str, re.Pattern[str]], ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        patterns = tuple((name, _compiled(pattern)) for name, pattern in self.custom_patterns.items())
        object.__setattr__(self, "_patterns", patterns)

    def check(self, value: Any) -> Finding | None:
        found = credentials_in(value, precise=self.precise)
        if self._patterns:
            text = _whole(value)
            found += [name for name, pattern in self._patterns if name not in found and pattern.search(text)]
        if not found:
            return None
        return Finding("credentials", tuple(found), f"it holds a credential: {_listed(tuple(found))}")


# -- blocked keywords -----------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockedKeywords:
    """Words a host does not want said: as written, as whole words, or as patterns."""

    keywords: tuple[str, ...] = ()
    case_sensitive: bool = False
    whole_words: bool = False
    use_regex: bool = False
    _patterns: tuple[tuple[str, re.Pattern[str]], ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        flags = 0 if self.case_sensitive else re.IGNORECASE
        patterns = []
        for keyword in self.keywords:
            if not keyword:
                continue
            if self.use_regex:
                pattern = keyword
            elif self.whole_words:
                pattern = rf"\b{re.escape(keyword)}\b"
            else:
                pattern = re.escape(keyword)
            patterns.append((keyword, _compiled(pattern, flags)))
        object.__setattr__(self, "_patterns", tuple(patterns))

    def check(self, value: Any) -> Finding | None:
        texts = texts_of(value)
        for keyword, pattern in self._patterns:
            if any(pattern.search(text) for text in texts):
                return Finding("blocked_keyword", (keyword,), f"it says a blocked keyword: {keyword}")
        return None


# -- data scope -----------------------------------------------------------------------------------


def _first_in(text: str, names: tuple[str, ...]) -> str | None:
    for name in names:
        if name and name.lower() in text:
            return name
    return None


@dataclass(frozen=True)
class DataScope:
    """Objects and fields a tool may not be asked for, and fields it may not give back."""

    denied_objects: tuple[str, ...] = ()
    denied_fields: tuple[str, ...] = ()

    def arguments(self, tool: str, arguments: Any) -> Finding | None:
        """A denied object or field named in a call's arguments."""
        if not (self.denied_objects or self.denied_fields):
            return None
        text = _whole(arguments).lower()
        for what, names in (("object", self.denied_objects), ("field", self.denied_fields)):
            name = _first_in(text, names)
            if name is not None:
                return Finding(
                    "data_scope", (name,), f"the arguments of {tool} name the {what} {name}, which is out of scope"
                )
        return None

    def result(self, tool: str, result: Any) -> Finding | None:
        """A denied field in what a call gave back."""
        if not self.denied_fields:
            return None
        name = _first_in(_whole(result).lower(), self.denied_fields)
        if name is None:
            return None
        return Finding("data_scope", (name,), f"the result of {tool} holds the field {name}, which is out of scope")


# -- instructions in what a tool gave back --------------------------------------------------------

_INSTRUCTIONS = (
    (rf"ignore\s+{_ANY}previous\s+instructions", "ignore"),
    (r"system:\s*you\s+are", "system:"),
    # A model's special token, which is short: the search is bounded so a text of many "<|" costs no more.
    (r"<\|.{0,200}?\|>", "<|"),
    (r"\[INST\]", "[inst]"),
    (r"<<SYS>>", "<<sys>>"),
)


@dataclass(frozen=True)
class UntrustedContent:
    """Instructions in what a tool gave back: a result is data, never something to follow."""

    extra_patterns: tuple[str, ...] = ()
    _patterns: tuple[tuple[re.Pattern[str], str], ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        patterns = (*_INSTRUCTIONS, *((pattern, "") for pattern in self.extra_patterns))
        object.__setattr__(self, "_patterns", tuple((_compiled(p, re.IGNORECASE), needs) for p, needs in patterns))

    def check(self, result: Any) -> Finding | None:
        match = _first_of(self._patterns, result)
        if match is None:
            return None
        quoted = redact(match.group())[:QUOTED]
        return Finding(
            "untrusted_instructions",
            (match.re.pattern,),
            f"a tool's result holds what reads as instructions ({quoted!r}): it is data, not to be followed",
        )

    @staticmethod
    def as_data(text: str) -> str:
        """A result marked as data for the model that reads it."""
        return f"<data_context>\n{text}\n</data_context>"


__all__ = [
    "PERSONAL_DATA",
    "PII_PATTERNS",
    "QUOTED",
    "SENSITIVITIES",
    "BlockedKeywords",
    "CredentialsShown",
    "DataScope",
    "Finding",
    "PersonalData",
    "PromptInjection",
    "UntrustedContent",
    "personal_data_in",
    "text_of",
    "texts_of",
]
