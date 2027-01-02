# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Credentials are never shown: one redaction for the audit, the receipts and what a model reads.

A secret is withheld by its value when the process holds it (a value given
to :func:`hold`, an environment variable whose name says it is one) and by
its shape when it looks like one.
"""

from __future__ import annotations

import base64
import itertools
import os
import time
import uuid

import pytest

from agent_shield.guardrails import credentials
from agent_shield.guardrails.credentials import (
    HELD,
    REDACTED,
    credentials_in,
    held_secrets,
    hold,
    hold_env,
    hold_expansion,
    is_secret_name,
    redact,
    redacted,
    release,
)

#: Opaque, as most secrets are: no shape finds it.
SENTINEL = "probe-sentinel-" + uuid.uuid4().hex
#: What looks like one, held by nobody: found by its shape.
SHAPED = "ghp_" + "A1b2C3d4E5" * 4


@pytest.fixture()
def secret(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PROBE_TOKEN", SENTINEL)
    yield SENTINEL


@pytest.fixture()
def held():
    hold(SENTINEL)
    yield SENTINEL
    release(SENTINEL)


@pytest.mark.parametrize(
    "name",
    [
        "DATALAYER_API_KEY",
        "EARTHDATA_TOKEN",
        "TAVILY_API_KEY",
        "GITHUB_PERSONAL_ACCESS_TOKEN",
        "SLACK_BOT_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "ODOO_PASSWORD",
        "GOOGLE_OAUTH_CLIENT_SECRET",
        "DATALAYER_AGENT_USER_SECRET_01KDEP",
        "JUPYTER_TOKEN",
        "OPENAI_APIKEY",
        "LINKEDIN_LI_AT",
        "SESSION_COOKIE",
        "GH_PAT",
        # A secret's word inside a longer one, as the audit always read it.
        "MYTOKENVALUE",
        "DBPASSWD",
        "x_secret",
        # Vault's AppRole secret: an id that is the secret.
        "VAULT_SECRET_ID",
    ],
)
def test_a_variable_named_as_a_secret_is_one(name: str) -> None:
    assert is_secret_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "DATALAYER_RUN_URL",
        "DATALAYER_API_KEY_URL",
        "AWS_ACCESS_KEY_ID",
        "EARTHDATA_USERNAME",
        "DATALAYER_JWT_CACHE_VALIDATE",
        "GOOGLE_APPLICATION_CREDENTIALS_FILE",
        "JWT_TOKEN_TTL",
        "HOME",
        "PATH",
        "",
    ],
)
def test_a_variable_that_says_where_or_who_is_not(name: str) -> None:
    assert not is_secret_name(name)


def test_a_secret_of_the_environment_is_redacted_by_its_value(secret: str) -> None:
    said = redact(f"curl -H 'X-Probe: {secret}' then {SHAPED}")
    assert secret not in said and SHAPED not in said and said.count(REDACTED) == 2
    assert credentials_in({"header": secret}) == [HELD]
    assert credentials_in(SHAPED) == ["a GitHub token"]
    assert secret in held_secrets()
    # An environment given stands for the process's own: the audit of another process's row.
    assert redact(f"echo {secret}", environment={}) == f"echo {secret}"
    assert redact("echo zqx-plain-looking-value", environment={"MY_TOKEN": "zqx-plain-looking-value"}) == (
        f"echo {REDACTED}"
    )


def test_a_variable_set_or_changed_later_is_redacted_from_then_on(monkeypatch: pytest.MonkeyPatch) -> None:
    text = f"say {SENTINEL} and {SENTINEL[::-1]}"
    assert redact(text) == text
    monkeypatch.setenv("LATER_API_KEY", SENTINEL)
    assert redact(text) == f"say {REDACTED} and {SENTINEL[::-1]}"
    monkeypatch.setenv("LATER_API_KEY", SENTINEL[::-1])
    assert redact(text) == f"say {SENTINEL} and {REDACTED}"
    monkeypatch.delenv("LATER_API_KEY")
    assert redact(text) == text


def test_a_value_held_is_redacted_wherever_it_is_said(held: str) -> None:
    assert redact(f"Authorization: Basic {held}!") == f"Authorization: Basic {REDACTED}!"
    # Held by the process, so redacted whatever environment a row is redacted with.
    assert redact(f"x {held}", environment={}) == f"x {REDACTED}"
    assert held in held_secrets(environment={})
    release(held)
    assert redact(f"x {held}", environment={}) == f"x {held}"


def test_of_two_secrets_the_longer_is_redacted_first() -> None:
    hold("abcdefgh-short")
    hold("abcdefgh-short-and-longer")
    try:
        assert redact("a abcdefgh-short-and-longer b abcdefgh-short c") == f"a {REDACTED} b {REDACTED} c"
        assert held_secrets(environment={})[:2] == ["abcdefgh-short-and-longer", "abcdefgh-short"]
    finally:
        release("abcdefgh-short")
        release("abcdefgh-short-and-longer")


def test_a_short_value_or_a_path_is_never_held(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROBE_SHORT_TOKEN", "true")
    monkeypatch.setenv("PROBE_KEY", "/var/run/secrets/key.json")
    monkeypatch.setenv("PROBE_HOME_KEY", "~/.ssh/id_ed25519")
    text = "true at /var/run/secrets/key.json or ~/.ssh/id_ed25519"
    assert redact(text) == text
    hold("short")
    hold(None)
    assert "short" not in held_secrets(environment={})


def test_a_secret_that_starts_like_a_path_is_held(monkeypatch: pytest.MonkeyPatch) -> None:
    """A base64 secret may start with a slash: only what no base64 text holds makes a value a path."""
    aws = "/wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", aws)
    assert redact(f"key {aws} end") == f"key {REDACTED} end"


def test_what_a_placeholder_expands_to_is_held_when_it_sends_a_credential() -> None:
    opaque, plain = "opaque-value-0001", "opaque-value-0002"
    try:
        hold_expansion("Authorization: Bearer ${ANYTHING}", "ANYTHING", opaque)
        hold_expansion("--region ${REGION}", "REGION", plain)
        hold_expansion("--pass ${DB_PASSWORD}", "DB_PASSWORD", "opaque-value-0003")
        assert held_secrets(environment={}) == ["opaque-value-0001", "opaque-value-0003"]
        hold_env({"A_TOKEN": "opaque-value-0004", "A_URL": "https://example.test/a"})
        assert "opaque-value-0004" in held_secrets(environment={})
        assert "https://example.test/a" not in held_secrets(environment={})
    finally:
        for value in (opaque, plain, "opaque-value-0003", "opaque-value-0004"):
            release(value)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIVATE KEY-----", "a private key"),
        ("AKIAIOSFODNN7EXAMPLE", "an AWS access key"),
        ("ASIAIOSFODNN7EXAMPLE", "an AWS access key"),
        (SHAPED, "a GitHub token"),
        ("xoxb-1234567890-abcdefghij", "a Slack token"),
        ("xoxo-1234567890-abcdefghij", "a Slack token"),
        ("sk-ant-api03-abcdefghijklmnop", "an API key"),
        ("sk-proj-0123456789abcdefghij", "an API key"),
        ("AIza" + "b" * 35, "a Google API key"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "a signed token"),
    ],
)
def test_what_looks_like_a_credential_is_redacted_whole_and_named(text: str, kind: str) -> None:
    assert redact(f"before {text} after", environment={}) == f"before {REDACTED} after"
    assert credentials_in(f"before {text} after") == [kind]
    assert credentials_in({"nested": [text]}) == [kind]


_LONG = "0123456789abcdefghijklmnopqrstuvwxyzABCD"
_SIGNED = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"


@pytest.mark.parametrize(
    "text",
    [
        "AKIAIOSFODNN7EXAMPLE",
        SHAPED,
        "xoxb-1234567890-abcdefghij",
        "sk-ant-api03-" + _LONG,
        "sk-proj-" + _LONG,
        _SIGNED,
    ],
)
@pytest.mark.parametrize("before", ["backup-", "key_", "key"])
@pytest.mark.parametrize("precise", [False, True])
def test_a_credential_is_one_after_a_hyphen_and_inside_a_word(text: str, before: str, precise: bool) -> None:
    assert redact(f"a {before}{text} b", environment={}, precise=precise) == f"a {before}{REDACTED} b"
    assert len(credentials_in(f"{before}{text}", environment={}, precise=precise)) == 1


@pytest.mark.parametrize("before", ["", "backup-", "key", "a.", "keyeyJ-", "-" * 600])
def test_a_signed_token_is_one_whatever_the_length_of_its_header(before: str) -> None:
    signed = "eyJ" + "a" * 9_000 + _SIGNED[20:]
    kept = before.replace("eyJ-", "")
    assert redact(f"a {before}{signed} b {signed}", environment={}) == f"a {kept}{REDACTED} b {REDACTED}"
    assert credentials_in(before + signed, environment={}) == ["a signed token"]


@pytest.mark.parametrize("space", ["", " ", "\n", "\r\n", "\t", "\n  "])
@pytest.mark.parametrize("name", ["sub", "1", "é"])
@pytest.mark.parametrize("before", ["", "backup-", "key"])
def test_a_signed_token_is_one_however_its_json_is_spaced(space: str, name: str, before: str) -> None:
    def part(said: str) -> str:
        return base64.urlsafe_b64encode(said.encode()).decode().rstrip("=")

    says = part(f'{{{space}"{name}": "1234567890"}}')
    for header in (part('{"alg": "HS256"}'), part(f'{{{space}"alg": "HS256"}}')):
        signed = f"{header}.{says}.abcdefghijklmnop"
        assert redact(f"a {before}{signed} b", environment={}) == f"a {before}{REDACTED} b"
        assert credentials_in(before + signed, environment={}) == ["a signed token"]


def test_a_signed_token_is_one_whatever_blanks_come_before_its_json() -> None:
    def part(said: str) -> str:
        return base64.urlsafe_b64encode(said.encode()).decode().rstrip("=")

    blanks = ["".join(each) for many in range(4) for each in itertools.product(" \t\r\n", repeat=many)]
    for before, after in itertools.product(blanks, ["", " ", "\t", "\r", "\n"]):
        start = before + "{" + after
        signed = ".".join((part('{"alg": "HS256"}'), part(start + '"sub": "1234567890"}'), "abcdefghijklmnop"))
        spaced = ".".join((part(start + '"alg": "HS256"}'), part('{"sub": "1234567890"}'), "abcdefghijklmnop"))
        for token, word in itertools.product((signed, spaced), ("", "backup-", "key")):
            # The end of a word may start one with what follows it: it goes with the token, which is whole.
            kept = ("", "k") if word == "key" else ()
            said = redact(f"a {word}{token} b", environment={})
            assert said in [f"a {left}{REDACTED} b" for left in (word, *kept)]


def test_the_header_of_a_signed_token_is_found_wherever_it_starts() -> None:
    def part(said: str) -> str:
        return base64.urlsafe_b64encode(said.encode()).decode().rstrip("=")

    says = part('{"sub": "1234567890"}')
    for blank, many in itertools.product(" \t\r\n", (0, 1, 2, 3, 300, 5_000)):
        for said in (blank * many + '{"alg": "HS256"}', "{" + blank * many + '"alg": "HS256"}'):
            token = f"{part(said)}.{says}.abcdefghijklmnop"
            for word in ("", "I", "C", "D", "e", "ey", "IC", "key", "backup-", "x" * 300):
                redacted_text = redact(f"a {word}{token} b", environment={})
                # What is before a token may be read with it, never the token without its start.
                assert redacted_text.endswith(f"{REDACTED} b"), (said[:8], many, word)
                assert f"a {word}".startswith(redacted_text[: -len(f"{REDACTED} b")])


def test_signed_tokens_that_run_over_each_other_are_redacted_as_one() -> None:
    for before, kept in (
        ("keyeyJaaaaaaaaaaa.", "key"),
        ("eyJaaaaaaaaaaa.", ""),
        ("some-component.", "some-component."),
    ):
        for precise in (False, True):
            said = redact(f"a {before}{_SIGNED} b", environment={}, precise=precise)
            assert said == f"a {kept}{REDACTED} b"
    assert redact(f"{_SIGNED}.{_SIGNED}", environment={}) == REDACTED
    assert redact(f"{_SIGNED} {_SIGNED}", environment={}) == f"{REDACTED} {REDACTED}"


def test_a_credential_that_holds_the_letters_of_another_is_redacted_whole() -> None:
    key = "AKIAIOSFODNN7EXAMPLE"
    for text in (f"{_SIGNED}x{key}", f"xoxb-1234567890-{key}", f"ghp_{_LONG[:16]}{key}", f"sk-ant-api03-{_LONG}{key}"):
        assert redact(f"a {text} b", environment={}) == f"a {REDACTED} b"
    # The kinds are said in the order they were.
    assert credentials_in(f"{_SIGNED}x{key}", environment={}) == ["an AWS access key", "a signed token"]


@pytest.mark.parametrize(
    "text",
    [
        "framework-components.eyewitness-reports.example-domain",
        "ewolds-framework.components-long.example-long",
        "https://framework-components.eworks-platform.example-domain/page",
        "hotkeyJumpHandler.addEventListener.withOptions",
    ],
)
def test_a_name_with_dots_is_no_signed_token(text: str) -> None:
    assert redact(text, environment={}) == text


def test_a_key_is_one_after_a_hyphen_and_a_word_that_ends_as_its_prefix_is_not() -> None:
    assert redact(f"old-sk-{_LONG}", environment={}) == f"old-{REDACTED}"
    google = "AIza" + "b" * 35
    for text, expected in (
        (f"{google}-old", f"{REDACTED}-old"),
        (f"old-{google}", f"old-{REDACTED}"),
        # Four letters that a picture in base64 holds now and then.
        (f"x{google}", f"x{google}"),
        (f"task-{_LONG}", f"task-{_LONG}"),
        ("task-proj-0123456789abcdefghij", "task-proj-0123456789abcdefghij"),
        ("op-sk-0123456789abcdefghij", "op-sk-0123456789abcdefghij"),
        ("highs_of0123456789abcdefgh", "highs_of0123456789abcdefgh"),
    ):
        assert redact(text, environment={}) == expected


@pytest.mark.parametrize(
    "unit",
    [
        "eyJ",
        "-eyJ",
        "eyJ.",
        "sk-",
        "-sk-ant-",
        "gho_",
        "AKIA",
        "AIza-",
        "xoxb-",
        ".eyJ-eyJ",
        "a",
        "aeyJ",
        "ewo",
        ".ewo-",
        "eyA.ew0",
        "ICAg",
        "eyJhbGciOiJI.",
        "aaaaaaaaaaaa.",
        "eyJaaaaaaaaaaa.eyJaaaaaaa.",
    ],
)
def test_a_text_made_of_prefixes_costs_no_more(unit: str) -> None:
    text = unit * (100_000 // len(unit))
    started = time.perf_counter()
    redact(text, environment={})
    assert time.perf_counter() - started < 2


def test_a_private_key_cut_short_is_redacted_to_the_end() -> None:
    cut = "before -----BEGIN PRIVATE KEY-----\nMIIEow cut short, and what follows"
    assert redact(cut, environment={}) == f"before {REDACTED}"
    assert credentials_in(cut) == ["a private key"]


def test_what_a_model_reads_is_redacted_by_the_precise_shapes_only(held: str) -> None:
    """Source code and documentation say `token = …` and `Bearer <token>`: redacting those would hide the code."""
    code = (
        'token = os.environ["X"]\npassword: Optional[str] = None\nheaders = {"Authorization": f"Bearer {value_of_it}"}'
    )
    assert redact(code, environment={}) != code
    assert redact(code, environment={}, precise=True) == code
    # A secret held, and what has a credential's own shape, are redacted either way.
    text = f"key {held} and {SHAPED} and -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
    assert redact(text, environment={}, precise=True) == f"key {REDACTED} and {REDACTED} and {REDACTED}"
    assert redacted({"a": [code, SHAPED]}, environment={}, precise=True) == {"a": [code, REDACTED]}
    assert credentials_in("password=hunter22", environment={}) == ["a secret said by its name"]
    assert credentials_in("password=hunter22", environment={}, precise=True) == []
    assert credentials_in(f"Bearer {SHAPED}", environment={}, precise=True) == ["a GitHub token"]
    assert [shape.kind for shape in credentials.SHAPES if not shape.precise] == [
        "a bearer token",
        "a secret said by its name",
    ]


def test_a_value_keeps_its_shape_when_redacted(held: str) -> None:
    value = {"a": [f"x {held}", 3, None, True], "b": (SHAPED, 1.5), "c": {"d": "plain"}}
    assert redacted(value) == {"a": [f"x {REDACTED}", 3, None, True], "b": (REDACTED, 1.5), "c": {"d": "plain"}}

    class Said:
        def __init__(self, text: str) -> None:
            self.text = text

        def __str__(self) -> str:
            return self.text

    plain = Said("nothing here")
    assert redacted(plain) is plain
    assert redacted(Said(f"token {held}")) == f"token {REDACTED}"
    assert credentials_in(3) == [] and credentials_in(None) == []


def test_redacting_with_the_process_s_environment_costs_little(monkeypatch: pytest.MonkeyPatch) -> None:
    for n in range(300):
        monkeypatch.setenv(f"PROBE_PLAIN_{n}", f"value-{n}-of-no-interest")
    for n in range(20):
        monkeypatch.setenv(f"PROBE_{n}_TOKEN", f"secret-value-{n}-{uuid.uuid4().hex}")
    text = "x" * 2000
    assert redact(text) is text
    rounds = []
    for _ in range(5):
        started = time.perf_counter()
        for _ in range(200):
            assert redact(text) is text
        rounds.append((time.perf_counter() - started) / 200)
    each = min(rounds)
    # About 12 µs on a laptop with 320 variables, 20 of them secrets, and 150 µs on a shared runner; reading
    # every name at each call was about 500 µs on the laptop. The best of five rounds, with a loose bound.
    assert each < 0.0005, f"{each * 1e6:.0f} µs to read 2 kB with the environment's secrets"
    assert len(os.environ) > 300 and credentials.MIN_SECRET_LENGTH == 8
