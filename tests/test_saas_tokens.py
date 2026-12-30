# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a credential says of itself, read unverified: the account, the deployment, the subject a run acts as."""

from __future__ import annotations

import base64
import json
import time

from agent_shield.saas.tokens import account_of_token, claims_of, deployment_of_token, expired, subject_of


def token(claims: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJFZERTQSJ9.{body}.sig"


def test_the_account_is_read_from_the_claims_in_every_layout() -> None:
    assert account_of_token(token({"user": {"uid": "u1"}})) == "u1"
    assert account_of_token(token({"sub": {"uid": "u2"}})) == "u2"
    assert account_of_token(token({"uid": "u3", "roles": []})) == "u3"
    assert account_of_token(token({"sub": "u4"})) == "u4"
    assert account_of_token("not a token") == "" and account_of_token(token({"x": 1})) == ""
    assert account_of_token("a.b.c") == "" and account_of_token(token([1])) == ""  # type: ignore[arg-type]


def test_an_agents_credential_names_the_account_it_acts_for_never_itself() -> None:
    minted = token({"user": {"uid": "agent-principal"}, "agent_uid": "01AGENT", "account_uid": "owner"})
    assert account_of_token(minted) == "owner"
    # An account named with no agent beside it is not that layout.
    assert account_of_token(token({"user": {"uid": "u1"}, "account_uid": "other"})) == "u1"


def test_a_credential_says_when_it_has_run_out() -> None:
    assert expired(token({"exp": time.time() - 1}))
    assert not expired(token({"exp": time.time() + 60}))
    assert not expired(token({"user": {"uid": "u1"}})) and not expired("an-api-key")
    assert claims_of("an-api-key") == {}


def test_the_subject_a_run_acts_as() -> None:
    person = token({"user": {"uid": "u-1"}})
    principal = token({"user": {"uid": "a-1"}, "task_id": "deployment:d-1:01X", "task_grant_uid": "g-1"})
    assert deployment_of_token(person) == "" and deployment_of_token(principal) == "d-1"
    assert deployment_of_token(token({"task_uid": "deployment:d-2:01Y"})) == "d-2"
    assert deployment_of_token(token({"task_id": "session:s-1"})) == ""
    assert subject_of(person).model_dump() == {"type": "account", "id": "u-1", "properties": {}}
    assert subject_of(principal, "d-1").model_dump() == {"type": "deployment", "id": "d-1", "properties": {}}
    assert subject_of("").id == "local"
