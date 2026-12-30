# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""What a credential says of itself: the account, the deployment, the subject a run acts as.

The claims are read **unverified**, to know whom to ask IAM for: IAM verifies
the credential at the route it is sent to, and nothing here is a decision.
A credential that is not a JWT (an API key) says nothing, and is not expired.

This module imports the standard library and the policy's ``Subject`` only.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from collections.abc import Mapping
from typing import Any

from agent_shield.policy.authorize import Subject


def claims_of(token: str) -> Mapping[str, Any]:
    """A token's claims, read unverified; ``{}`` for what is not a JWT."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, binascii.Error):
        return {}
    return claims if isinstance(claims, dict) else {}


def expired(token: str) -> bool:
    """Whether a token says it has run out; one that says nothing has not."""
    expires = claims_of(token).get("exp")
    return isinstance(expires, (int, float)) and expires <= time.time()


def account_of_token(token: str) -> str:
    """The account a token is minted for; ``""`` when it names none.

    An agent's credential is somebody of its own, a member of nothing: the
    account it acts for is its owner's (``account_uid``, beside its
    ``agent_uid``), never its own uid. Otherwise the claims carry the person
    under ``user``, under a ``sub`` mapping, or at the top (``uid``).
    """
    claims = claims_of(token)
    owner = str(claims.get("account_uid") or "").strip()
    if owner and str(claims.get("agent_uid") or "").strip():
        return owner
    for holder in (claims.get("user"), claims.get("sub"), claims):
        if isinstance(holder, dict) and str(holder.get("uid") or "").strip():
            return str(holder["uid"]).strip()
    sub = claims.get("sub")
    return str(sub).strip() if isinstance(sub, str) else ""


def deployment_of_token(token: str) -> str:
    """The deployment an agent's credential acts for, from its task (``deployment:<uid>:<ulid>``); else ``""``."""
    claims = claims_of(token)
    pieces = str(claims.get("task_id") or claims.get("task_uid") or "").split(":")
    return pieces[1] if len(pieces) >= 2 and pieces[0] == "deployment" else ""


def subject_of(token: str, deployment_uid: str = "") -> Subject:
    """Who a run acts as, for the authorizer: the deployment named, else the token's account, else local."""
    if deployment_uid:
        return Subject(type="deployment", id=deployment_uid)
    account = account_of_token(token) if token else ""
    return Subject(type="account", id=account or "local")


__all__ = ["account_of_token", "claims_of", "deployment_of_token", "expired", "subject_of"]
