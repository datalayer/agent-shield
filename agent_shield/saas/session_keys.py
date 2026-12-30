# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A session's receipt key on Datalayer: IAM certifies it once, and the Shield signs under it.

The agent's receipt key stays in Vault's transit engine, behind IAM. A
managed host does not ask IAM for a signature per receipt: for each session
the Shield makes a key in memory and asks IAM, **once**, to certify it —

``POST /api/iam/v1/agents/{agent}/aarm/session-key`` with
``{"session", "public_key", "seconds"}`` and the host's credential as a
bearer token → ``{"certificate": {…}}``,

the certificate being the one :func:`agent_shield.aarm.receipts.certified`
describes, signed by the agent's key. IAM certifies only for the agent the
credential is, only a key it is handed, and for no longer than a session's
key may last; the session's receipts are then signed with no call to
anybody (:class:`agent_shield.aarm.receipts.SessionSigner`), and verified
offline against the agent's public keys, which IAM publishes.

:class:`IamSessionKeys` is the :class:`agent_shield.host.SessionKeys` a
host gives its Shield: ``Shield(session_keys=IamSessionKeys(iam_url,
credential_now), …)``. It is called from ``Shield.ready``, on a worker
thread. Standard library only.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

from agent_shield.aarm.receipts import ReceiptError, b64

from .receipts import _post

#: IAM's route that certifies a session's key, under its API prefix.
SESSION_KEY_PATH = "/api/iam/v1/agents/{agent}/aarm/session-key"


class SessionKeyUnavailable(ReceiptError):
    """IAM did not certify a session's key, in a sentence: the session's calls are refused until it does."""


def session_key_url(iam_url: str, agent: str) -> str:
    return iam_url.rstrip("/") + SESSION_KEY_PATH.format(agent=quote(agent, safe=""))


class IamSessionKeys:
    """IAM's route, with the host's credential read at each question."""

    def __init__(
        self,
        iam_url: str,
        credential: Callable[[], str] | str,
        *,
        timeout: float = 10.0,
        post: Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]] = _post,
    ) -> None:
        if not iam_url:
            raise ValueError("IAM's URL is needed to ask it for a session's key")
        if not iam_url.startswith(("https://", "http://")):
            raise ValueError(f"IAM's URL is http(s), not {iam_url!r}")
        self.iam_url = iam_url.rstrip("/")
        self._credential = credential
        self.timeout = timeout
        self._post = post

    def issue(self, agent: str, session: str, public_key: bytes, seconds: int) -> Mapping[str, Any]:
        """The certificate IAM signed for this key, this agent and this session.

        Raises
        ------
        SessionKeyUnavailable
            With no credential, when IAM cannot be reached, when it
            refuses, or when what it answers is not a certificate.
        """
        token = self._credential() if callable(self._credential) else self._credential
        if not token:
            raise SessionKeyUnavailable("the host holds no credential to ask IAM for the session's key")
        body = json.dumps({"session": session, "public_key": b64(public_key), "seconds": seconds}).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {token}"}
        try:
            status, raw = self._post(session_key_url(self.iam_url, agent), body, headers, self.timeout)
        except Exception as error:
            raise SessionKeyUnavailable(
                f"IAM could not be reached for the session's key ({type(error).__name__}: {error})"
            ) from None
        try:
            answer = json.loads(raw)
        except ValueError:
            answer = None
        if status != 200:
            detail = str(answer.get("detail") or "") if isinstance(answer, Mapping) else ""
            raise SessionKeyUnavailable(
                f"IAM answered {status} for the session's key" + (f": {detail}" if detail else "")
            )
        certificate = answer.get("certificate") if isinstance(answer, Mapping) else None
        if not isinstance(certificate, Mapping):
            raise SessionKeyUnavailable("IAM answered nothing that reads as a certificate for the session's key")
        return certificate


__all__ = ["SESSION_KEY_PATH", "IamSessionKeys", "SessionKeyUnavailable", "session_key_url"]
