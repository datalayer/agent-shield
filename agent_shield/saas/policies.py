# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The Shield's policy, pulled from IAM and honoured until it expires.

IAM serves one document per scope at ``/mcp-policies/{scope}/{subject_uid}``,
its ``shield`` part the policy document of :mod:`agent_shield.policy`, and
for an account it answers every document in force at once —
``GET /mcp-policies/shield/accounts/{account_uid}``: the organization's and
the teams' documents, each with its ``version`` and an ``expires`` stamped at
the serve. :class:`ManagedPolicies` pulls them (:meth:`pull`), keeps the last
answer until its ``expires``, takes a document pushed over a socket
(:meth:`push`), and polls while a watcher runs (:meth:`watch`), so a change an
administrator saves reaches a running Shield within the poll interval.

**A host that decides per call reads a snapshot.** :meth:`ManagedPolicies.snapshot`
is the copy held, or a refusal: it never asks the source, so a decision
opens no connection. What keeps the copy current runs behind it —
:meth:`refresh` pulls on a worker thread and tells who listens
(:meth:`listen`), :meth:`watch` does so on a poll that comes sooner as the
copy nears its expiry, and :meth:`hold_socket` does so the moment ai-agents
tells of a change.

**One source.** :class:`IamPolicySource` reads an account's documents or, named
an agent, what applies to that agent — its entity's documents, then its own —
with the credential held at each read.

**Fail closed.** A Shield that cannot read IAM and holds no unexpired copy
gets :class:`PolicyUnavailable`, a sentence naming IAM: at creation the
harness is refused with it; while running, the watcher hands it to the host,
which refuses every further action with it until IAM answers again. Nothing
here reads a file, an environment variable or a default in IAM's place.
"""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from agent_shield.policy import Policy, PolicyRefused, parse_policy

logger = logging.getLogger(__name__)

#: How often a Shield that holds no socket asks IAM again (polled otherwise).
POLL_SECONDS = 30.0

#: IAM's route for an account's documents, under its API prefix.
_ACCOUNTS_ROUTE = "/api/iam/v1/mcp-policies/shield/accounts/{account_uid}"
#: IAM's route for what applies to one agent.
_AGENTS_ROUTE = "/api/iam/v1/mcp-policies/shield/agents/{agent_uid}"

#: The event ai-agents sends on an account's channel when IAM wrote a document.
SOCKET_EVENT = "shield_policy_changed"
#: The scope a push says when an agent's own document changed.
AGENT_SCOPE = "agent"
#: How long a lost socket waits before it is opened again, at most.
SOCKET_RETRY_SECONDS = 15.0
#: The shortest wait between two pulls of a copy that is about to expire, or has.
RENEW_SECONDS = 1.0


def shield_policies_path(account_uid: str) -> str:
    return _ACCOUNTS_ROUTE.format(account_uid=account_uid)


def shield_agent_policies_path(agent_uid: str) -> str:
    """IAM's path for the documents that apply to one agent."""
    return _AGENTS_ROUTE.format(agent_uid=urllib.parse.quote(agent_uid, safe=""))


def policies_socket_url(ai_agents_url: str, token: str) -> str:
    """The ``/ws`` of ai-agents at ``ai_agents_url``, which tells of a changed document."""
    base = ai_agents_url.strip().rstrip("/")
    for suffix in ("/api/ai-agents/v1", "/api/ai-agents"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    scheme, _, host = base.partition("://")
    query = urllib.parse.urlencode({"token": token})
    return f"{'wss' if scheme == 'https' else 'ws'}://{host}/api/ai-agents/v1/ws?{query}"


class PolicyUnavailable(RuntimeError):
    """No policy can be honoured: IAM did not answer and no unexpired copy is held."""


@dataclass(frozen=True)
class ServedPolicies:
    """What IAM answered: the documents in force, and until when they are honoured."""

    policies: list[Policy]
    expires: datetime
    #: ``scope/subject`` → version, as IAM served them (for the audit and the sentence).
    versions: dict[str, int] = field(default_factory=dict)

    def fresh(self, now: datetime) -> bool:
        return now < self.expires


OnChange = Callable[[list[Policy]], Any]
OnUnavailable = Callable[[str], Any]


class PolicySource(Protocol):
    """Where the documents come from: IAM over HTTP, or a fake in a test."""

    @property
    def where(self) -> str: ...

    def fetch(self) -> ServedPolicies: ...


def fingerprint(policies: Sequence[Policy]) -> str:
    """What makes two answers the same policy: the documents' content, scope-ordered."""
    return json.dumps([json.loads(policy.model_dump_json(exclude={"expires"})) for policy in policies], sort_keys=True)


def _parse_served(data: Any, where: str) -> ServedPolicies:
    if not isinstance(data, dict) or not isinstance(data.get("policies"), list):
        raise PolicyRefused(f"{where}: the answer holds no 'policies' list")
    policies: list[Policy] = []
    versions: dict[str, int] = {}
    for item in data["policies"]:
        if not isinstance(item, dict):
            raise PolicyRefused(f"{where}: a served policy is a mapping, not {type(item).__name__}")
        document = dict(item)
        subject = str(document.pop("subject", "") or "")
        if document.get("authorizer") is not None:
            raise PolicyRefused(
                f"{where}: the {document.get('scope', '?')} document names an authorizer; on Datalayer the "
                "authorizer is IAM's (OpenFGA through IAM) and a managed document names none"
            )
        policy = parse_policy(document, where)
        if policy.expires is None:
            raise PolicyRefused(f"{where}: the {policy.scope} document carries no 'expires'")
        policies.append(policy)
        versions[f"{policy.scope}/{subject or '?'}"] = policy.version
    expires_text = data.get("expires")
    if isinstance(expires_text, str) and expires_text:
        expires = datetime.fromisoformat(expires_text.replace("Z", "+00:00"))
    elif policies:
        expires = min(policy.expires for policy in policies if policy.expires is not None)
    else:
        raise PolicyRefused(f"{where}: an answer with no document says until when it holds ('expires')")
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return ServedPolicies(policies=policies, expires=expires, versions=versions)


class IamPolicySource:
    """IAM over HTTP: the one source on Datalayer, for an account's documents or for one agent's.

    Named an agent (``agent_uid``), it reads what applies to that agent: the
    documents of the one entity the agent is run as, then the agent's own,
    which only narrows. A refusal of that route is an outage like any other;
    the account's route is never read in its place.

    ``token`` is the credential, or a callable read at each fetch: what the
    host holds *now*, so a credential renewed since the source was built is
    the one IAM is asked with, and the first one's expiry ends nothing.
    """

    def __init__(
        self,
        iam_url: str,
        token: Callable[[], str] | str,
        account_uid: str = "",
        *,
        agent_uid: str = "",
        timeout: float = 10.0,
    ) -> None:
        if not iam_url:
            raise ValueError("IAM's URL is needed to pull the Shield's policy")
        if not token:
            raise ValueError("a token is needed to pull the Shield's policy from IAM")
        if not account_uid and not agent_uid:
            raise ValueError("the account or the agent whose policies are pulled must be named")
        if not iam_url.startswith(("https://", "http://")):
            raise ValueError(f"IAM's URL is http(s), not {iam_url!r}")
        self.iam_url = iam_url.rstrip("/")
        self._token = token
        self.account_uid = account_uid
        self.agent_uid = agent_uid
        self.timeout = timeout

    @property
    def where(self) -> str:
        return f"IAM at {self.iam_url}"

    @property
    def path(self) -> str:
        return shield_agent_policies_path(self.agent_uid) if self.agent_uid else shield_policies_path(self.account_uid)

    @property
    def url(self) -> str:
        return self.iam_url + self.path

    def concerns(self, told: Mapping[str, Any]) -> bool:
        """Whether a change told over the socket is about the documents read here.

        An agent's own document concerns the source of that agent alone. Any
        other scope may change what applies (IAM decides whose do), so it does.
        """
        if str(told.get("scope") or "") != AGENT_SCOPE:
            return True
        return bool(self.agent_uid) and str(told.get("subject_uid") or "") == self.agent_uid

    def fetch(self) -> ServedPolicies:
        token = self._token() if callable(self._token) else self._token
        if not token:
            raise PolicyUnavailable(f"{self.where} cannot be asked: no credential is held now")
        request = urllib.request.Request(  # noqa: S310 - the scheme is checked at construction: http(s) only
            self.url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as answer:  # noqa: S310 - http(s) only, see above
                body = answer.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            raise PolicyUnavailable(f"{self.where} answered {error.code} to {self.path}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            reason = getattr(error, "reason", None) or error
            raise PolicyUnavailable(f"{self.where} could not be reached ({reason})") from None
        try:
            data = json.loads(body)
        except ValueError:
            raise PolicyUnavailable(f"{self.where} answered something that is not JSON") from None
        try:
            return _parse_served(data, self.where)
        except PolicyRefused as refused:
            raise PolicyUnavailable(str(refused)) from None


class ManagedPolicies:
    """The documents in force for one Shield, pulled, cached until ``expires``, fail closed."""

    def __init__(
        self,
        source: PolicySource,
        *,
        clock: Callable[[], datetime] | None = None,
        poll_seconds: float = POLL_SECONDS,
    ) -> None:
        self.source = source
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.poll_seconds = poll_seconds
        self.kept: ServedPolicies | None = None
        self.last_refusal: str | None = None
        #: How many changes told over the socket were pulled.
        self.pushed = 0
        self._documents: tuple[ServedPolicies, tuple[Policy, ...]] | None = None
        self._listeners: list[tuple[OnChange, OnUnavailable]] = []
        self._told: str | None = None
        self._outage_said = False

    # -- reading -----------------------------------------------------------------------

    def _sentence(self, reason: str) -> str:
        held = f"its copy expired at {self.kept.expires.isoformat()}" if self.kept is not None else "it holds no copy"
        return (
            f"The Shield cannot read its policy from {self.source.where} ({reason}) and {held}: "
            f"no unexpired policy is held, so nothing is decided"
        )

    def pull(self) -> list[Policy]:
        """Ask the source now; keep what it answers; fall back to an unexpired copy, else refuse."""
        try:
            served = self.source.fetch()
        except PolicyUnavailable as unavailable:
            if self.kept is not None and self.kept.fresh(self.clock()):
                logger.warning("Shield policy: %s; the copy held until %s is honoured", unavailable, self.kept.expires)
                self.last_refusal = None
                return list(self.kept.policies)
            self.last_refusal = self._sentence(str(unavailable))
            raise PolicyUnavailable(self.last_refusal) from None
        self.kept = served
        self.last_refusal = None
        return list(served.policies)

    def in_force(self) -> list[Policy]:
        """The documents to decide with: the unexpired copy, else a pull (which may refuse)."""
        if self.kept is not None and self.kept.fresh(self.clock()):
            return list(self.kept.policies)
        return self.pull()

    def snapshot(self) -> tuple[Policy, ...]:
        """The documents to decide one call with: the unexpired copy, never a read of the source.

        What a host hands a decision (``SessionSnapshot.documents``). It opens
        no connection and waits for nothing: the copy is kept current behind
        it (:meth:`refresh`, :meth:`watch`, :meth:`hold_socket`). With no
        unexpired copy it raises :class:`PolicyUnavailable`, the sentence the
        host refuses the call with.
        """
        kept = self.kept
        if kept is None or not kept.fresh(self.clock()):
            held = f"its copy expired at {kept.expires.isoformat()}" if kept is not None else "it holds no copy"
            raise PolicyUnavailable(
                f"The Shield holds no unexpired policy of {self.source.where} ({held}): nothing is decided "
                "until it is read again"
            )
        documents = self._documents
        if documents is None or documents[0] is not kept:
            documents = self._documents = (kept, tuple(kept.policies))
        return documents[1]

    def push(self, data: Any) -> list[Policy]:
        """Take an answer pushed over a socket (ai-agents' ``/ws``), as if pulled."""
        try:
            served = _parse_served(data, "the policy pushed over the socket")
        except PolicyRefused as refused:
            raise PolicyUnavailable(str(refused)) from None
        self.kept = served
        self.last_refusal = None
        return list(served.policies)

    @property
    def expires(self) -> datetime | None:
        return self.kept.expires if self.kept is not None else None

    # -- keeping the copy current ------------------------------------------------------

    def listen(self, on_change: OnChange, on_unavailable: OnUnavailable) -> Callable[[], None]:
        """Be told of a changed set of documents, or of an outage with nothing unexpired; returns how to stop."""
        pair = (on_change, on_unavailable)
        self._listeners.append(pair)

        def stop() -> None:
            if pair in self._listeners:
                self._listeners.remove(pair)

        return stop

    async def refresh(self) -> None:
        """Pull the source now, on a worker thread; who listens is told of a change, or of an outage once.

        The loop is never held by the read. Documents that are the same as
        the ones last told are told to nobody; the first answer after an
        outage is told again, changed or not.
        """
        if self._told is None and self.kept is not None:
            self._told = fingerprint(self.kept.policies)
        try:
            policies = await asyncio.to_thread(self.pull)
        except PolicyUnavailable as unavailable:
            if not self._outage_said:
                self._outage_said = True
                for _, on_unavailable in list(self._listeners):
                    await _said(on_unavailable(str(unavailable)))
            return
        now = fingerprint(policies)
        if now != self._told or self._outage_said:
            self._told = now
            self._outage_said = False
            for on_change, _ in list(self._listeners):
                await _said(on_change(policies))

    def next_pull_in(self, poll_seconds: float | None = None) -> float:
        """How long until the next pull: the poll, or sooner when the copy held is about to expire.

        Half of what is left of the copy when that is less than the poll, a
        second at the least: a copy is asked for again before it runs out,
        and every second once it has.
        """
        interval = self.poll_seconds if poll_seconds is None else poll_seconds
        if self.kept is None:
            return interval
        left = (self.kept.expires - self.clock()).total_seconds()
        return min(interval, max(left / 2, RENEW_SECONDS))

    async def watch(
        self,
        on_change: OnChange | None = None,
        *,
        on_unavailable: OnUnavailable | None = None,
        poll_seconds: float | None = None,
        rounds: int | None = None,
    ) -> None:
        """Pull the source on a poll (:meth:`next_pull_in`); a changed answer reaches who listens.

        ``on_change`` and ``on_unavailable`` listen for as long as the watch
        runs. A pull that fails with no unexpired copy is told once per
        outage; the next answer is told again. ``rounds`` bounds the loop for
        a test; unbounded, it runs until cancelled.
        """
        stop = (
            self.listen(on_change, on_unavailable or (lambda sentence: None)) if on_change is not None else lambda: None
        )
        done = 0
        try:
            while rounds is None or done < rounds:
                await asyncio.sleep(self.next_pull_in(poll_seconds))
                done += 1
                await self.refresh()
        finally:
            stop()

    async def hold_socket(self, url: Callable[[], str | None]) -> None:
        """Hold ai-agents' socket; told of a changed document that concerns the source, pull at once.

        ``url`` is read at each connection (:func:`policies_socket_url` with
        the credential held then); ``None`` is nowhere to listen, and the
        method returns. A lost socket is opened again after a pause; the poll
        stands in meanwhile. It runs until cancelled and never raises
        otherwise. Needs the ``websocket`` extra.
        """
        from websockets.asyncio.client import connect

        concerns = getattr(self.source, "concerns", None)
        said = False
        pause = 1.0
        while True:
            where = url()
            if not where:
                return
            try:
                async with connect(where, open_timeout=10.0) as socket:
                    said = False
                    pause = 1.0
                    async for raw in socket:
                        try:
                            message = json.loads(raw)
                        except (TypeError, ValueError):
                            continue
                        if not isinstance(message, dict) or message.get("event") != SOCKET_EVENT:
                            continue
                        told = message.get("data") or {}
                        if not isinstance(told, dict) or (concerns is not None and not concerns(told)):
                            continue
                        self.pushed += 1
                        await self.refresh()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if not said:
                    logger.warning("Shield policies: the socket that tells of a change is not held (%s)", error)
                    said = True
            await asyncio.sleep(pause)
            pause = min(pause * 2, SOCKET_RETRY_SECONDS)


async def _said(result: Any) -> None:
    if asyncio.iscoroutine(result):
        await result


__all__ = [
    "AGENT_SCOPE",
    "POLL_SECONDS",
    "SOCKET_EVENT",
    "IamPolicySource",
    "ManagedPolicies",
    "PolicySource",
    "PolicyUnavailable",
    "ServedPolicies",
    "fingerprint",
    "policies_socket_url",
    "shield_agent_policies_path",
    "shield_policies_path",
]
