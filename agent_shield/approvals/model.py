# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An approval: one person's answer, bound to what was asked, by whom, of whom.

An agent's call that *asks first* waits for a person. What that person
answers is an :class:`ApprovalRecord`, and it lets through only what it was
given for. The **binding** is a SHA-256 over

- the principal the turn is for (who asked: kind, uid, account),
- the account the agent is run as,
- the agent and the session,
- the tool's full name — its server and its name — and the hash of its
  definition (a changed definition needs a new approval),
- and, by scope: the **canonical, whole arguments** of the call (``call``),
  or the classes of action the call does (``tool``).

Nothing is cut and nothing is compared by prefix: two calls that differ in
their last character, their server, their asker or their session have two
bindings, and an approval is found by its binding alone — one dictionary
lookup, no scan.

The **scope** is said on the request, never implied, so that a button can
say it:

``tool``  the tool, doing what it does in this call, for the rest of this
          session: answering *approve* writes a :class:`StandingApproval`, a
          visible object with its giver and its end, that anybody who could
          have answered may revoke;
``call``  this one call: used once, within :data:`USE_SECONDS` of the answer.

**Who may answer** (:func:`answer_refusal`) is decided from the identities
passed in, never from a list the asker wrote: only a person, never with a
credential an agent holds or one minted for an agent, never the agent that
asked; the person the turn is for when the agent is run as their own
account, the owners and the admins of the organization when it is run as an
organization, and nobody else of it — and then never the person whose call
it is.

This module imports the standard library only.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any

#: What a principal is.
PERSON, VISITOR, CHANNEL, AGENT = "person", "visitor", "channel", "agent"
PRINCIPAL_KINDS: tuple[str, ...] = (PERSON, VISITOR, CHANNEL, AGENT)

#: What an approval covers.
CALL, TOOL = "call", "tool"
SCOPES: tuple[str, ...] = (CALL, TOOL)

#: The states of an approval.
PENDING, APPROVED, REJECTED, EXPIRED, USED = "pending", "approved", "rejected", "expired", "used"
STATUSES: tuple[str, ...] = (PENDING, APPROVED, REJECTED, EXPIRED, USED)

#: How long a request waits for its answer: by default, and at most.
WAIT_SECONDS = 300
MAX_WAIT_SECONDS = 3600
#: How long an approved single call may still be made.
USE_SECONDS = 300
#: How long a standing approval lasts when its session does not end first: by default, and at most.
STANDING_SECONDS = 8 * 3600
MAX_STANDING_SECONDS = 24 * 3600

#: The roles that answer for an organization: its owners and its admins. An ordinary member, or a holder
#: of any other role in it, never does — whatever a request says.
ORGANIZATION_OWNER = "organization_owner"
ORGANIZATION_ADMIN = "organization_admin"
ANSWERING_ROLES: tuple[str, ...] = (ORGANIZATION_OWNER, ORGANIZATION_ADMIN)

_BINDING = "agent-shield.approval.1"


class ApprovalError(ValueError):
    """An approval that cannot be made, found or answered, in a sentence."""


class AnswerRefused(ApprovalError):
    """Somebody who may not answer this approval tried to."""


class AlreadyAnswered(ApprovalError):
    """The approval was answered before: the first answer stands."""


class ApprovalExpired(ApprovalError):
    """Nobody answered in time."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime | None) -> str | None:
    return moment.isoformat(timespec="milliseconds") if moment is not None else None


def _moment(text: Any) -> datetime | None:
    return datetime.fromisoformat(str(text)) if text else None


@dataclass(frozen=True)
class Principal:
    """Who a turn is for, or who answers: an identity a host verified, never one it was told."""

    uid: str
    kind: str = PERSON
    account_uid: str = ""
    """The account the principal acts in, where its roles hold: an organization's uid, or the person's own uid."""

    agent_uid: str = ""
    """The agent a credential belongs to or was minted for; empty for a person's own sign-in.
    Whoever carries one never answers an approval."""

    roles: tuple[str, ...] = ()
    """The roles the principal holds in ``account_uid`` (``organization_owner``, ``organization_admin``)."""

    credential: str = ""
    """What kind of credential said so (``session``, ``pat``, ``oauth``…): evidence for the record, never a rule."""

    def __post_init__(self) -> None:
        if self.kind not in PRINCIPAL_KINDS:
            raise ApprovalError(f"A principal is one of {', '.join(PRINCIPAL_KINDS)}, not {self.kind!r}.")
        if not self.uid:
            raise ApprovalError("A principal has a uid: an identity nobody verified is nobody.")

    def to_json(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "kind": self.kind,
            "account_uid": self.account_uid,
            "agent_uid": self.agent_uid,
            "roles": list(self.roles),
            "credential": self.credential,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> Principal:
        return cls(
            uid=str(raw["uid"]),
            kind=str(raw["kind"]),
            account_uid=str(raw.get("account_uid") or ""),
            agent_uid=str(raw.get("agent_uid") or ""),
            roles=tuple(str(role) for role in raw.get("roles") or ()),
            credential=str(raw.get("credential") or ""),
        )


@dataclass(frozen=True)
class ToolRef:
    """A tool by its full name: its server, its name, and the hash of its definition."""

    name: str
    server: str = ""
    """The MCP server the tool is of; empty for a tool of the host's own."""

    definition: str = ""
    """The hash of the tool's definition (:func:`definition_hash`); an approval is for that definition."""

    @property
    def full_name(self) -> str:
        return f"{self.server}.{self.name}" if self.server else self.name


def canonical(value: Any) -> bytes:
    """The canonical JSON of a value: sorted keys, no spaces, whole — nothing is cut."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
    except (TypeError, ValueError) as error:
        raise ApprovalError(f"It cannot be bound to an approval: it is not plain JSON ({error}).") from None


def definition_hash(definition: Mapping[str, Any]) -> str:
    """The hash of a tool's definition: its name, description, input schema and annotations, as the host has them."""
    return hashlib.sha256(canonical(definition)).hexdigest()


def arguments_digest(arguments: Mapping[str, Any] | None) -> str:
    """The SHA-256 of a call's whole arguments, in canonical form."""
    return hashlib.sha256(canonical(dict(arguments or {}))).hexdigest()


def binding_of(
    scope: str,
    *,
    asker: Principal,
    run_as: str,
    agent: str,
    session: str,
    tool: ToolRef,
    arguments: Mapping[str, Any] | None = None,
    classes: Sequence[str] = (),
) -> str:
    """What an approval is bound to, as one digest (see the module).

    Raises
    ------
    ApprovalError
        When one of the identities is missing: an approval bound to nobody,
        to no session or to no definition would cover more than it says.
    """
    covered: Any = arguments_digest(arguments) if scope == CALL else sorted(set(classes))
    return _bound(scope, asker, run_as, agent, session, tool, covered)


def _bound(scope: str, asker: Principal, run_as: str, agent: str, session: str, tool: ToolRef, covered: Any) -> str:
    if scope not in SCOPES:
        raise ApprovalError(f"An approval covers one of {', '.join(SCOPES)}, not {scope!r}.")
    for name, value in (
        ("the account the agent is run as", run_as),
        ("the agent", agent),
        ("the session", session),
        ("the tool's name", tool.name),
        ("the hash of the tool's definition", tool.definition),
    ):
        if not value:
            raise ApprovalError(f"An approval is bound to {name}: none was given.")
    material = [
        _BINDING,
        scope,
        asker.kind,
        asker.uid,
        asker.account_uid,
        run_as,
        agent,
        session,
        tool.server,
        tool.name,
        tool.definition,
        covered,
    ]
    return hashlib.sha256(canonical(material)).hexdigest()


@dataclass(frozen=True)
class Answerers:
    """Who an approval waits on: decided by the Shield from who asked and the account the agent is run as."""

    people: tuple[str, ...] = ()
    """The people who may answer, by uid."""

    roles: tuple[tuple[str, str], ...] = ()
    """``(account, role)`` pairs: whoever holds the role in the account may answer. The role is one of
    :data:`ANSWERING_ROLES`."""

    excludes_asker: bool = False
    """An approval for an agent run as another account: the person whose call it is never answers it, owner or not."""

    def to_json(self) -> dict[str, Any]:
        return {
            "people": list(self.people),
            "roles": [list(pair) for pair in self.roles],
            "excludes_asker": self.excludes_asker,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> Answerers:
        return cls(
            people=tuple(str(uid) for uid in raw.get("people") or ()),
            roles=tuple((str(a), str(r)) for a, r in raw.get("roles") or ()),
            excludes_asker=bool(raw.get("excludes_asker")),
        )


def answerers_for(asker: Principal, run_as: str) -> Answerers:
    """Who answers for a call, from who asked and the account the agent is run as.

    A person's own account is their uid. Run as the asker's own account, the
    person the turn is for answers. Run
    as another account, whoever that account is answers — the person it is,
    or the owners and the admins of the organization it is, and no other
    member of it — and never the person whose call it is. A turn that is not a person's (a visitor's, a channel's,
    another agent's) has nobody to ask on a person's own agent: the answer
    names nobody, and whoever asks refuses instead.
    """
    if run_as != asker.uid:
        return Answerers(people=(run_as,), roles=tuple((run_as, role) for role in ANSWERING_ROLES), excludes_asker=True)
    if asker.kind == PERSON and not asker.agent_uid:
        return Answerers(people=(asker.uid,))
    return Answerers()


@dataclass(frozen=True)
class ApprovalRequest:
    """What a person is asked: one call, its scope said, bound to who asked and what."""

    id: str
    scope: str
    binding: str
    asker: Principal
    run_as: str
    agent: str
    session: str
    tool: ToolRef
    arguments: Mapping[str, Any]
    """The call's arguments, for the person to read; redacted, and never what the binding is computed from."""

    arguments_digest: str
    classes: tuple[str, ...]
    reason: str
    rule: str
    answerers: Answerers
    created_at: datetime
    expires_at: datetime
    standing_seconds: int = STANDING_SECONDS
    call_id: str = ""

    @property
    def covers(self) -> str:
        """What approving it covers, in a sentence a button can say."""
        if self.scope == TOOL:
            return f"`{self.tool.full_name}`, for the rest of this conversation"
        return f"this one call of `{self.tool.full_name}`"

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "scope": self.scope,
            "covers": self.covers,
            "binding": self.binding,
            "asker": self.asker.to_json(),
            "run_as": self.run_as,
            "agent": self.agent,
            "session": self.session,
            "tool": {"server": self.tool.server, "name": self.tool.name, "definition": self.tool.definition},
            "arguments": dict(self.arguments),
            "arguments_digest": self.arguments_digest,
            "classes": list(self.classes),
            "reason": self.reason,
            "rule": self.rule,
            "answerers": self.answerers.to_json(),
            "created_at": _stamp(self.created_at),
            "expires_at": _stamp(self.expires_at),
            "standing_seconds": self.standing_seconds,
            "call_id": self.call_id,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> ApprovalRequest:
        tool = raw["tool"]
        created, expires = _moment(raw["created_at"]), _moment(raw["expires_at"])
        if created is None or expires is None:
            raise ApprovalError("An approval says when it was asked and until when it waits.")
        return cls(
            id=str(raw["id"]),
            scope=str(raw["scope"]),
            binding=str(raw["binding"]),
            asker=Principal.from_json(raw["asker"]),
            run_as=str(raw["run_as"]),
            agent=str(raw["agent"]),
            session=str(raw["session"]),
            tool=ToolRef(name=str(tool["name"]), server=str(tool["server"]), definition=str(tool["definition"])),
            arguments=dict(raw.get("arguments") or {}),
            arguments_digest=str(raw["arguments_digest"]),
            classes=tuple(str(item) for item in raw.get("classes") or ()),
            reason=str(raw.get("reason") or ""),
            rule=str(raw.get("rule") or ""),
            answerers=Answerers.from_json(raw.get("answerers") or {}),
            created_at=created,
            expires_at=expires,
            standing_seconds=int(raw.get("standing_seconds") or STANDING_SECONDS),
            call_id=str(raw.get("call_id") or ""),
        )


def _shown(arguments: Mapping[str, Any] | None) -> dict[str, Any]:
    """The arguments as a person reads them: every credential-looking span replaced."""
    from agent_shield.audit import redacted_row

    return redacted_row(dict(arguments or {}), environment={})


def new_request(
    scope: str,
    *,
    asker: Principal,
    run_as: str,
    agent: str,
    session: str,
    tool: ToolRef,
    arguments: Mapping[str, Any] | None,
    classes: Sequence[str] = (),
    reason: str,
    rule: str = "",
    call_id: str = "",
    answerers: Answerers | None = None,
    wait_seconds: int = WAIT_SECONDS,
    standing_seconds: int = STANDING_SECONDS,
    now: datetime | None = None,
) -> ApprovalRequest:
    """A request for one call, bound, with who may answer it and until when.

    ``answerers`` narrows who is asked (a deferral's resolvers, read from a
    policy); unsaid, :func:`answerers_for` decides. Whatever it names, the
    rule of :func:`answer_refusal` holds.

    Raises
    ------
    ApprovalError
        When the call cannot be bound, a time is out of bounds, or nobody
        may answer: whoever asked refuses the call instead.
    """
    waits_on = answerers if answerers is not None else answerers_for(asker, run_as)
    at = now or _now()
    return checked(
        ApprovalRequest(
            id=uuid.uuid4().hex,
            scope=scope,
            binding=binding_of(
                scope,
                asker=asker,
                run_as=run_as,
                agent=agent,
                session=session,
                tool=tool,
                arguments=arguments,
                classes=classes,
            ),
            asker=asker,
            run_as=run_as,
            agent=agent,
            session=session,
            tool=tool,
            arguments=_shown(arguments),
            arguments_digest=arguments_digest(arguments),
            classes=tuple(classes),
            reason=reason,
            rule=rule,
            answerers=waits_on,
            created_at=at,
            expires_at=at + timedelta(seconds=wait_seconds),
            standing_seconds=standing_seconds,
            call_id=call_id,
        )
    )


def checked(request: ApprovalRequest) -> ApprovalRequest:
    """The request, once it is what it says: every store checks one it is handed before it keeps it.

    Its binding is computed again from its own fields; its times are within
    bounds; a turn that is not a person's is given no standing approval; and
    who it waits on stays within what :func:`answerers_for` allows — on a
    person's own agent that person alone; on an agent run as another account
    that account itself and its owners and admins by their role, no other
    role and no other person by name — never a list the asker is free to
    write.

    Raises
    ------
    ApprovalError
        In a sentence: whoever asked refuses the call instead.
    """
    covered: Any = request.arguments_digest if request.scope == CALL else sorted(set(request.classes))
    bound = _bound(request.scope, request.asker, request.run_as, request.agent, request.session, request.tool, covered)
    if bound != request.binding:
        raise ApprovalError("The approval's binding is not that of what it says it is for.")
    if request.scope == TOOL and request.asker.kind != PERSON:
        raise ApprovalError(
            f"A {request.asker.kind}'s turn is given no standing approval: each of its calls is asked once."
        )
    if request.asker.uid == request.agent:
        raise ApprovalError("An agent asks nobody for itself: a turn is somebody's.")
    wait = (request.expires_at - request.created_at).total_seconds()
    if not 0 < wait <= MAX_WAIT_SECONDS:
        raise ApprovalError(f"An approval waits between 1 and {MAX_WAIT_SECONDS} seconds, not {wait:g}.")
    if not 0 < request.standing_seconds <= MAX_STANDING_SECONDS:
        raise ApprovalError(
            f"A standing approval lasts between 1 and {MAX_STANDING_SECONDS} seconds, not {request.standing_seconds}."
        )
    _answerers_checked(request)
    return request


def _answerers_checked(request: ApprovalRequest) -> None:
    """Who a request waits on, held within what :func:`answerers_for` allows for who asked and the run-as account."""
    waits_on, allowed = request.answerers, answerers_for(request.asker, request.run_as)
    if not waits_on.people and not waits_on.roles:
        raise ApprovalError("Nobody may answer this call: there is no person to ask.")
    if allowed.excludes_asker:
        # Another account's: its roles, the account itself, and never the asker.
        if not waits_on.excludes_asker or any(account != request.run_as for account, _ in waits_on.roles):
            raise ApprovalError(
                "An approval for an agent run as another account waits on that account's people, never on the asker."
            )
        if any(role not in ANSWERING_ROLES for _, role in waits_on.roles):
            raise ApprovalError(
                "An approval for an agent run as an organization waits on its owners and admins: "
                "no other role answers it, and an ordinary member never does."
            )
        if set(waits_on.people) - set(allowed.people):
            # Who belongs to the account is said by a role the host verified, never by a name on the request.
            raise ApprovalError(
                "An approval for an agent run as another account names nobody but that account: "
                "its people answer by a role they hold in it."
            )
    elif waits_on.roles or set(waits_on.people) - set(allowed.people):
        raise ApprovalError("A person's own agent asks that person, and nobody else.")


def answer_refusal(request: ApprovalRequest, caller: Principal) -> str | None:
    """Why ``caller`` may not answer ``request``, in a sentence; ``None`` when they may.

    Decided from the two identities alone, in this order:

    1. only a person answers — not a visitor, a channel or an agent;
    2. never with a credential an agent holds or one minted for an agent,
       whichever agent: a runtime's own token is such a credential;
    3. never the agent that asked, under any name the request keeps of it;
    4. where the approval is an organization's, never the person whose call it is;
    5. then: a person the request waits on, or an owner or an admin of the
       account it names, by the role it names — no other role answers,
       whatever the request says.
    """
    if caller.kind != PERSON:
        return f"Only a person answers an approval: a {caller.kind} does not."
    if caller.agent_uid:
        return "A credential an agent holds never answers an approval: a person answers from their own sign-in."
    if caller.uid in (request.agent, request.asker.agent_uid) or (
        request.asker.kind == AGENT and caller.uid == request.asker.uid
    ):
        return "The agent that asked never answers its own approval."
    if request.answerers.excludes_asker and caller.uid == request.asker.uid:
        return (
            "Nobody approves their own call on an agent run as another account: "
            "that account's owners and admins answer it, and the person who asked is never one of them for that call."
        )
    if caller.uid in request.answerers.people:
        return None
    for account, role in request.answerers.roles:
        if account and caller.account_uid == account and role in ANSWERING_ROLES and role in caller.roles:
            return None
    return "This approval waits on somebody else."


def who_may_answer(request: ApprovalRequest, caller: Principal) -> bool:
    """Whether ``caller`` may answer ``request`` (:func:`answer_refusal`)."""
    return answer_refusal(request, caller) is None


@dataclass(frozen=True)
class Answer:
    """What a person answered: approved or not, by whom, with their note."""

    approved: bool
    by: Principal
    note: str = ""


@dataclass(frozen=True)
class ApprovalRecord:
    """A request and what became of it."""

    request: ApprovalRequest
    status: str = PENDING
    answered_by: Principal | None = None
    answered_at: datetime | None = None
    note: str = ""
    used_at: datetime | None = None
    standing: str = ""
    """The standing approval a ``tool`` request's approval wrote, by id."""

    @property
    def id(self) -> str:
        return self.request.id

    def expired(self, now: datetime | None = None) -> bool:
        """Whether its time ran out: unanswered past its wait, or approved for one call and not made in time."""
        at = now or _now()
        if self.status == PENDING:
            return at >= self.request.expires_at
        if self.status == APPROVED and self.request.scope == CALL and self.answered_at is not None:
            return at >= self.answered_at + timedelta(seconds=USE_SECONDS)
        return self.status == EXPIRED

    def to_json(self) -> dict[str, Any]:
        return {
            "request": self.request.to_json(),
            "status": self.status,
            "answered_by": self.answered_by.to_json() if self.answered_by else None,
            "answered_at": _stamp(self.answered_at),
            "note": self.note,
            "used_at": _stamp(self.used_at),
            "standing": self.standing,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> ApprovalRecord:
        status = str(raw["status"])
        if status not in STATUSES:
            raise ApprovalError(f"An approval is one of {', '.join(STATUSES)}, not {status!r}.")
        return cls(
            request=ApprovalRequest.from_json(raw["request"]),
            status=status,
            answered_by=Principal.from_json(raw["answered_by"]) if raw.get("answered_by") else None,
            answered_at=_moment(raw.get("answered_at")),
            note=str(raw.get("note") or ""),
            used_at=_moment(raw.get("used_at")),
            standing=str(raw.get("standing") or ""),
        )


@dataclass(frozen=True)
class StandingApproval:
    """A tool approved for the rest of a session: who gave it, for what, until when.

    Written only by an approved request whose scope is ``tool``; it is bound
    as that request was — the asker, the account the agent is run as, the
    agent, the session, the tool's full name and definition, the classes the
    call did — and covers nothing else.
    """

    id: str
    request: ApprovalRequest
    granted_by: Principal
    granted_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    revoked_by: Principal | None = None

    @property
    def binding(self) -> str:
        return self.request.binding

    def stands(self, now: datetime | None = None) -> bool:
        return self.revoked_at is None and (now or _now()) < self.expires_at

    @property
    def sentence(self) -> str:
        return (
            f"`{self.request.tool.full_name}` was approved for this conversation by {self.granted_by.uid}, "
            f"until {_stamp(self.expires_at)}."
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "request": self.request.to_json(),
            "granted_by": self.granted_by.to_json(),
            "granted_at": _stamp(self.granted_at),
            "expires_at": _stamp(self.expires_at),
            "revoked_at": _stamp(self.revoked_at),
            "revoked_by": self.revoked_by.to_json() if self.revoked_by else None,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, Any]) -> StandingApproval:
        granted, expires = _moment(raw["granted_at"]), _moment(raw["expires_at"])
        if granted is None or expires is None:
            raise ApprovalError("A standing approval says when it was given and when it ends.")
        return cls(
            id=str(raw["id"]),
            request=ApprovalRequest.from_json(raw["request"]),
            granted_by=Principal.from_json(raw["granted_by"]),
            granted_at=granted,
            expires_at=expires,
            revoked_at=_moment(raw.get("revoked_at")),
            revoked_by=Principal.from_json(raw["revoked_by"]) if raw.get("revoked_by") else None,
        )


def answered(record: ApprovalRecord, answer: Answer, now: datetime | None = None) -> ApprovalRecord:
    """The record once answered, or the refusal: who may not, already answered, too late.

    The one statement of the transition every store applies under its own
    compare-and-set.
    """
    at = now or _now()
    if record.status != PENDING:
        raise AlreadyAnswered(f"The approval {record.id} was already {record.status}: the first answer stands.")
    refusal = answer_refusal(record.request, answer.by)
    if refusal is not None:
        raise AnswerRefused(refusal)
    if record.expired(at):
        raise ApprovalExpired(f"The approval {record.id} was not answered in time.")
    return replace(
        record,
        status=APPROVED if answer.approved else REJECTED,
        answered_by=answer.by,
        answered_at=at,
        note=answer.note,
    )


def standing_from(record: ApprovalRecord) -> StandingApproval:
    """The standing approval an approved ``tool`` request writes."""
    if (
        record.status != APPROVED
        or record.request.scope != TOOL
        or record.answered_by is None
        or record.answered_at is None
    ):
        raise ApprovalError("Only an approved request for a tool, in a session, writes a standing approval.")
    return StandingApproval(
        id=uuid.uuid4().hex,
        request=record.request,
        granted_by=record.answered_by,
        granted_at=record.answered_at,
        expires_at=record.answered_at + timedelta(seconds=record.request.standing_seconds),
    )


__all__ = [
    "AGENT",
    "ANSWERING_ROLES",
    "APPROVED",
    "CALL",
    "CHANNEL",
    "EXPIRED",
    "MAX_STANDING_SECONDS",
    "MAX_WAIT_SECONDS",
    "ORGANIZATION_ADMIN",
    "ORGANIZATION_OWNER",
    "PENDING",
    "PERSON",
    "PRINCIPAL_KINDS",
    "REJECTED",
    "SCOPES",
    "STANDING_SECONDS",
    "STATUSES",
    "TOOL",
    "USED",
    "USE_SECONDS",
    "VISITOR",
    "WAIT_SECONDS",
    "AlreadyAnswered",
    "Answer",
    "AnswerRefused",
    "Answerers",
    "ApprovalError",
    "ApprovalExpired",
    "ApprovalRecord",
    "ApprovalRequest",
    "Principal",
    "StandingApproval",
    "ToolRef",
    "answer_refusal",
    "answered",
    "answerers_for",
    "arguments_digest",
    "binding_of",
    "canonical",
    "checked",
    "definition_hash",
    "new_request",
    "standing_from",
    "who_may_answer",
]
