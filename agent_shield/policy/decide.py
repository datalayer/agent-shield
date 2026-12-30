# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""``decide(action, context, policies)``: pure, strictest scope first, first decision wins.

The order:

1. The **limits**, strictest scope first. A hard threshold the action would
   cross refuses it, and the sentence says what would let it go on; a soft
   threshold crossed asks once per limit and scope, then lets the session run
   on to the hard one.
2. The **rules**, strictest scope first, in the order written; the first rule
   that matches decides.
3. A **fetch** no rule named is decided by the strictest policy that lists
   any host: on the list, do it; off it, or with no list anywhere, leave it
   to me.
4. Nothing said: **ask me first**. An action with no rule never falls to
   *do it*.

Before all of these, for a class a policy in force lists under
``authorize:``, the **authorizer** (``authorize.py``) is asked through
the context's hook: its deny wins over any Rule, no hook is a deny, and an
allow only lets the rules decide — it loosens nothing. Then each policy's
**dogwood** set (``temporal.py``) decides the action over the session's
history, strictest scope first: an enforced deny wins over any Rule, a
``log_only`` deny is recorded on the decision and lets the rules decide, a
permit loosens nothing.

The engine never touches a filesystem or a socket: ``inside``, the counters,
the history, the moment and the authorizer's hook arrive in the action and
the context (the moment is read from the clock only when the context brings
none and a dogwood set needs one).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from .authorize import ActionName, AuthorizeHook, EvaluationRequest, Resource, Subject
from .cedar import call_from_request
from .model import (
    LIMIT_NAMES,
    LIMIT_RELIEF,
    LIMIT_WORDS,
    MODEL_LIMITS,
    SCOPES_STRICTEST_FIRST,
    VERDICT_WORDS,
    Action,
    Decision,
    Policy,
    Rule,
    Scope,
    Settings,
    Threshold,
)
from .reading import command_matches
from .temporal import EventLog, evaluate


@dataclass
class LimitState:
    """What a session has used so far; the caller counts, the engine reads."""

    tool_calls: int = 0
    terminals_open: int = 0
    bytes_written: int = 0
    #: What the session's model requests spent so far: tokens and credits.
    model_tokens: int = 0
    spend: int = 0
    #: ``(scope, limit)`` pairs whose soft threshold was already asked about.
    soft_asked: set[tuple[str, str]] = field(default_factory=set)

    def count(self, action: Action, decision: Decision) -> None:
        """Count an action the agent went on with (allowed, or asked and granted)."""
        if decision.verdict == "deny" or not decision.counted:
            return
        if action.kind == MODEL_KIND:
            self.model_tokens += action.tokens or 0
            self.spend += action.credits or 0
            return
        self.tool_calls += 1
        if action.kind == "terminal":
            self.terminals_open += 1
        if action.bytes and action.action_class == "write":
            self.bytes_written += action.bytes

    def spent(self, *, tokens: int = 0, cost: int = 0) -> None:
        """Count what a model request spent, once it is known (after the response)."""
        self.model_tokens += max(0, tokens)
        self.spend += max(0, cost)

    def terminal_released(self) -> None:
        if self.terminals_open > 0:
            self.terminals_open -= 1


@dataclass(frozen=True)
class Context:
    """What surrounds an action: the workspace, the session and its state."""

    workspace: str
    session_id: str | None = None
    state: LimitState = field(default_factory=LimitState)
    #: Who acts, for the authorizer; unset, the local account.
    subject: Subject | None = None
    #: The authorizer's hook; ``None`` is a deny for every class a policy lists under ``authorize:``.
    authorize: AuthorizeHook | None = None
    #: The companies the application connects through PAP: a fetch to
    #: one is refused whatever the allow-list says — PAP is the only way to a company.
    companies: tuple[str, ...] = ()
    #: The runtime the session runs in: the Cedar resource (``Datalayer::Runtime``), ``local`` unset.
    runtime: str | None = None
    #: The session's events, for the dogwood sets; ``None`` is an empty history.
    history: EventLog | None = None
    #: The decision's moment, for the dogwood sets' windows; ``None`` reads the clock.
    now: datetime | None = None


def _rank(policy: Policy) -> int:
    return SCOPES_STRICTEST_FIRST.index(policy.scope)


def _short(text: str) -> str:
    limit = Settings.COMMAND_IN_A_SENTENCE
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _subject(action: Action) -> str:
    if action.command:
        return f"{action.title} (`{_short(action.command)}`)"
    if action.path:
        return f"{action.title} ({action.path})"
    if action.url:
        return f"{action.title} ({action.url})"
    return action.title


#: The kind of a model request, held to the model limits alone: never
#: a tool call, never a rule's business.
MODEL_KIND = "model"


def _would_use(action: Action, name: str, state: LimitState) -> int | None:
    """What the limit would read after this action, or ``None`` when the action does not touch it."""
    is_model = action.kind == MODEL_KIND
    if name in MODEL_LIMITS:
        if not is_model:
            return None
        if name == "model_tokens":
            return state.model_tokens + (action.tokens or 0)
        return state.spend + (action.credits or 0)
    if is_model:
        return None
    if name == "tool_calls":
        return state.tool_calls + 1
    if name == "terminals_open":
        return state.terminals_open + (1 if action.kind == "terminal" else 0)
    if name == "bytes_written":
        return state.bytes_written + (action.bytes or 0 if action.action_class == "write" else 0)
    raise ValueError(f"no limit named {name!r}")


def _limit_decision(action: Action, context: Context, policy: Policy) -> Decision | None:
    for name in LIMIT_NAMES:
        threshold: Threshold | None = getattr(policy.limits, name)
        if threshold is None:
            continue
        after = _would_use(action, name, context.state)
        if after is None or after <= threshold.soft:
            continue
        words = LIMIT_WORDS[name]
        scope = policy.scope
        if after > threshold.hard:
            return Decision(
                verdict="deny",
                decided_by="limit",
                scope=scope,
                rule=name,
                sentence=(
                    f"{_subject(action)}: refused — the session's {words} would reach {after}, "
                    f"over the hard limit of {threshold.hard} in the {scope} policy; {LIMIT_RELIEF[name]}"
                ),
            )
        if (scope, name) not in context.state.soft_asked:
            return Decision(
                verdict="ask",
                decided_by="limit",
                scope=scope,
                rule=name,
                counted=True,
                sentence=(
                    f"{_subject(action)}: ask me first — the session's {words} would reach {after}, "
                    f"past the soft limit of {threshold.soft} in the {scope} policy; the hard limit is "
                    f"{threshold.hard}"
                ),
            )
    return None


def _matches(rule: Rule, action: Action) -> bool:
    if rule.classes and action.action_class not in rule.classes:
        return False
    if rule.kinds and action.kind not in rule.kinds:
        return False
    if action.kind == SWITCH_MODE and SWITCH_MODE not in rule.kinds:
        # A harness's mode that stops asking is decided only by a rule that names it:
        # a rule allowing every command never lets the agent stop asking.
        return False
    if rule.where == "inside" and action.inside is not True:
        return False
    if rule.where == "outside" and action.inside is not False:
        return False
    if rule.paths:
        if action.path is None or not any(fnmatchcase(action.path, glob) for glob in rule.paths):
            return False
    if rule.commands:
        if action.command is None or not any(command_matches(pattern, action.command) for pattern in rule.commands):
            return False
    return True


def _rule_decision(action: Action, policy: Policy) -> Decision | None:
    for rule in policy.rules:
        if not _matches(rule, action):
            continue
        reason = f" ({rule.reason})" if rule.reason else ""
        return Decision(
            verdict=rule.decision,
            decided_by="rule",
            scope=policy.scope,
            rule=rule.name,
            counted=True,
            sentence=f"{_subject(action)}: {VERDICT_WORDS[rule.decision]} — {policy.scope} rule '{rule.name}'{reason}",
        )
    return None


def _host_allowed(host: str, allowed: Sequence[str]) -> bool:
    host = host.lower()
    for entry in allowed:
        entry = entry.lower()
        if entry.startswith("*.") and (host == entry[2:] or host.endswith(entry[1:])):
            return True
        if host == entry:
            return True
    return False


def _company_of(host: str, companies: Sequence[str]) -> str | None:
    host = host.lower()
    for company in companies:
        company = company.lower().strip()
        if company and (host == company or host.endswith("." + company)):
            return company
    return None


def _fetch_decision(action: Action, policies: Sequence[Policy], companies: Sequence[str] = ()) -> Decision | None:
    if action.kind != "fetch" and action.url is None:
        return None
    host = urlsplit(action.url).hostname if action.url else None
    if host is None:
        return Decision(
            verdict="deny",
            decided_by="network",
            sentence=f"{_subject(action)}: leave it to me — a fetch names no host the allow-list could hold",
        )
    company = _company_of(host, companies)
    if company is not None:
        return Decision(
            verdict="deny",
            decided_by="network",
            rule="pap",
            sentence=(
                f"{_subject(action)}: leave it to me — {company} is a company the application connects through "
                f"PAP, reached through the gateway's pap tools alone (sign in, ask, propose, confirm), never by a fetch"
            ),
        )
    for policy in policies:
        if not policy.network.fetch:
            continue
        if _host_allowed(host, policy.network.fetch):
            return Decision(
                verdict="allow",
                decided_by="network",
                scope=policy.scope,
                rule="network.fetch",
                counted=True,
                sentence=f"{_subject(action)}: do it — {host} is on the {policy.scope} policy's fetch allow-list",
            )
        return Decision(
            verdict="deny",
            decided_by="network",
            scope=policy.scope,
            rule="network.fetch",
            sentence=(
                f"{_subject(action)}: leave it to me — {host} is not on the {policy.scope} policy's "
                f"fetch allow-list; add it to network.fetch to let it through"
            ),
        )
    return Decision(
        verdict="deny",
        decided_by="network",
        sentence=(
            f"{_subject(action)}: leave it to me — no policy lists a host a fetch may reach; "
            f"add {host} to network.fetch to let it through"
        ),
    )


LOCAL_SUBJECT = Subject(type="account", id="local")

#: The kind of a harness's change of mode (ACP's ``session/set_mode``).
SWITCH_MODE = "switch_mode"

#: The classes whose relationship the platform writes on the workspace itself.
WORKSPACE_CLASSES: frozenset[str] = frozenset({"read", "write", "execute", "delete"})


def request_for(action: Action, context: Context) -> EvaluationRequest:
    """The AuthZen request an action is: the context's subject, the class, the action's resource."""
    if action.resource:
        kind, _, ident = action.resource.partition(":")
        if not kind or not ident:
            raise ValueError(f"{action.title}: the resource {action.resource!r} is type:id")
        resource = Resource(type=kind, id=ident)
    elif action.path is not None:
        # A path inside the workspace asks about the workspace itself — the folder a
        # mount, a share or a project made a relationship on; one outside asks
        # about its own path. OpenFGA holds no path hierarchy, so the relationship
        # is the folder's, as the platform writes it.
        resource = Resource(
            type="workspace",
            id=context.workspace.strip("/") if action.inside else action.path.strip("/"),
        )
    elif action.url:
        host = urlsplit(action.url).hostname or "-"
        resource = Resource(type="host", id=host)
    elif action.command is not None or action.action_class in WORKSPACE_CLASSES:
        # A command, or a file action whose path the request does not carry
        # yet (Claude Code's own Write and Edit ask permission as *Preparing
        # file…*, before the path is said), acts in the workspace: the
        # relationship the platform writes is the workspace's. OpenFGA's
        # model has no session type, so asking about one was always a deny.
        resource = Resource(type="workspace", id=context.workspace.strip("/") or "-")
    else:
        resource = Resource(type="session", id=context.session_id or "-")
    return EvaluationRequest(
        subject=context.subject or LOCAL_SUBJECT,
        action=ActionName(name=str(action.action_class)),
        resource=resource,
        context={
            key: value
            for key, value in (
                ("kind", action.kind),
                ("session", context.session_id),
                ("path", action.path),
                ("command", action.command),
                ("url", action.url),
                ("inside", action.inside),
                ("tool", action.tool),
                ("input", action.input),
                ("runtime", context.runtime),
            )
            if value is not None
        },
    )


def _needs_authorizer(action: Action, ordered: Sequence[Policy]) -> Policy | None:
    """The strictest policy listing the action's class under ``authorize:``, or none."""
    for policy in ordered:
        if action.action_class in policy.authorize:
            return policy
    return None


def _authorizer_decision(action: Action, context: Context, ordered: Sequence[Policy]) -> Decision | None:
    """A deny from the authorizer, before any rule; ``None`` when none is needed or it allowed."""
    needing = _needs_authorizer(action, ordered)
    if needing is None:
        return None
    if context.authorize is None:
        return Decision(
            verdict="deny",
            decided_by="authorizer",
            scope=needing.scope,
            rule="authorize",
            authorization="deny",
            sentence=(
                f"{_subject(action)}: leave it to me — the {needing.scope} policy needs an authorizer's allow for "
                f"{action.action_class} actions and no authorizer is configured; nothing is authorized unsaid"
            ),
        )
    request = request_for(action, context)
    answer = context.authorize(request)
    if answer.verdict == "deny":
        return Decision(
            verdict="deny",
            decided_by="authorizer",
            scope=needing.scope,
            rule="authorize",
            authorizer=answer.authorizer,
            authorization="deny",
            model_version=answer.model_version,
            sentence=f"{_subject(action)}: leave it to me — {answer.reason}",
        )
    return Decision(
        verdict="allow",
        decided_by="authorizer",
        scope=needing.scope,
        rule="authorize",
        authorizer=answer.authorizer,
        authorization="cached allow" if answer.cached else "allow",
        model_version=answer.model_version,
        sentence=answer.reason,
    )


def _dogwood_decision(action: Action, context: Context, ordered: Sequence[Policy]) -> Decision | None:
    """The dogwood sets' answer, strictest scope first; ``None`` when no policy carries one.

    An enforced deny is the decision; a ``log_only`` deny is an allow that
    says what it would have refused; a permit lets the rules decide.
    """
    carrying = [(policy, policy.dogwood) for policy in ordered if policy.dogwood is not None]
    if not carrying:
        return None
    call = call_from_request(request_for(action, context))
    history = context.history.events if context.history is not None else ()
    lost = context.history.lost if context.history is not None else None
    moment = context.now or datetime.now(timezone.utc)
    observed: list[str] = []
    permitted: list[str] = []
    for policy, dogwood in carrying:
        answer = evaluate(dogwood.parsed, call, history, moment, lost=lost)
        if answer.allowed:
            permitted.append(f"{policy.scope}: {answer.sentence}")
            continue
        if dogwood.mode == "log_only":
            observed.append(f"{policy.scope}: {answer.sentence}")
            continue
        return Decision(
            verdict="deny",
            decided_by="dogwood",
            scope=policy.scope,
            rule=", ".join(answer.decided_by) or "dogwood",
            temporal="deny",
            sentence=f"{_subject(action)}: leave it to me — {answer.sentence} ({policy.scope} policy)",
        )
    if observed:
        return Decision(
            verdict="allow",
            decided_by="dogwood",
            temporal="deny (log only): " + "; ".join(observed),
            sentence=f"{_subject(action)}: the dogwood set would refuse it, in log_only mode — " + "; ".join(observed),
        )
    return Decision(
        verdict="allow",
        decided_by="dogwood",
        temporal="permit",
        sentence=f"{_subject(action)}: " + "; ".join(permitted),
    )


def _with_authorization(decision: Decision, allowed: Decision | None, temporal: Decision | None = None) -> Decision:
    """The rules' decision carrying the authorizer's allow and the dogwood answer, for the audit."""
    update: dict[str, object] = {}
    if allowed is not None:
        update.update(
            authorizer=allowed.authorizer, authorization=allowed.authorization, model_version=allowed.model_version
        )
    if temporal is not None:
        update["temporal"] = temporal.temporal
    return decision.model_copy(update=update) if update else decision


def decide(action: Action, context: Context, policies: Sequence[Policy]) -> Decision:
    """Decide one action against the policies in force (see the module)."""
    if action.action_class is None:
        raise ValueError(f"{action.title}: an action with no class has nothing to decide")
    ordered = sorted(policies, key=_rank)
    authorized = _authorizer_decision(action, context, ordered)
    if authorized is not None and authorized.verdict == "deny":
        return authorized
    temporal = _dogwood_decision(action, context, ordered)
    if temporal is not None and temporal.verdict == "deny":
        return _with_authorization(temporal, authorized)
    for policy in ordered:
        found = _limit_decision(action, context, policy)
        if found is not None:
            return _with_authorization(found, authorized, temporal)
    for policy in ordered:
        found = _rule_decision(action, policy)
        if found is not None:
            return _with_authorization(found, authorized, temporal)
    found = _fetch_decision(action, ordered, context.companies)
    if found is not None:
        return _with_authorization(found, authorized, temporal)
    return _with_authorization(
        Decision(
            verdict="ask",
            decided_by="default",
            counted=True,
            sentence=f"{_subject(action)}: ask me first — no rule names it, and nothing unsaid is done",
        ),
        authorized,
        temporal,
    )


def decide_budget(
    context: Context, policies: Sequence[Policy], *, tokens: int = 0, cost: int = 0, title: str = "a model request"
) -> Decision:
    """Decide the next model request against the model limits alone.

    ``tokens`` and ``cost`` (in credits) are what the request is expected to add — the
    last request's cost is the usual estimate; ``0`` asks whether what was
    spent already crossed a threshold. The limits are read strictest scope
    first; the rules, the allow-list and the default are not consulted: a
    model request is not a classed action. Under every limit the answer is
    *do it*; past a soft one, *ask me first* once per limit and scope; past a
    hard one, refused with what would let it go on.
    """
    action = Action(kind=MODEL_KIND, title=title, tokens=tokens, credits=cost)
    for policy in sorted(policies, key=_rank):
        found = _limit_decision(action, context, policy)
        if found is not None:
            return found
    return Decision(
        verdict="allow",
        decided_by="default",
        counted=True,
        sentence=f"{title}: do it — within every model limit",
    )


def scopes_present(policies: Sequence[Policy]) -> list[Scope]:
    return [policy.scope for policy in sorted(policies, key=_rank)]


__all__ = [
    "LOCAL_SUBJECT",
    "MODEL_KIND",
    "Context",
    "LimitState",
    "decide",
    "decide_budget",
    "request_for",
    "scopes_present",
]
