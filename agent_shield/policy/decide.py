# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""``decide(action, context, policies)``: pure, every document read alone, the strictest answer stands.

A document is a **level**: an organization's, a team's, an agent's own, a
person's rules for one session. Each is read as if it were the only one, and
what each says of the action is put side by side: a *leave it to me*
anywhere refuses, else an *ask me first* anywhere asks, else it is done. A
level therefore only tightens: nothing one says lifts what another said, in
whatever order they are given.

What one document says, alone:

1. its **limits**, over what the session used so far: a hard threshold the
   action would cross refuses it, and the sentence says what would let it go
   on; a soft one asks until a person says yes (``LimitState.said_yes``),
   then lets the session run on to the hard one. Every soft limit crossed is
   in the one question (``Decision.soft_limits``);
2. its **rules**, in the order written; the first that matches is what the
   document says. None matching, its rules say nothing;
3. its **hosts** (``network.fetch``), for a fetch, or a tool that says the
   address it opens (``Action.opens``): a host off the list is refused
   whatever a rule says, and a fetch on it is done where no rule speaks. A
   fetch that names no host yet asks, whatever a rule or a context rule allows;
4. its **MCP servers** (``mcp.allow``), for a call that says its server: one
   the document does not list is refused.

The **platform's default** (:class:`~.default.PlatformDefault`) is beneath
them all: its rules and lists are read only when no level says anything of
the action, so any level may loosen it. Its limits hold like a level's.

Nobody saying anything, a fetch is *leave it to me* and anything else **ask
me first**: an action with no rule never falls to *do it*.

Before all of these, for a class any document lists under ``authorize:``,
the **authorizer** (``authorize.py``) is asked through the context's hook,
once: its deny is final, no hook is a deny, and an allow only lets the
documents decide. Then each document's **dogwood** set (``temporal.py``)
decides the action over the session's history: an enforced deny is final, a
``log_only`` deny is recorded on the decision, a permit loosens nothing.

The engine never touches a filesystem or a socket: ``inside``, the counters,
the history, the moment and the authorizer's hook arrive in the action and
the context (the moment is read from the clock only when the context brings
none and a dogwood set needs one).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Container, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from ipaddress import IPv6Address, ip_address
from urllib.parse import urlsplit

from .authorize import ActionName, AuthorizeHook, EvaluationRequest, Resource, Subject
from .cedar import call_from_request
from .default import PlatformDefault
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
    SoftLimit,
    Threshold,
    Verdict,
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
    #: The soft limits a person said yes to, each by its document and its name (``SoftLimit.key``).
    soft_asked: set[tuple[str, str]] = field(default_factory=set)

    def count(self, action: Action, decision: Decision) -> None:
        """Count an action the agent went on with (allowed, or asked and granted)."""
        if decision.verdict != "deny" and decision.counted:
            self.went_on(action)

    def went_on(self, action: Action, classes: Sequence[str] = ()) -> None:
        """Count an action that runs, whatever any one document said of it; ``classes`` is every class it does."""
        if action.kind == MODEL_KIND:
            self.model_tokens += action.tokens or 0
            self.spend += action.credits or 0
            return
        self.tool_calls += 1
        if action.kind == "terminal":
            self.terminals_open += 1
        if action.bytes and (action.does("write") or "write" in classes):
            self.bytes_written += action.bytes

    def said_yes(self, soft_limits: Iterable[SoftLimit]) -> None:
        """A person said yes to a call that crossed these: they are not asked about again in this session.

        Called once the yes is given, never when the question is put: a call
        refused, or that nobody answered, leaves them to be asked about.
        """
        self.soft_asked.update(crossed.key for crossed in soft_limits)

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
        return state.bytes_written + (action.bytes or 0 if action.does("write") else 0)
    raise ValueError(f"no limit named {name!r}")


def soft_limit_document(policy: Policy, threshold: Threshold) -> str:
    """How a document is known to the yeses of a session: its scope and the two thresholds of the limit.

    Documents do not say whose they are. Two of a scope with the same
    thresholds are crossed by the same call, as they read the same counters:
    one yes is to both. A threshold that changes is asked about again.
    """
    return f"{policy.scope}:{threshold.soft}:{threshold.hard}"


def _over(action: Action, policy: Policy, name: str, hard: int, after: int) -> Decision:
    return Decision(
        verdict="deny",
        decided_by="limit",
        scope=policy.scope,
        rule=name,
        sentence=(
            f"{_subject(action)}: refused — the session's {LIMIT_WORDS[name]} would reach {after}, "
            f"over the hard limit of {hard} in the {policy.scope} policy; {LIMIT_RELIEF[name]}"
        ),
    )


def _crossed(action: Action, policy: Policy, name: str, threshold: Threshold, after: int) -> SoftLimit:
    return SoftLimit(
        document=soft_limit_document(policy, threshold),
        limit=name,
        sentence=(
            f"{_subject(action)}: ask me first — the session's {LIMIT_WORDS[name]} would reach {after}, "
            f"past the soft limit of {threshold.soft} in the {policy.scope} policy; the hard limit is "
            f"{threshold.hard}"
        ),
    )


def _limits_say(action: Action, context: Context, policies: Sequence[Policy]) -> Decision | None:
    """What the limits of every document say: a hard one crossed anywhere, else every soft one in one question."""
    state = context.state
    crossed: list[SoftLimit] = []
    asking: Policy | None = None
    for policy in policies:
        limits = policy.limits
        for name in LIMIT_NAMES:
            threshold: Threshold | None = getattr(limits, name)
            if threshold is None:
                continue
            after = _would_use(action, name, state)
            if after is None or after <= threshold.soft:
                continue
            if after > threshold.hard:
                return _over(action, policy, name, threshold.hard, after)
            document = soft_limit_document(policy, threshold)
            if (document, name) in state.soft_asked or any(each.key == (document, name) for each in crossed):
                continue
            asking = asking or policy
            crossed.append(_crossed(action, policy, name, threshold, after))
    if asking is None:
        return None
    return Decision(
        verdict="ask",
        decided_by="limit",
        scope=asking.scope,
        rule=crossed[0].limit,
        counted=True,
        sentence=told_of_limits(crossed[0].sentence, crossed[1:]),
        soft_limits=tuple(crossed),
    )


def told_of_limits(sentence: str, soft_limits: Iterable[SoftLimit]) -> str:
    """What a person is asked, naming every soft limit their yes is a yes to."""
    missing = [crossed.sentence for crossed in soft_limits if crossed.sentence not in sentence]
    return ". ".join([sentence, *missing]) if missing else sentence


def hard_limit_reached(
    action: Action, state: LimitState, policies: Sequence[Policy], *, counted: bool = False
) -> Decision | None:
    """The refusal of a call a hard limit no longer has room for, whichever document sets it, or ``None``.

    Read again once a call stopped waiting, for a person or a resolver, and
    before it is counted, with nothing awaited between the two: several calls
    may have waited on the same counters, and the others ran meanwhile. A yes
    never lifts a hard limit. ``counted`` says the call is in the counters
    already.
    """
    for policy in policies:
        for name in LIMIT_NAMES:
            threshold: Threshold | None = getattr(policy.limits, name)
            if threshold is None:
                continue
            after = _would_use(action, name, state)
            if after is None:
                continue
            if counted:
                after = int(getattr(state, name))
            if after > threshold.hard:
                return _over(action, policy, name, threshold.hard, after)
    return None


def soft_limits_crossed(
    action: Action, state: LimitState, policies: Sequence[Policy], *, counted: bool = False
) -> tuple[SoftLimit, ...]:
    """The soft limits a call that waited crosses now and nobody said yes to, whichever documents set them.

    Read with :func:`hard_limit_reached`: a yes is a yes to the limits its
    question named, never to one crossed, or set, since.
    """
    crossed: dict[tuple[str, str], SoftLimit] = {}
    for policy in policies:
        for name in LIMIT_NAMES:
            threshold: Threshold | None = getattr(policy.limits, name)
            after = _would_use(action, name, state) if threshold is not None else None
            if threshold is None or after is None:
                continue
            if counted:
                after = int(getattr(state, name))
            found = _crossed(action, policy, name, threshold, after) if after > threshold.soft else None
            if found is not None and found.key not in state.soft_asked:
                crossed.setdefault(found.key, found)
    return tuple(crossed.values())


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


def _rule_decision(action: Action, policy: Policy, rule: Rule) -> Decision:
    reason = f" ({rule.reason})" if rule.reason else ""
    return Decision(
        verdict=rule.decision,
        decided_by="rule",
        scope=policy.scope,
        rule=rule.name,
        counted=True,
        sentence=f"{_subject(action)}: {VERDICT_WORDS[rule.decision]} — {policy.scope} rule '{rule.name}'{reason}",
    )


def _host_allowed(host: str, allowed: Sequence[str]) -> bool:
    host = host.lower()
    for entry in map(_as_listed, allowed):
        if entry.startswith("*.") and (host == entry[2:] or host.endswith(entry[1:])):
            return True
        if host == entry:
            return True
    return False


def _company_of(host: str, companies: Sequence[str]) -> str | None:
    host = host.lower()
    for company in map(_company_listed, companies):
        if company and (host == company or host.endswith("." + company)):
            return company
    return None


def lends(policy: Policy, server: str) -> bool:
    """Whether a document that lists MCP servers lists one: a name or a pattern, whatever the case."""
    wanted = server.lower()
    return any(fnmatchcase(wanted, name.lower()) for name in policy.mcp.allow)


def _is_fetch(action: Action) -> bool:
    return action.kind == "fetch" or action.url is not None


#: What programs read each their own way in an address: a browser takes a backslash for a slash,
#: and drops a tab or a line end.
_READ_TWO_WAYS = re.compile(r"[\\\x00-\x1f\x7f]")
#: The schemes that open a host of the web; ``""`` takes the page's own (``//host/page``).
_WEB = frozenset({"", "http", "https", "ws", "wss", "ftp"})
_HOST = re.compile(r"[a-z0-9._-]+|[0-9a-f:.]+")
#: A last label a browser reads as the end of an IPv4 address, whatever comes before.
_A_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
#: An address of the web, however it is written: it opens a host even where none can be read.
_OF_THE_WEB = re.compile(r"(?:(?:view-source|blob|filesystem):)*(?:(?:https?|wss?|ftp):|[\\/]{2})", re.IGNORECASE)
#: What a browser drops of an address before it reads the scheme.
_DROPPED = re.compile(r"[\x00-\x20\x7f]")


def of_the_web(address: str) -> bool:
    """Whether a browser opens a host of the web for an address, even one :func:`host_of` reads none in."""
    return _OF_THE_WEB.match(_DROPPED.sub("", address)) is not None


def host_of(address: str) -> str | None:
    """The host an address opens, lower case, when every program reads the same one; else ``None``.

    ``https://blocked.example\\@allowed.example/`` is ``allowed.example`` to Python and
    ``blocked.example`` to a browser. Such an address names no host, nor does one whose host is
    percent-encoded or outside ASCII (its ``xn--`` form is read): a list of hosts refuses it.
    Nor does one of another scheme than the web's: what follows ``javascript://`` is run, not opened.
    """
    address = address.strip()
    before_the_query = re.split(r"[?#]", address, maxsplit=1)[0]
    if _READ_TWO_WAYS.search(before_the_query):
        return None
    try:
        parts = urlsplit(address)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if parts.scheme not in _WEB:
        return None
    # A last dot is the same host.
    host = host.removesuffix(".")
    return _canonical(host) if _HOST.fullmatch(host) else None


def _canonical(host: str) -> str | None:
    """The host as it is compared: an IP address in its one short form, ``None`` for a number that is no such form.

    A browser opens ``127.0.0.1`` for ``127.1``, ``0x7f.1`` and ``2130706433``: none of them is read here.
    """
    if ":" not in host and not _A_NUMBER.fullmatch(host.rpartition(".")[2]):
        return host
    try:
        address = ip_address(host)
    except ValueError:
        return None
    mapped = address.ipv4_mapped if isinstance(address, IPv6Address) else None
    return str(mapped or address)


def _as_listed(entry: str) -> str:
    """A host of a list or of the companies, to compare with :func:`host_of`'s."""
    entry = _in_ascii(entry.lower().strip()).removesuffix(".")
    return _canonical(entry.removeprefix("[").removesuffix("]")) or entry


def _in_ascii(host: str) -> str:
    """A host as an address of the web says it: each label outside ASCII in its ``xn--`` form."""
    if host.isascii():
        return host
    labels = unicodedata.normalize("NFKC", host).lower().replace("\u3002", ".").split(".")
    return ".".join(each if each.isascii() else "xn--" + each.encode("punycode").decode("ascii") for each in labels)


def _company_listed(company: str) -> str:
    """The host of a company, listed by its host or by its address: a company is held whatever its port or page."""
    host = re.sub(r"^(?:[a-z][a-z0-9+.-]*:)?//", "", company.lower().strip())
    host = re.split(r"[/?#]", host, maxsplit=1)[0].rpartition("@")[2]
    return _as_listed(host if host.count(":") > 1 and not host.startswith("[") else re.sub(r":[0-9]*$", "", host))


def _address(action: Action) -> tuple[bool, str | None]:
    """Whether the action opens an address the hosts are read for, and its host when it is known."""
    address = action.url or action.opens
    if address is None:
        return action.kind == "fetch", None
    return True, host_of(address)


def _off_the_list(subject: str, host: str, policy: Policy) -> Decision:
    return Decision(
        verdict="deny",
        decided_by="network",
        scope=policy.scope,
        rule="network.fetch",
        sentence=(
            f"{subject}: leave it to me — {host} is not on the {policy.scope} policy's "
            f"fetch allow-list; add it to network.fetch to let it through"
        ),
    )


def _not_lent(action: Action, policy: Policy) -> Decision:
    return Decision(
        verdict="deny",
        decided_by="mcp",
        scope=policy.scope,
        rule="mcp.allow",
        sentence=(
            f"{_subject(action)}: leave it to me — {action.server} is not among the MCP servers "
            f"the {policy.scope} policy lets it use ({', '.join(policy.mcp.allow)})"
        ),
    )


#: How strict each answer is.
_STRICTNESS: dict[Verdict, int] = {"allow": 0, "ask": 1, "deny": 2}


def _said_by(
    action: Action, policies: Sequence[Policy], opens: bool, host: str | None, silent: Container[int]
) -> tuple[bool, Decision | None]:
    """Whether any of these documents says something of the action by its rules, its hosts or its servers, and
    the strictest of what each says alone. Of a document in ``silent`` the rules are not read. Where a document
    lists hosts, an action that says no address yet, and no rule speaks of, is said nothing of, and asks; an
    address said that names no host is off every list."""
    strict, ruling = -1, None
    for policy in policies:
        if id(policy) in silent:
            continue
        for rule in policy.rules:
            if _matches(rule, action):
                if _STRICTNESS[rule.decision] > strict:
                    strict, ruling = _STRICTNESS[rule.decision], (policy, rule)
                break
        if strict == 2:
            break
    if strict < 2 and action.server:
        for policy in policies:
            if policy.mcp.allow and not lends(policy, action.server):
                return True, _not_lent(action, policy)
    listing = None
    if strict < 2 and opens:
        for policy in policies:
            if not policy.network.fetch:
                continue
            if host is not None and not _host_allowed(host, policy.network.fetch):
                return True, _off_the_list(_subject(action), host, policy)
            listing = listing or policy
    if listing is not None and host is None and (action.url or action.opens):
        return True, Decision(
            verdict="deny",
            decided_by="network",
            scope=listing.scope,
            rule="network.fetch",
            sentence=(
                f"{_subject(action)}: leave it to me — its address names no host, and the {listing.scope} policy "
                "lists the hosts a fetch may reach"
            ),
        )
    if listing is not None and host is None and strict <= 0:
        # It says what it is before it says where it goes: nothing is fetched until the host is known.
        return ruling is not None, Decision(
            verdict="ask",
            decided_by="network",
            scope=listing.scope,
            rule="network.fetch",
            counted=True,
            sentence=(
                f"{_subject(action)}: ask me first — it names no host yet, and the {listing.scope} policy lists "
                "the hosts a fetch may reach"
            ),
        )
    if ruling is None:
        if listing is None or not _is_fetch(action):
            return False, None
        return True, Decision(
            verdict="allow",
            decided_by="network",
            scope=listing.scope,
            rule="network.fetch",
            counted=True,
            sentence=f"{_subject(action)}: do it — {host} is on the {listing.scope} policy's fetch allow-list",
        )
    return True, _rule_decision(action, *ruling)


def _unsaid(action: Action, host: str | None) -> Decision:
    """What holds of an action no document says anything of."""
    if not _is_fetch(action):
        return Decision(
            verdict="ask",
            decided_by="default",
            counted=True,
            sentence=f"{_subject(action)}: ask me first — no rule names it, and nothing unsaid is done",
        )
    if host is None:
        sentence = f"{_subject(action)}: leave it to me — a fetch names no host the allow-list could hold"
    else:
        sentence = (
            f"{_subject(action)}: leave it to me — no policy lists a host a fetch may reach; "
            f"add {host} to network.fetch to let it through"
        )
    return Decision(verdict="deny", decided_by="network", sentence=sentence)


def levels_say(
    action: Action, context: Context, policies: Sequence[Policy], *, spoken: Container[int] = ()
) -> Decision | None:
    """The strictest of what every document, alone, says of an action (the module's four steps).

    The authorizer and the dogwood sets are not asked here: :func:`decide`
    asks them first. ``spoken`` holds the ``id`` of each document something
    else speaks for — its context rules, which the mediator reads — so its own
    rules are left out; its limits, hosts and servers still hold. ``None``
    when only those spoke.
    """
    return levels_said(action, context, policies, spoken=spoken)[1]


def _beside_a_company(action: Action, found: Decision | None) -> Decision | None:
    """What is decided of a fetch whose host is not known, where the application connects companies through PAP."""
    if found is not None and found.verdict == "deny":
        return found
    address = action.url or action.opens
    if address is not None and of_the_web(address):
        return Decision(
            verdict="deny",
            decided_by="network",
            rule="pap",
            sentence=(
                f"{_subject(action)}: leave it to me — the host of {address} cannot be read for sure, and a company "
                "the application connects through PAP is never reached by a fetch"
            ),
        )
    if found is not None and found.verdict != "allow":
        return found
    return Decision(
        verdict="ask",
        decided_by="network",
        rule="pap",
        counted=True,
        sentence=(
            f"{_subject(action)}: ask me first — it names no host yet, and a company the application connects "
            "through PAP is never reached by a fetch"
        ),
    )


def levels_said(
    action: Action, context: Context, policies: Sequence[Policy], *, spoken: Container[int] = ()
) -> tuple[bool, Decision | None]:
    """:func:`levels_say`, after whether a level said it: when none did, the platform's default is read."""
    limit = _limits_say(action, context, policies)
    if limit is not None and limit.verdict == "deny":
        return True, limit
    opens, host = _address(action)
    if opens and host is not None and context.companies:
        company = _company_of(host, context.companies)
        if company is not None:
            return True, Decision(
                verdict="deny",
                decided_by="network",
                rule="pap",
                sentence=(
                    f"{_subject(action)}: leave it to me — {company} is a company the application connects through "
                    f"PAP, reached through the gateway's pap tools alone (sign in, ask, propose, confirm), never by "
                    f"a fetch"
                ),
            )
    beneath = [policy for policy in policies if isinstance(policy, PlatformDefault)]
    levels = [policy for policy in policies if not isinstance(policy, PlatformDefault)] if beneath else policies
    said, found = _said_by(action, levels, opens, host, spoken)
    if not said and (not spoken or any(id(policy) in spoken for policy in beneath)):
        # The default is read, its hosts and its servers even where its context rules speak for its rules.
        under, below = _said_by(action, beneath, opens, host, spoken)
        nowhere = not (action.url or action.opens) and (found or below) is not None
        if not under and not spoken and not nowhere:
            # A fetch that names no address yet, where a document lists hosts, keeps its question.
            below = _unsaid(action, host)
        if found is None or (below is not None and _STRICTNESS[below.verdict] >= _STRICTNESS[found.verdict]):
            found = below
    if opens and host is None and context.companies:
        found = _beside_a_company(action, found)
    if limit is not None and (found is None or found.verdict != "deny"):
        return said, limit
    return said, found


LOCAL_SUBJECT = Subject(type="account", id="local")

#: The kind of a harness's change of mode (ACP's ``session/set_mode``).
SWITCH_MODE = "switch_mode"

#: The classes whose relationship the platform writes on the workspace itself.
WORKSPACE_CLASSES: frozenset[str] = frozenset({"read", "write", "execute", "delete"})


def host_asked_about(address: str) -> str:
    """The id of the host an authorizer is asked about: the address itself where no host is read for sure,
    so that an answer about one is never another's."""
    return host_of(address) or address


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
    elif address := action.url or action.opens:
        resource = Resource(type="host", id=host_asked_about(address))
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
    """Decide one action against the policies in force (see the module).

    One that does more than its own class (``Action.also``) is decided in
    each: the strictest answer stands, and a question names every soft limit.
    """
    if action.also:
        answers = [decide(each, context, policies) for each in action.by_class()]
        strictest = max(answers, key=lambda said: _STRICTNESS[said.verdict])
        crossed = {each.key: each for said in answers for each in said.soft_limits}
        if strictest.verdict != "ask" or len(crossed) == len(strictest.soft_limits):
            return strictest
        sentence = told_of_limits(strictest.sentence, crossed.values())
        return strictest.model_copy(update={"sentence": sentence, "soft_limits": tuple(crossed.values())})
    if action.action_class is None:
        raise ValueError(f"{action.title}: an action with no class has nothing to decide")
    ordered = sorted(policies, key=_rank)
    authorized = _authorizer_decision(action, context, ordered)
    if authorized is not None and authorized.verdict == "deny":
        return authorized
    temporal = _dogwood_decision(action, context, ordered)
    if temporal is not None and temporal.verdict == "deny":
        return _with_authorization(temporal, authorized)
    found = levels_say(action, context, ordered)
    if found is None:  # pragma: no cover - with nothing left out, something is always said
        raise ValueError(f"{action.title}: no document said anything of it")
    return _with_authorization(found, authorized, temporal)


def decide_budget(
    context: Context, policies: Sequence[Policy], *, tokens: int = 0, cost: int = 0, title: str = "a model request"
) -> Decision:
    """Decide the next model request against the model limits alone.

    ``tokens`` and ``cost`` (in credits) are what the request is expected to add — the
    last request's cost is the usual estimate; ``0`` asks whether what was
    spent already crossed a threshold. Every document's limits are read: the
    rules, the allow-list and the default are not consulted, a model request
    is not a classed action. Under every limit the answer is *do it*; past a
    hard one, whichever document sets it, refused with what would let it go
    on; past soft ones, one *ask me first* that names them all, until a
    person says yes (``LimitState.said_yes(decision.soft_limits)``).
    """
    action = Action(kind=MODEL_KIND, title=title, tokens=tokens, credits=cost)
    found = _limits_say(action, context, sorted(policies, key=_rank))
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
    "hard_limit_reached",
    "lends",
    "levels_said",
    "levels_say",
    "request_for",
    "scopes_present",
    "told_of_limits",
]
