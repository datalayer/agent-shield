# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The levels of a policy: nothing one says loosens what another said.

The engine holds it at each decision (:mod:`.decide`): every document is
read alone and the strictest answer stands. What a level could still do is be
**written and shown** wider than the one above it: a team policy saying *do
it* where the organization says *ask me first*, a page saying one thing while
the engine does another. :func:`widening` says, in sentences, every way a
lower document would permit more than the one above; IAM refuses the write
with them (``WidensPolicy``), the runtime refuses a session rule with them.

Also here, what the levels say beside the decision of a call, read the same
way: which harnesses they admit (:func:`admits`), whose credentials run them
(:func:`credentials_rule`), which MCP servers an agent is lent
(:func:`servers_lent`) and which hosts a page may be of
(:func:`host_refusal`).
"""

from __future__ import annotations

from collections.abc import Sequence
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from .aarm import names_call
from .classify import KIND_CLASS
from .decide import Context, _host_allowed, _off_the_list, _rank, decide, lends
from .default import PlatformDefault
from .model import (
    LIMIT_NAMES,
    LIMIT_WORDS,
    SCOPES_STRICTEST_FIRST,
    VERDICT_WORDS,
    Action,
    Credentials,
    Policy,
    Rule,
    Verdict,
)

#: How much a verdict permits: *do it* the most, *leave it to me* the least.
_PERMITS: dict[Verdict, int] = {"allow": 2, "ask": 1, "deny": 0}

_GLOB = frozenset("*?[")


class PolicyWidens(ValueError):
    """A lower document that would permit more than the one above it, in sentences."""

    def __init__(self, sentences: Sequence[str]) -> None:
        self.sentences = list(sentences)
        super().__init__("; ".join(self.sentences))


def _classes_of_kinds(kinds: Sequence[str]) -> set[str]:
    return {KIND_CLASS[kind] for kind in kinds if KIND_CLASS.get(kind) is not None}


def _disjoint_paths(lower: Sequence[str], above: Sequence[str]) -> bool:
    """Only literal paths can be told apart; a glob is taken to overlap anything."""
    if not lower or not above:
        return False
    if any(_GLOB & set(path) for path in (*lower, *above)):
        return not any(fnmatchcase(a, b) or fnmatchcase(b, a) for a in lower for b in above)
    return not (set(lower) & set(above))


def overlaps(lower: Rule, above: Rule) -> bool:
    """Whether some action both rules match. Conservative: a pattern is taken to overlap."""
    if lower.classes and above.classes and not (set(lower.classes) & set(above.classes)):
        return False
    if lower.kinds and above.kinds and not (set(lower.kinds) & set(above.kinds)):
        return False
    if lower.kinds and above.classes and not (_classes_of_kinds(lower.kinds) & set(above.classes)):
        return False
    if above.kinds and lower.classes and not (_classes_of_kinds(above.kinds) & set(lower.classes)):
        return False
    if {lower.where, above.where} == {"inside", "outside"}:
        return False
    if _disjoint_paths(lower.paths, above.paths):
        return False
    return True


def _rule_widening(lower: Policy, above: Policy) -> list[str]:
    found: list[str] = []
    for rule in lower.rules:
        for ceiling in above.rules:
            if _PERMITS[rule.decision] > _PERMITS[ceiling.decision] and overlaps(rule, ceiling):
                found.append(
                    f"the {lower.scope} rule '{rule.name}' says {VERDICT_WORDS[rule.decision]} where the "
                    f"{above.scope} rule '{ceiling.name}' says {VERDICT_WORDS[ceiling.decision]}; "
                    f"a {lower.scope} policy tightens the {above.scope}'s and cannot loosen it"
                )
                break
    return found


def _limit_widening(lower: Policy, above: Policy) -> list[str]:
    found: list[str] = []
    for name in LIMIT_NAMES:
        mine, ceiling = getattr(lower.limits, name), getattr(above.limits, name)
        if mine is None or ceiling is None:
            continue
        if mine.soft > ceiling.soft or mine.hard > ceiling.hard:
            found.append(
                f"the {lower.scope} limit on {LIMIT_WORDS[name]} ({mine.soft} then {mine.hard}) is above the "
                f"{above.scope}'s ({ceiling.soft} then {ceiling.hard}); a limit below may only be lower"
            )
    return found


def _host_covered(host: str, allowed: Sequence[str]) -> bool:
    host = host.lower()
    for entry in allowed:
        entry = entry.lower()
        if host == entry:
            return True
        if entry.startswith("*.") and (host.endswith(entry[1:]) or host == entry[2:]):
            return True
        if host.startswith("*.") and entry.startswith("*.") and host.endswith(entry[1:]):
            return True
    return False


def _server_covered(name: str, allowed: Sequence[str]) -> bool:
    """Whether a list names every server ``name`` does: itself, a pattern that holds it, never a guess."""
    name = name.lower()
    for entry in allowed:
        entry = entry.lower()
        if entry == name:
            return True
        if not _GLOB & set(name):
            if fnmatchcase(name, entry):
                return True
        elif entry.endswith("*") and not _GLOB & set(entry[:-1]) and name.startswith(entry[:-1]):
            return True
    return False


def _list_widening(lower: Policy, above: Policy) -> list[str]:
    found: list[str] = []
    if above.network.fetch:
        extra = [host for host in lower.network.fetch if not _host_covered(host, above.network.fetch)]
        if extra:
            found.append(
                f"the {lower.scope} fetch allow-list names {', '.join(extra)}, which the {above.scope}'s does not; "
                f"a scope below cannot reach a host the one above does not list"
            )
    if above.mcp.allow:
        extra = [name for name in lower.mcp.allow if not _server_covered(name, above.mcp.allow)]
        if extra:
            found.append(
                f"the {lower.scope} policy lends the MCP server{'s' if len(extra) > 1 else ''} {', '.join(extra)}, "
                f"which the {above.scope}'s does not; a scope below lends no server the one above does not"
            )
    if above.harnesses.admit:
        extra = [name for name in lower.harnesses.admit if name not in above.harnesses.admit]
        if extra:
            found.append(
                f"the {lower.scope} policy admits the harness{'es' if len(extra) > 1 else ''} {', '.join(extra)}, "
                f"which the {above.scope}'s does not; a scope below admits no harness the one above does not"
            )
    if above.authorize and lower.authorize:
        dropped = [name for name in above.authorize if name not in lower.authorize]
        if dropped:
            found.append(
                f"the {lower.scope} policy needs no authorizer's allow for {', '.join(dropped)} actions where the "
                f"{above.scope}'s does; a scope below drops no class the one above authorizes"
            )
    if (
        lower.harnesses.credentials is not None
        and above.harnesses.credentials not in (None, "either")
        and lower.harnesses.credentials != above.harnesses.credentials
    ):
        found.append(
            f"the {lower.scope} policy runs harnesses on {lower.harnesses.credentials} credentials where the "
            f"{above.scope}'s says {above.harnesses.credentials}; a scope below keeps the credentials rule "
            f"of the one above"
        )
    return found


def widening(lower: Policy, above: Policy) -> list[str]:
    """Every way ``lower`` would permit more than ``above``; empty when it only tightens.

    The two documents are compared as written, scope by scope: a lower rule
    that permits more than an overlapping rule above, a limit above the one
    above, a fetch host, an MCP server or a harness the scope above does not
    list, a credentials rule it does not keep. A document that says nothing
    about something tightens nothing and loosens nothing.
    """
    if SCOPES_STRICTEST_FIRST.index(lower.scope) < SCOPES_STRICTEST_FIRST.index(above.scope):
        raise ValueError(f"a {lower.scope} policy is not below a {above.scope} one")
    return [*_rule_widening(lower, above), *_limit_widening(lower, above), *_list_widening(lower, above)]


def check_tightens(lower: Policy, above: Sequence[Policy], *, beside: bool = False) -> None:
    """Refuse ``lower`` with :class:`PolicyWidens` when it loosens any document above it.

    ``beside`` holds it to the documents of its own scope too: a rule added
    to a session, which the session document of the agent's owner also
    decides. The platform's default holds nothing: every level may loosen it.
    """
    lowest = SCOPES_STRICTEST_FIRST.index(lower.scope) + (1 if beside else 0)
    sentences: list[str] = []
    for ceiling in above:
        if isinstance(ceiling, PlatformDefault):
            continue
        if SCOPES_STRICTEST_FIRST.index(ceiling.scope) < lowest:
            sentences.extend(widening(lower, ceiling))
    if sentences:
        raise PolicyWidens(sentences)


def admits(policies: Sequence[Policy], harness_id: str) -> str | None:
    """Why the policies in force refuse ``harness_id``, or ``None`` when it is admitted.

    Every document that lists harnesses has to list it; one that lists none
    says nothing (every registered harness is admitted by the register).
    """
    for policy in sorted(policies, key=_rank):
        if policy.harnesses.admit and harness_id not in policy.harnesses.admit:
            return (
                f"the harness {harness_id!r} is not one the {policy.scope} policy admits "
                f"({', '.join(policy.harnesses.admit)})"
            )
    return None


def credentials_rule(policies: Sequence[Policy]) -> Credentials:
    """Whose key may run a harness: ``account``, ``platform`` or ``either``.

    ``either`` is the loosest: a document naming one key narrows it. Of two
    that name different keys neither is the stricter, and the widest level's
    stands. ``account`` when no document says.
    """
    said = [policy.harnesses.credentials for policy in sorted(policies, key=_rank) if policy.harnesses.credentials]
    return next((each for each in said if each != "either"), said[0] if said else "account")


def servers_lent(policies: Sequence[Policy], names: Sequence[str]) -> list[str]:
    """Which of these MCP servers an agent is lent: those every document that lists any lists.

    By name or pattern, whatever the case. The platform's default is read
    only when no level lists any; with no list anywhere, none is lent.
    """
    listing = [policy for policy in policies if policy.mcp.allow]
    levels = [policy for policy in listing if not isinstance(policy, PlatformDefault)] or listing
    return [name for name in names if levels and all(lends(policy, name) for policy in levels)]


def host_refusal(title: str, url: str | None, policies: Sequence[Policy]) -> str | None:
    """Why the hosts a level lists refuse an address, in a sentence, or ``None``.

    For an address opened outside a tool call the engine decides (a page
    reached by a link). A document that lists no host refuses none.
    """
    if not url:
        return None
    host = urlsplit(url).hostname
    for policy in sorted(policies, key=_rank):
        if not policy.network.fetch or isinstance(policy, PlatformDefault):
            continue
        if host is None:
            return f"{title} ({url}): leave it to me — it names no host the {policy.scope} policy's list could hold"
        if not _host_allowed(host, policy.network.fetch):
            return _off_the_list(f"{title} ({url})", host, policy).sentence
    return None


def unseen_refusal(action: Action, context: Context, policies: Sequence[Policy]) -> str | None:
    """Why a tool whose calls the Shield never sees may not be offered, in a sentence, or ``None``.

    A tool the model's provider runs itself: nobody can be asked about a call
    of it, its calls are not counted, and where it goes is not read. So it is
    offered only when no level refuses it, asks about it, limits how many
    calls a session makes, holds one after something the session did, changes
    what one is given, or — for a fetch — lists the hosts one may reach. A
    context rule refuses it from the start: once offered, nothing would stop
    it when the session comes to carry what the rule waits for.
    The platform's default is not read: the host answers for what it offers.
    """
    levels = [policy for policy in sorted(policies, key=_rank) if not isinstance(policy, PlatformDefault)]
    if action.kind == "fetch":
        listing = next((policy for policy in levels if policy.network.fetch), None)
        if listing is not None:
            return (
                f"{action.title}: the {listing.scope} policy lists the hosts a fetch may reach, "
                "and nothing here reads where this one goes"
            )
    counting = next((policy for policy in levels if policy.limits.tool_calls is not None), None)
    if counting is not None:
        return (
            f"{action.title}: the {counting.scope} policy limits the calls of a session, "
            "and nothing here counts this one"
        )
    tool = action.tool or f"shield___{action.kind}"
    for policy in levels:
        if policy.aarm is None:
            continue
        for rule in policy.aarm.context:
            if rule.decision != "allow" and names_call(rule, action.action_class, tool):
                return (
                    f"{action.title}: the {policy.scope} policy's rule {rule.name!r} holds such a call "
                    f"after {' and '.join(rule.after)}, and nothing here sees this one"
                )
        for change in policy.aarm.modify:
            if names_call(change, action.action_class, tool):
                return (
                    f"{action.title}: the {policy.scope} policy's {change.name!r} changes what such a call is given, "
                    "and nothing here sees this one"
                )
    said = decide(action, context, levels)
    return said.sentence if said.verdict == "deny" or (said.verdict == "ask" and said.decided_by != "default") else None


__all__ = [
    "PolicyWidens",
    "admits",
    "check_tightens",
    "credentials_rule",
    "host_refusal",
    "overlaps",
    "servers_lent",
    "unseen_refusal",
    "widening",
]
