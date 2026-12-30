# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Rules a person adds to a running session: they last as long as the session, and only tighten.

A rule is the policy document's :class:`~agent_shield.policy.model.Rule` — a
name, a decision, the classes or kinds it names, where, paths, commands. One
that would permit more than the organization's documents say is refused with
the sentences of :func:`~agent_shield.policy.levels.check_tightens`; one that
would permit more than the **agent's own Rules** (read as
:func:`~agent_shield.rules.bridge.rules_policy`) is refused when it is added,
in a sentence naming the agent's rule it conflicts with — never accepted to
be overruled later at decision time. The agent's **implicit default** is part
of that ceiling: on a class its Rules do not name, reading is done and
anything else asks first (:data:`IMPLICIT_DEFAULT`).

:class:`SessionRules` is a registry by session uid that a host owns, one per
process; nothing here is global, and the documents a rule tightens under are
passed in — the Shield reads no policy source of its own here.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError

from agent_shield.policy.classify import class_of
from agent_shield.policy.levels import PolicyWidens, check_tightens, overlaps
from agent_shield.policy.model import VERDICT_WORDS, Policy, Rule

from .bridge import BEHAVIOUR_VERDICT, VERDICT_BEHAVIOUR
from .engine import BEHAVIOURS, DEFAULT_BEHAVIOURS

#: How much a verdict permits: *do it* the most, *leave it to me* the least.
_PERMITS = {"allow": 2, "ask": 1, "deny": 0}

#: What an agent says of a class its Rules do not name — its implicit
#: default, part of the ceiling a session rule tightens under: reading is
#: done, anything else asks first.
IMPLICIT_DEFAULT: dict[str, str] = {item: BEHAVIOUR_VERDICT[said] for item, said in DEFAULT_BEHAVIOURS.items()}


class SessionRuleRefused(ValueError):
    """A rule that cannot be added, said in a sentence."""


def rule_from(data: Any) -> Rule:
    """A rule from what a panel sent, or a refusal naming the field."""
    if not isinstance(data, dict):
        raise SessionRuleRefused("A session rule is a mapping: name, decision, classes or kinds.")
    try:
        return Rule.model_validate(data)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "the rule"
        raise SessionRuleRefused(f"The session rule is refused: {where}: {first['msg']}.") from None


def _classes_of(rule: Rule) -> list[str]:
    """The classes a rule names, or every class when it names none (a rule on kinds names theirs)."""
    if rule.classes:
        return list(rule.classes)
    if rule.kinds:
        return sorted({cls for cls in (class_of(kind) for kind in rule.kinds) if cls})
    return list(IMPLICIT_DEFAULT)


def agent_widening(rule: Rule, agent: Policy | None) -> list[str]:
    """Every rule of the agent that ``rule`` would loosen, in sentences; empty when it only tightens.

    The agent's implicit default is part of its ceiling: a session rule
    saying *do it* on a class the agent said nothing of, other than reading,
    is refused in a sentence naming that default.
    """
    found: list[str] = []
    named: set[str] = set()
    for ceiling in agent.rules if agent is not None else []:
        named.update(ceiling.classes or [])
        if _PERMITS[rule.decision] > _PERMITS[ceiling.decision] and overlaps(rule, ceiling):
            found.append(
                f"the session rule '{rule.name}' says {VERDICT_WORDS[rule.decision]} where the "
                f"agent's rule '{ceiling.name}' says {VERDICT_WORDS[ceiling.decision]}; "
                "a session rule may only tighten the agent's Rules"
            )
    for cls in _classes_of(rule):
        if cls in named:
            continue
        default = IMPLICIT_DEFAULT[cls]
        if _PERMITS[rule.decision] > _PERMITS[default]:
            found.append(
                f"the session rule '{rule.name}' says {VERDICT_WORDS[rule.decision]} on {cls}, "
                f"of which the agent's Rules say nothing, so its default holds: "
                f"{VERDICT_WORDS[default]}; a session rule may only tighten the agent's Rules"
            )
    return found


class SessionRules:
    """The rules of every running session of one host, by session uid."""

    def __init__(self) -> None:
        self._rules: dict[str, list[Rule]] = {}

    def of(self, session: str) -> tuple[Rule, ...]:
        """The session's rules, as a snapshot a decision reads."""
        return tuple(self._rules.get(session, ()))

    def add(self, session: str, rule: Rule, *, agent: Policy | None, above: Sequence[Policy]) -> tuple[Rule, ...]:
        """Add or replace (by name) a rule; refused when it loosens the agent's Rules or the organization's.

        ``agent`` is the agent's own Rules as a policy (``rules_policy``),
        ``None`` for an agent with none. ``above`` is the documents in force
        above the session, which the rule tightens under.
        """
        if not session:
            raise SessionRuleRefused("A session rule is added to a session: none was named.")
        loosened = agent_widening(rule, agent)
        if loosened:
            raise SessionRuleRefused(
                "The session rule is refused, it would permit more than the agent's Rules: " + "; ".join(loosened) + "."
            )
        try:
            check_tightens(Policy(scope="session", rules=[rule]), list(above))
        except PolicyWidens as widens:
            raise SessionRuleRefused(
                "The session rule is refused, it would permit more than the organization's policy: "
                + "; ".join(widens.sentences)
                + "."
            ) from None
        kept = [item for item in self._rules.get(session, []) if item.name != rule.name]
        kept.append(rule)
        # What a person tightens decides before what they allowed.
        kept.sort(key=lambda item: 0 if item.decision != "allow" else 1)
        self._rules[session] = kept
        return tuple(kept)

    def remove(self, session: str, name: str) -> tuple[Rule, ...]:
        held = self._rules.get(session, [])
        kept = [item for item in held if item.name != name]
        if len(kept) == len(held):
            raise SessionRuleRefused(f"The session has no rule named {name!r}.")
        self._rules[session] = kept
        return tuple(kept)

    def forget(self, session: str) -> None:
        """Gone with the session."""
        self._rules.pop(session, None)

    def as_values(self, session: str) -> list[dict[str, Any]]:
        return [json.loads(rule.model_dump_json(exclude_none=True)) for rule in self.of(session)]


def tightened(rules: Sequence[Rule], classes: Sequence[str], behaviour: str) -> tuple[str, str | None]:
    """An agent's behaviour on a call, tightened by the session's rules on its classes.

    Returns the strictest behaviour and the name of the session rule that
    tightened it, or the behaviour given and ``None`` when no rule did. A
    session rule naming no class names every class; a rule that would loosen
    never does here: a person adds or tightens, and *do it* for a class is
    the agent's to say. A rule on a coding agent's kinds, paths or commands
    names nothing a tool call carries, and decides nothing here.
    """
    strictest, by = behaviour, None
    for rule in rules:
        if rule.classes and not (set(rule.classes) & set(classes)):
            continue
        if rule.kinds or rule.paths or rule.commands or rule.where != "any":
            continue
        wanted = VERDICT_BEHAVIOUR[rule.decision]
        if BEHAVIOURS.index(wanted) > BEHAVIOURS.index(strictest):
            strictest, by = wanted, rule.name
    return strictest, by


__all__ = [
    "IMPLICIT_DEFAULT",
    "SessionRuleRefused",
    "SessionRules",
    "agent_widening",
    "rule_from",
    "tightened",
]
