# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An agent's Rules, read into the Shield's policy document.

Two readings, both pure:

- :func:`rules_policy` — the Rules on **classes** as one ``team``-scope
  policy, a rule per class, for a host that decides actions by class alone
  (a coding agent behind the Shield, the conformance report);
- :func:`agent_document` — what the Rules decide of **one call** as the
  ``session`` document of that call, for the mediator. A Rule names tools
  (``server.tool``) and what a call asks of them, which a policy Rule — on
  classes, kinds, paths and commands — cannot say; so the engine says what
  the call is and what the Rules decide of it, and that decision is the
  document:

  * *do it* and *ask me first* are a Rule on the call's class, which the
    stricter documents decide before (strictest scope first);
  * *ask me first* is also a context rule of the ``aarm`` section, so that a
    document allowing the class does not lift it: the stricter stands;
  * what is left to the person is **final**: the document names the class
    under ``authorize`` and the Shield's authorizer refuses it, before any
    Rule.

``if_asked`` (*do it if I asked*) is read as **ask me first** wherever
nothing says the person approved in advance: it fails closed.
"""

from __future__ import annotations

from collections.abc import Sequence

from agent_shield.policy.aarm import Aarm, ContextRule
from agent_shield.policy.classify import strictest
from agent_shield.policy.model import Mcp, Policy, Rule
from agent_shield.vocabulary import ACTION_CLASSES

from .engine import ASK_FIRST, BEHAVIOURS, DO_IT, IF_ASKED, LEAVE_TO_ME, RuleError, RuleSpec, RulesSpec

#: An agent's behaviour, as the Shield's verdict.
BEHAVIOUR_VERDICT: dict[str, str] = {DO_IT: "allow", IF_ASKED: "ask", ASK_FIRST: "ask", LEAVE_TO_ME: "deny"}

#: The Shield's verdict, as the behaviour word a record says.
VERDICT_BEHAVIOUR: dict[str, str] = {"allow": DO_IT, "ask": ASK_FIRST, "deny": LEAVE_TO_ME}

#: The label a session decided by the Shield carries from its start, so that
#: the context rule of a call's own document applies from the first call.
SHIELD_LABEL = "shield:decision"

#: A command line that only reads the workspace: one program of these, its
#: arguments, and nothing that redirects, chains, pipes or substitutes (no
#: ``; & | < > ` $``), no path that leaves the workspace (``/…``, ``..``,
#: ``~``), and no ``find`` action that runs or deletes. Decided as the
#: agent's rule on reading decides a file it reads.
_IN_THE_WORKSPACE = r"(?!.*(?:\.\.|~|(?:^|[\s=])/))"
_PLAIN_ARGUMENTS = r"(?:\s[^;&|<>`$\n]*)?$"
READING_COMMANDS: tuple[str, ...] = (
    r"^\s*" + _IN_THE_WORKSPACE + r"(?:ls|cat|head|tail|wc|grep|tree|pwd|file|stat|du"
    r"|git\s+(?:log|show|status|ls-files|blame))" + _PLAIN_ARGUMENTS,
    r"^\s*"
    + _IN_THE_WORKSPACE
    + r"find(?![^;&|<>`$]*\s-(?:exec|execdir|ok|okdir|delete|fprint\w*|fls)\b)"
    + _PLAIN_ARGUMENTS,
)

#: Any command line at all: what a Rule on commands matches once the command
#: is known, and never before.
ANY_COMMAND = r"\S"

_VERDICT_CONTEXT = {"ask": "step_up", "deny": "deny"}


def _reading_commands_rule(spec: RuleSpec, verdict: str) -> Rule:
    """The Rule on reading, for a coding agent's commands that only read (:data:`READING_COMMANDS`)."""
    return Rule(
        name=f"{spec.action}: a command that only reads",
        decision=verdict,
        classes=["execute"],
        commands=list(READING_COMMANDS),
        reason="the agent's rule on reading",
    )


def _changing_commands_rule(spec: RuleSpec) -> Rule:
    """The Rule that leaves writing to a person, for every other command, once it is known.

    A coding agent names a command before it says what the command is, and
    asks permission with the command a moment later. Refused at the first,
    every command — ``ls`` included — would end the turn before it was read.
    So the refusal waits for the command: until then the default asks, which
    runs nothing, and the permission that carries the command is decided by
    the Rule on reading or by this one.
    """
    return Rule(
        name=f"{spec.action}: any other command",
        decision="deny",
        classes=["execute"],
        commands=[ANY_COMMAND],
        reason="the agent's rule",
    )


def rules_policy(spec: RulesSpec | None, lent: Sequence[str] = ()) -> Policy | None:
    """An agent's Rules on classes as a ``team``-scope policy, or ``None`` with none.

    Parameters
    ----------
    spec : RulesSpec or None
        The agent; its ``rules`` are read, each with its ``applies_to``
        classes and its ``behaviour``.
    lent : Sequence[str]
        The names of the gateway toolsets the agent connects: the policy's
        ``mcp.allow`` list, the only servers a coding agent is lent.

    Returns
    -------
    Policy or None
        One rule per class the Rules name, in the Rules' order, and the
        allow-list; ``None`` when no Rule names a class and nothing is lent.

    Raises
    ------
    RuleError
        A rule whose behaviour is not one of the four.
    """
    rules: list[Rule] = []
    commands: list[Rule] = []
    changing: list[Rule] = []
    seen: set[str] = set()
    for rule in (spec.rules if spec is not None else None) or []:
        verdict = BEHAVIOUR_VERDICT.get(rule.behaviour)
        if verdict is None:
            raise RuleError(
                f"The rule “{rule.action}” says {rule.behaviour!r}, which is not one of {', '.join(BEHAVIOURS)}."
            )
        classes = [item for item in rule.applies_to if item in ACTION_CLASSES and item not in seen]
        if not classes:
            continue
        seen.update(classes)
        # A Rule on running commands decides them. With none, the Rule on
        # reading decides a command that only reads, and a Rule that leaves
        # writing to a person refuses any other — a command can change a
        # file — so that nobody is asked who is not there; both once the
        # command is known. A Rule that lets a write be done, or asks first,
        # says nothing of commands: the default asks, and a Rule never widens it.
        if "read" in classes:
            commands.append(_reading_commands_rule(rule, verdict))
        if "write" in classes and verdict == "deny":
            changing.append(_changing_commands_rule(rule))
        rules.append(
            Rule(
                name=rule.action,
                decision=verdict,
                classes=list(classes),
                reason="the agent's rule; read as ask me first" if rule.behaviour == IF_ASKED else "the agent's rule",
            )
        )
    # The commands that only read before every other Rule: one is never
    # refused by the Rule on writing, and they match nothing else. The
    # refusal of every other command after them.
    rules[:0] = commands
    rules.extend(changing)
    if not rules and not lent:
        return None
    return Policy(scope="team", rules=rules, mcp=Mcp(allow=list(lent)))


def shield_class(classes: Sequence[str], *, runs_code: bool = False) -> str:
    """The one class a call is decided as, from what the engine says it does.

    Code is ``execute``. Otherwise the strictest of its classes; a call of no
    class is a ``write``, as the Shield classes an unknown kind: it fails
    closed.
    """
    if runs_code:
        return "execute"
    return strictest(list(classes)) or "write"


def agent_document(verdict: str, action_class: str, rule: str, *, final: bool = False) -> Policy:
    """What an agent's Rules decide of one call, as the ``session`` document of that call.

    Parameters
    ----------
    verdict : str
        ``allow``, ``ask`` or ``deny``: what the Rules — tightened by the
        session's rules — decide of the call.
    action_class : str
        The call's class (:func:`shield_class`).
    rule : str
        The rule that decided, or a name for the default.
    final : bool
        A refusal no document lifts: the class is named under ``authorize``,
        which the Shield's authorizer of that call refuses.
    """
    if verdict not in VERDICT_BEHAVIOUR:
        raise RuleError(f"A call is decided allow, ask or deny, not {verdict!r}.")
    name = rule or "the agent's rules"
    context = (
        [
            ContextRule(
                name=name,
                decision=_VERDICT_CONTEXT[verdict],
                after=[SHIELD_LABEL],
                classes=[action_class],
                reason="the agent's rules",
            )
        ]
        if verdict in _VERDICT_CONTEXT and not final
        else []
    )
    return Policy(
        scope="session",
        rules=[Rule(name=name, decision=verdict, classes=[action_class], reason="the agent's rules")],
        authorize=[action_class] if final else [],
        aarm=Aarm(context=context) if context else None,
    )


__all__ = [
    "ANY_COMMAND",
    "BEHAVIOUR_VERDICT",
    "READING_COMMANDS",
    "SHIELD_LABEL",
    "VERDICT_BEHAVIOUR",
    "agent_document",
    "rules_policy",
    "shield_class",
]
