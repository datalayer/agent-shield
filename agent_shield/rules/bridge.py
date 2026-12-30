# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An agent's Rules, read into the Shield's policy document.

Two readings, both pure:

- :func:`rules_policy` — the Rules on **classes** as one ``team``-scope
  policy, a rule per class, for a host that decides actions by class alone
  (an agent behind the Shield that runs its own tools, the conformance report);
- :func:`agent_document` — what the Rules decide of **one call** as the
  ``session`` document of that call, for the mediator. A Rule names tools
  (``server.tool``) and what a call asks of them, which a policy Rule — on
  classes, kinds, paths and commands — cannot say; so the engine says what
  the call is and what the Rules decide of it, and that decision is the
  document:

  * *do it* and *ask me first* are a Rule on the call's classes — every one
    of them, since each is put to the documents — which the stricter
    documents decide before (strictest scope first);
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
from agent_shield.policy.reading import READS_THE_WORKSPACE
from agent_shield.vocabulary import ACTION_CLASSES

from .engine import ASK_FIRST, BEHAVIOURS, DO_IT, IF_ASKED, LEAVE_TO_ME, RuleError, RuleSpec, RulesSpec

#: An agent's behaviour, as the Shield's verdict.
BEHAVIOUR_VERDICT: dict[str, str] = {DO_IT: "allow", IF_ASKED: "ask", ASK_FIRST: "ask", LEAVE_TO_ME: "deny"}

#: The Shield's verdict, as the behaviour word a record says.
VERDICT_BEHAVIOUR: dict[str, str] = {"allow": DO_IT, "ask": ASK_FIRST, "deny": LEAVE_TO_ME}

#: The label a session decided by the Shield carries from its start, so that
#: the context rule of a call's own document applies from the first call.
SHIELD_LABEL = "shield:decision"

#: A command line that only reads the workspace, as a Rule's ``commands``
#: names it: one program of a short list, every option one the list knows,
#: every path inside the workspace, nothing a shell would expand, chain or
#: redirect — its words are read, not matched by a pattern
#: (:func:`agent_shield.policy.reading.reads_only`). Decided as the agent's
#: rule on reading decides a file it reads.
READING_COMMANDS: tuple[str, ...] = (READS_THE_WORKSPACE,)

#: Any command line at all: what a Rule on commands matches once the command
#: is known, and never before.
ANY_COMMAND = r"\S"

_VERDICT_CONTEXT = {"ask": "step_up", "deny": "deny"}


def _reading_commands_rule(spec: RuleSpec, verdict: str) -> Rule:
    """The Rule on reading, for an agent's commands that only read (:data:`READING_COMMANDS`)."""
    return Rule(
        name=f"{spec.action}: a command that only reads",
        decision=verdict,
        classes=["execute"],
        commands=list(READING_COMMANDS),
        reason="the agent's rule on reading",
    )


def _changing_commands_rule(spec: RuleSpec) -> Rule:
    """The Rule that leaves writing to a person, for every other command, once it is known.

    An agent that runs its own tools names a command before it says what the command is, and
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
        ``mcp.allow`` list, the only servers such an agent is lent.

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
    written = list((spec.rules if spec is not None else None) or [])
    # A Rule of the agent's own on running commands decides every command: nothing is read into it.
    runs = any("execute" in rule.applies_to for rule in written)
    for rule in written:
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
        if "read" in classes and not runs:
            commands.append(_reading_commands_rule(rule, verdict))
        if "write" in classes and verdict == "deny" and not runs:
            changing.append(_changing_commands_rule(rule))
        rules.append(
            Rule(
                name=rule.action,
                decision=verdict,
                classes=list(classes),
                reason="the agent's rule; read as ask me first" if rule.behaviour == IF_ASKED else "the agent's rule",
            )
        )
    # With no Rule on running commands: the commands that only read before
    # every other Rule — one is never refused by the Rule on writing, and
    # they match nothing else — and the refusal of every other command after.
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


def agent_document(verdict: str, action_class: str | Sequence[str], rule: str, *, final: bool = False) -> Policy:
    """What an agent's Rules decide of one call, as the ``session`` document of that call.

    Parameters
    ----------
    verdict : str
        ``allow``, ``ask`` or ``deny``: what the Rules — tightened by the
        session's rules — decide of the call.
    action_class : str or Sequence[str]
        The call's class (:func:`shield_class`), or every class the call
        does: the Rules decided the call whole, so the document says the
        same of each of its classes.
    rule : str
        The rule that decided, or a name for the default.
    final : bool
        A refusal no document lifts: the classes are named under
        ``authorize``, which the Shield's authorizer of that call refuses.
    """
    if verdict not in VERDICT_BEHAVIOUR:
        raise RuleError(f"A call is decided allow, ask or deny, not {verdict!r}.")
    classes = [action_class] if isinstance(action_class, str) else list(dict.fromkeys(action_class))
    if not classes:
        raise RuleError("A call's document names the class the call is decided as.")
    name = rule or "the agent's rules"
    context = (
        [
            ContextRule(
                name=name,
                decision=_VERDICT_CONTEXT[verdict],
                after=[SHIELD_LABEL],
                classes=classes,
                reason="the agent's rules",
            )
        ]
        if verdict in _VERDICT_CONTEXT and not final
        else []
    )
    return Policy(
        scope="session",
        rules=[Rule(name=name, decision=verdict, classes=classes, reason="the agent's rules")],
        authorize=classes if final else [],
        aarm=Aarm(context=context) if context else None,
    )


def call_classes(classes: Sequence[str], *, runs_code: bool = False) -> tuple[str, ...]:
    """Every class a call is put to the documents as: the one it is decided as first (:func:`shield_class`).

    A call that runs code is ``execute`` besides whatever it says it does; a
    call of no class is a ``write``.
    """
    first = shield_class(classes, runs_code=runs_code)
    return (first, *(item for item in dict.fromkeys(classes) if item != first))


__all__ = [
    "ANY_COMMAND",
    "BEHAVIOUR_VERDICT",
    "READING_COMMANDS",
    "SHIELD_LABEL",
    "VERDICT_BEHAVIOUR",
    "agent_document",
    "call_classes",
    "rules_policy",
    "shield_class",
]
