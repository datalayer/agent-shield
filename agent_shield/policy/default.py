# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The platform's default: what holds of a call when no level says anything of it.

Read and search inside the workspace — do it; edit and move inside it — do
it, shown as diffs; delete, execute, and any path outside the workspace —
ask me first; a command naming a credential, ``sudo``, a package install from
the network, or ``git push`` — ask me first with the command shown; fetch —
through the allow-list, which is empty, so refused; send and buy — ask me
first. The limits: 100 then 200 tool calls, 4 then 8 terminals, 5 then 20
MiB written.

It is a :class:`PlatformDefault`, the one document a level may loosen: its
rules and its lists are read only when no other document says anything of the
call. Its limits, its authorizer's classes and its Dogwood set always hold.
"""

from __future__ import annotations

from .classify import FLAGGED_COMMANDS
from .model import Limits, Mcp, Network, Policy, Rule, Threshold

MIB = 1024 * 1024


class PlatformDefault(Policy):
    """The platform's default, the one document every level may loosen.

    Known by what made it, which a copy keeps, and never by what it says: a
    document read from IAM or from a file is a :class:`Policy`, whatever the
    names of its rules, and only tightens.
    """


def default_policy() -> PlatformDefault:
    """The platform's default; ``agent-shield setup`` writes what it says beside a project."""
    flagged = [
        Rule(name=name, decision="ask", classes=["execute"], commands=[pattern], reason="the command is shown")
        for name, pattern in FLAGGED_COMMANDS.items()
    ]
    return PlatformDefault(
        scope="session",
        rules=[
            Rule(name="read inside the workspace", decision="allow", classes=["read"], where="inside"),
            Rule(
                name="edit and move inside the workspace",
                decision="allow",
                classes=["write"],
                where="inside",
                reason="shown as diffs",
            ),
            Rule(name="delete", decision="ask", classes=["delete"]),
            *flagged,
            Rule(name="run a command", decision="ask", classes=["execute"]),
            Rule(name="outside the workspace", decision="ask", where="outside"),
            Rule(name="send or buy", decision="ask", classes=["send", "buy"]),
        ],
        limits=Limits(
            tool_calls=Threshold(soft=100, hard=200),
            terminals_open=Threshold(soft=4, hard=8),
            bytes_written=Threshold(soft=5 * MIB, hard=20 * MIB),
        ),
        network=Network(fetch=[]),
        mcp=Mcp(allow=[]),
    )


__all__ = ["MIB", "PlatformDefault", "default_policy"]
