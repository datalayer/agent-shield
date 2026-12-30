# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The one list of action classes: what a tool call does to the world.

Every part of the Shield reads this list — the policy document, an agent's
Rules, the mediator, the approvals — and so does every host. It imports
nothing, so a module that only needs the words stays cheap to import.

``publish`` is making something reachable by people outside (sharing a
document, forwarding a message outside the organization); ``execute`` is
running a command or code. A call of no class is unknown, and unknown is the
most restricted.
"""

from __future__ import annotations

from typing import Literal, get_args

ActionClass = Literal["read", "write", "send", "buy", "delete", "publish", "execute"]

#: The action classes, from the one that changes nothing.
ACTION_CLASSES: tuple[ActionClass, ...] = get_args(ActionClass)

#: From the least to the most restricted: the strictest of a call's classes names it.
CLASS_STRICTNESS: tuple[ActionClass, ...] = ("read", "write", "send", "publish", "delete", "execute", "buy")

__all__ = ["ACTION_CLASSES", "CLASS_STRICTNESS", "ActionClass"]
