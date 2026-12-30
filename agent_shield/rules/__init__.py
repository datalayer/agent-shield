# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An agent's Rules: four behaviours, decided per tool call.

``engine``    the decision (:func:`decision_for`) — pure, imports no policy
              document, the catalogue and the spec passed in;
``bridge``    the Rules as a Shield policy and a call's decision as the
              ``session`` document the mediator reads;
``session``   the rules a person adds to a running session: they only tighten;
``advance``   *do it if I asked*: what a person approved in advance covers;
``switches``  what one conversation switched on, off, or to ask.

Only ``engine`` is imported here: the others pull the policy document, and
are imported by name (``agent_shield.rules.bridge``).
"""

from __future__ import annotations

from .engine import *  # noqa: F403
from .engine import __all__ as _engine_all

__all__ = list(_engine_all)
