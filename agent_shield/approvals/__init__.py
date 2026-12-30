# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Approvals: a person's answer to a call that asks first, bound to that call.

``model``  the request, its binding, who may answer, the record and the
           standing approval (:mod:`.model`);
``store``  where they are kept: the :class:`ApprovalStore` a host
           implements, in memory and in files (:mod:`.store`).

Importing this package imports the standard library only.
"""

from __future__ import annotations

from .model import *  # noqa: F403
from .model import __all__ as _model_all
from .store import FINISHED_HELD, ApprovalStore, FileApprovals, MemoryApprovals, default_approvals_path

__all__ = [
    *_model_all,
    "FINISHED_HELD",
    "ApprovalStore",
    "FileApprovals",
    "MemoryApprovals",
    "default_approvals_path",
]
