# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Dogwood's reference interpreter, from Python.

Dogwood (github.com/dogwood-policy/dogwood, Apache-2.0) is Cedar plus temporal
conditions. Its reference interpreter is written in Rust; this module holds one
release of it (``DOGWOOD_VERSION``, at the commit ``DOGWOOD_REVISION``) and calls
it in process::

    import agent_shield_dogwood as dogwood

    found = dogwood.check(policies)                       # syntax, with positions
    found = dogwood.check(policies, policy_schema=schema)  # and types
    done = dogwood.replay(policies, trace, schema)
    [verdict.allowed for verdict in done.verdicts]

It checks, formats, lowers and replays. It does not enforce: Dogwood's README
says its interpreter is not intended for production use, and nothing here keeps
a history, an audit or an identity. ``agent-shield`` decides a running session
with its own evaluator.

The GIL is released while Dogwood runs. A text over a limit is refused with
``InputTooLarge`` before it runs, and a Rust panic is an ``EnginePanic``. The
information providers (scripts) of Dogwood are not offered.
"""

from ._native import (
    DOGWOOD_REVISION,
    DOGWOOD_VERSION,
    MAX_POLICY_BYTES,
    MAX_SCHEMA_BYTES,
    MAX_TRACE_BYTES,
    MAX_TRACE_EVENTS,
    Check,
    Diagnostic,
    DogwoodError,
    EnginePanic,
    InputTooLarge,
    Lowered,
    Rejected,
    Replay,
    Verdict,
    __version__,
    check,
    format,  # noqa: A004 - Dogwood's own name for it, read as dogwood.format
    lower,
    replay,
)

__all__ = [
    "DOGWOOD_REVISION",
    "DOGWOOD_VERSION",
    "MAX_POLICY_BYTES",
    "MAX_SCHEMA_BYTES",
    "MAX_TRACE_BYTES",
    "MAX_TRACE_EVENTS",
    "Check",
    "Diagnostic",
    "DogwoodError",
    "EnginePanic",
    "InputTooLarge",
    "Lowered",
    "Rejected",
    "Replay",
    "Verdict",
    "__version__",
    "check",
    "format",
    "lower",
    "replay",
]
