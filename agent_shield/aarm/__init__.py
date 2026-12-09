# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM in the Shield: Autonomous Action Runtime Management (https://aarm.dev).

The policy engine (``agent_shield.policy``) answers one action with *do it*,
*ask me first* or *leave it to me*. This package is what AARM asks around
it, the same for every host — a pydantic-ai agent, a coding agent behind the
ACP proxy, a call through the MCP gateway; an agent on a laptop or on
Datalayer:

==  ===========================  ==============================================
R1  Pre-execution interception   :meth:`Mediator.evaluate`, which refuses what
                                 it cannot decide or record (no fail-open)
R2  Context accumulation         :class:`SessionContext`, a hash chain
R3  Policy evaluation            the Rules, then the documents' ``aarm.context``
R4  Five decisions               ALLOW, DENY, MODIFY, STEP_UP, DEFER; a step-up
                                 and a deferral left unanswered are denied
R5  Tamper-evident receipts      :mod:`.receipts`: chained, signed, verified
                                 offline
R6  Identity binding             each receipt signed by the agent's Ed25519 key
R7  Semantic distance tracking   the drift from the stated intent
R8  Telemetry export             every receipt as an OpenTelemetry event
R9  Least privilege              a grant bound to the decided action's class
==  ===========================  ==============================================

``agent-shield aarm selftest`` runs AARM's conformance tests against this
code, and ``agent-shield aarm verify`` verifies a log of receipts offline.
"""

from __future__ import annotations

from agent_shield.policy.aarm import AARM_DECISIONS, Aarm, ContextRule, Drift, Intent, Modify, Timeouts

from .context import (
    BUILT_IN_LABELS,
    SENSITIVE_NAMES,
    Distance,
    SessionContext,
    action_digest,
    action_text,
    labels_of,
    lexical_distance,
    result_labels,
    tool_of,
)
from .deferral import DeferralError, Deferrals, FileDeferrals, MemoryDeferrals, default_deferrals_path, wait_for
from .mediator import (
    ALLOW,
    DEFER,
    DENY,
    MODIFY,
    STEP_UP,
    AgentIdentity,
    ExecutionRefused,
    Mediator,
    Outcome,
    modified,
    policies_context,
    policy_digest,
)
from .receipts import (
    GENESIS,
    LocalSigner,
    ReceiptError,
    ReceiptLog,
    RemoteSigner,
    Signer,
    Verification,
    canonical,
    default_key_path,
    default_receipts_path,
    digest,
    key_id_of,
    public_keys,
    publish_key,
    telemetry_row,
    verify,
    verify_one,
)

__all__ = [
    "AARM_DECISIONS",
    "ALLOW",
    "BUILT_IN_LABELS",
    "DEFER",
    "DENY",
    "GENESIS",
    "MODIFY",
    "SENSITIVE_NAMES",
    "STEP_UP",
    "Aarm",
    "AgentIdentity",
    "ContextRule",
    "DeferralError",
    "Deferrals",
    "Distance",
    "Drift",
    "ExecutionRefused",
    "FileDeferrals",
    "Intent",
    "LocalSigner",
    "Mediator",
    "MemoryDeferrals",
    "Modify",
    "Outcome",
    "ReceiptError",
    "ReceiptLog",
    "RemoteSigner",
    "SessionContext",
    "Signer",
    "Timeouts",
    "Verification",
    "action_digest",
    "action_text",
    "canonical",
    "default_deferrals_path",
    "default_key_path",
    "default_receipts_path",
    "digest",
    "key_id_of",
    "labels_of",
    "lexical_distance",
    "modified",
    "policies_context",
    "policy_digest",
    "public_keys",
    "publish_key",
    "result_labels",
    "telemetry_row",
    "tool_of",
    "verify",
    "verify_one",
    "wait_for",
]
