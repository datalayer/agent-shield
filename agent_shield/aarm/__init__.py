# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""AARM in the Shield: Autonomous Action Runtime Management (https://aarm.dev).

The policy engine (``agent_shield.policy``) answers one action with *do it*,
*ask me first* or *leave it to me*. This package is what AARM asks around
it, the same for every host — a pydantic-ai agent, a native agent behind the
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
R8  Telemetry export             every receipt as an event: OpenTelemetry, a
                                 file, an HTTP collector (:mod:`.export`), as
                                 OCSF, ECS or CEF (:mod:`.formats`)
R9  Least privilege              a grant bound to the decided action's class
==  ===========================  ==============================================

AARM's seven components — the mediation layer, the context accumulator, the
policy engine, the approval and deferral services, the receipt generator and
the telemetry exporter — are listed with their tests and their state by
:mod:`.components` (``agent-shield aarm components``).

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
    output_digest,
    result_labels,
    tool_of,
)
from .deferral import DeferralError, Deferrals, FileDeferrals, MemoryDeferrals, default_deferrals_path, wait_for
from .mediator import (
    ALLOW,
    CLASSIFICATIONS,
    CONTEXT_ALLOW,
    CONTEXT_DEFER,
    CONTEXT_DENY,
    DEFER,
    DENY,
    FORBIDDEN,
    MODIFY,
    PERMITTED,
    STEP_UP,
    AgentIdentity,
    ExecutionRefused,
    Mediator,
    Outcome,
    classification_of,
    modified,
    policies_context,
    policy_digest,
)
from .receipts import (
    GENESIS,
    MAX_SESSION_KEY_SECONDS,
    SESSION_KEY_SECONDS,
    LocalSessionKeys,
    LocalSigner,
    ReceiptError,
    ReceiptLog,
    RemoteSigner,
    SessionSigner,
    Signer,
    Verification,
    canonical,
    certificate_problem,
    certified,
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
    "CLASSIFICATIONS",
    "CONTEXT_ALLOW",
    "CONTEXT_DEFER",
    "CONTEXT_DENY",
    "DEFER",
    "DENY",
    "FORBIDDEN",
    "GENESIS",
    "MAX_SESSION_KEY_SECONDS",
    "MODIFY",
    "PERMITTED",
    "SENSITIVE_NAMES",
    "SESSION_KEY_SECONDS",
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
    "LocalSessionKeys",
    "LocalSigner",
    "Mediator",
    "MemoryDeferrals",
    "Modify",
    "Outcome",
    "ReceiptError",
    "ReceiptLog",
    "RemoteSigner",
    "SessionContext",
    "SessionSigner",
    "Signer",
    "Timeouts",
    "Verification",
    "action_digest",
    "action_text",
    "canonical",
    "certificate_problem",
    "certified",
    "classification_of",
    "default_deferrals_path",
    "default_key_path",
    "default_receipts_path",
    "digest",
    "key_id_of",
    "labels_of",
    "lexical_distance",
    "modified",
    "output_digest",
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
