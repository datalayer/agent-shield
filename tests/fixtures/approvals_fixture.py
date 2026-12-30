# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The people, the agent and the tool the approvals tests ask about."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from agent_shield.approvals import ApprovalRequest, Principal, ToolRef, definition_hash, new_request

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=timezone.utc)

ANA = Principal(uid="ana", kind="person", account_uid="ana", credential="session")
BO = Principal(uid="bo", kind="person", account_uid="bo", credential="session")
#: Members of the organization `acme`: an owner, and a member who is not.
OWNER = Principal(uid="olga", kind="person", account_uid="acme", roles=("organization_owner",))
MEMBER = Principal(uid="mia", kind="person", account_uid="acme", roles=("member",))
OTHER_OWNER = Principal(uid="otto", kind="person", account_uid="globex", roles=("organization_owner",))
VISITOR = Principal(uid="v-1", kind="visitor")
CHANNEL = Principal(uid="slack:C1", kind="channel")
#: The agent's own token, and a person's token minted for the agent.
AGENT_TOKEN = Principal(uid="agent-1", kind="agent", account_uid="ana", agent_uid="agent-1")
MINTED_FOR_AGENT = Principal(uid="ana", kind="person", account_uid="ana", agent_uid="agent-1")

SEND = ToolRef(
    name="send_message", server="mail", definition=definition_hash({"name": "send_message", "inputSchema": {}})
)


def request(scope: str = "call", **changes: Any) -> ApprovalRequest:
    said: dict[str, Any] = {
        "asker": ANA,
        "run_as": "ana",
        "agent": "agent-1",
        "session": "agent-1:s-1",
        "tool": SEND,
        "arguments": {"to": "bo@example.com", "body": "hello"},
        "classes": ("send",),
        "reason": "Your rule “Send a message”: ask you first.",
        "now": NOW,
    }
    said.update(changes)
    return new_request(scope, **said)
