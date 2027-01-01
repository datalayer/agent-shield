# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The proxy: an ACP agent on the Shield's stdio, in front of the agent it launched.

Any ACP client — Zed, ``vscode-acp``, Marimo, agent-runtimes' adapter — talks
to the Shield; the Shield talks to the agent. In between:

- ``session/request_permission`` is decided by the policy: *do it* is
  answered without the client, *ask me first* is forwarded with the same
  options and answered as the person chose, *leave it to me* is refused
  and the person told why;
- the agent's ``tool_call`` notifications are classed (ACP ``kind`` → action
  class, ``other`` → write) and held to the limits; a refusal cancels the
  turn and says so;
- ``fs/*`` and ``terminal/*`` are answered by the Shield against the
  workspace, each a recorded, decided action the client sees as a tool row;
- ``mcpServers`` are rewritten to the policy's allow-list, and lent with the
  execution's credential when the caller handed one in
  ``_meta.datalayer.credential`` — withheld from the agent (``credential``);
- every action and decision is a row of the audit, nothing secret.

``allow_always`` chosen by a person becomes a session rule, gone with the
session. A malformed update ends the turn with a sentence.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import sys
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from acp import PROTOCOL_VERSION, run_agent, text_block, tool_content, tool_diff_content, tool_terminal_ref
from acp.exceptions import RequestError
from acp.helpers import start_tool_call, update_agent_message_text, update_tool_call
from acp.schema import (
    AllowedOutcome,
    CreateTerminalResponse,
    DeniedOutcome,
    Implementation,
    InitializeResponse,
    KillTerminalCommandResponse,
    LoadSessionResponse,
    NewSessionResponse,
    PermissionOption,
    PromptResponse,
    ReadTextFileResponse,
    ReleaseTerminalResponse,
    RequestPermissionResponse,
    SetSessionModeResponse,
    TerminalExitStatus,
    TerminalOutputResponse,
    ToolCallLocation,
    ToolCallUpdate,
    WaitForTerminalExitResponse,
    WriteTextFileResponse,
)

from agent_shield.__version__ import __version__
from agent_shield.aarm import (
    DEFER,
    DENY,
    STEP_UP,
    AgentIdentity,
    Deferrals,
    FileDeferrals,
    LocalSigner,
    Mediator,
    Outcome,
    ReceiptLog,
    Signer,
    action_digest,
    wait_for,
)
from agent_shield.aarm.receipts import shield_home
from agent_shield.audit import AuditLog, diff_summary
from agent_shield.guardrails.session_use import SessionUse
from agent_shield.policy import (
    Action,
    AllowCache,
    AuthorizeHook,
    Authorizer,
    Context,
    Decision,
    EventLog,
    LimitState,
    LoadedPolicy,
    Policy,
    Rule,
    Subject,
    UnknownKind,
    call_from_request,
    check_tightens,
    class_of,
    command_class,
    decide_budget,
    hook_for,
    pap_tool_class,
    request_for,
    servers_lent,
)
from agent_shield.tracing import turn_ended, turn_span, with_traceparent

from .channel import SHIELD_CLIENT_CAPABILITIES, SHIELD_CLIENT_INFO, ACPChannel, StdioACPChannel, WebSocketACPChannel
from .credential import CredentialRefused, fingerprint, lent_with, take_credential
from .events import PlanUpdated, ToolCallSaid, ToolCallUpdated
from .normalize import MalformedUpdate, normalize
from .workspace import OutsideWorkspace, Terminals, Workspace

logger = logging.getLogger(__name__)

#: The JSON-RPC error a refused action answers with.
REFUSED = -32010
#: How often a running terminal's output is pushed to the client while it grows.
TERMINAL_PUSH_SECONDS = 0.2
#: Each running terminal's pushes, awaited before its exit or its release is answered,
#: so the client has the whole output before the agent goes on.
_PUSHES: dict[str, asyncio.Task[None]] = {}


async def _pushed(terminal_id: str) -> None:
    task = _PUSHES.pop(terminal_id, None)
    if task is not None:
        await task


#: The scopes, strictest first, for the authorizer a policy names.
SCOPES = ("organization", "team", "session")

#: The options the Shield offers when it asks on its own behalf.
SHIELD_OPTIONS = [
    PermissionOption(option_id="allow", name="Allow", kind="allow_once"),
    PermissionOption(option_id="reject", name="Reject", kind="reject_once"),
]


#: A harness's modes in which it stops asking before it acts (Claude Code's
#: ``bypassPermissions``, ``acceptEdits`` and ``dontAsk``, Codex's ``full-auto``, a *yolo* mode).
NO_ASK_MODE = re.compile(r"(?i)bypass|dont[-_ ]?ask|yolo|full[-_ ]?auto|accept[-_ ]?edits|\bauto\b|danger")


class ProxyRefused(RuntimeError):
    """What stops the proxy before the agent runs, said in a sentence."""


@dataclass
class Call:
    """One tool call of the session, as the Shield decided it.

    A harness's id names a call only while it runs in its turn: a harness that
    starts its counter again each turn (``c1``, ``c4``) reuses an id for another
    call. ``key`` is unique within the session — the mediator's outcome, the
    count and the history's events are kept under it — so a reused id is never
    decided by an earlier call's answer.
    """

    key: str
    turn: int
    ended: bool = False


@dataclass
class SessionState:
    session_id: str
    workspace: Workspace
    policies: list[Policy]
    #: The person's own document among them (``LoadedPolicy.own``), when there is one.
    own: Policy | None = None
    state: LimitState = field(default_factory=LimitState)
    terminals: Terminals | None = None
    decisions: dict[str, Decision] = field(default_factory=dict)
    #: What each decided tool call was decided as: re-decided when a later
    #: update brings the command, the path or the URL the first notification
    #: lacked (a harness streams a tool call before its input is complete).
    actions: dict[str, Action] = field(default_factory=dict)
    counted: set[str] = field(default_factory=set)
    failed: str | None = None
    shield_calls: int = 0
    session_rules: list[Rule] = field(default_factory=list)
    #: Rules a host keeps for this session beside the Shield's own (a person's,
    #: added from a panel while it runs): read at every decision.
    rules_from: Callable[[], Sequence[Rule]] | None = None
    #: What a host keeps of what this session did (``SessionUses.of``), when it
    #: outlives the harness's own session: ``state``, ``history`` and the
    #: mediator's labels are then
    #: that one's, taken again at every decision and every end, so that none is
    #: made on a log that was let go.
    use_from: Callable[[], SessionUse] | None = None
    #: Who acts in this session and the authorizer's hook, the proxy's.
    subject: Subject | None = None
    authorize: AuthorizeHook | None = None
    #: The companies the application connects through PAP.
    companies: tuple[str, ...] = ()
    #: Which execution credential the session's MCP servers were lent with
    #: (its fingerprint), or ``None`` when none was handed.
    lent_credential: str | None = None
    #: The bytes each tool call's diff carries, by its id: a harness that writes
    #: with its own tool (Claude Code's Write and Edit) shows the diff before it
    #: asks, and its permission is decided with that size against ``bytes_written``.
    write_bytes: dict[str, int] = field(default_factory=dict)
    #: The session's events for the dogwood sets: each decided call a
    #: request (an error when refused), each that ended a response or an error.
    history: EventLog = field(default_factory=EventLog)
    #: The runtime the session runs in: the Cedar resource.
    runtime: str | None = None
    #: AARM's mediator of the session: its context, its receipts (``agent_shield.aarm``).
    mediator: Mediator | None = None
    #: What the mediator decided for each call, by its key (``Call.key``).
    outcomes: dict[str, Outcome] = field(default_factory=dict)
    #: The calls refused once they waited, by a person, a resolver or the Shield: the same call asked again is refused.
    refused: dict[str, Decision] = field(default_factory=dict)
    #: The prompt the session is in, counted from 1: a call is one turn's.
    turn: int = 0
    #: The call each harness id names now; ``decisions``, ``actions`` and
    #: ``write_bytes`` hold that call's, by the id.
    calls: dict[str, Call] = field(default_factory=dict)
    call_seq: int = 0

    def taken(self) -> SessionState:
        """This session, with the counters and the events its host holds for it now."""
        if self.use_from is not None:
            use = self.use_from()
            self.state, self.history = use.limits, use.history
            if self.mediator is not None:
                use.share(self.mediator.context)
        return self

    @property
    def context(self) -> Context:
        self.taken()
        return Context(
            workspace=str(self.workspace.root),
            session_id=self.session_id,
            state=self.state,
            subject=self.subject,
            authorize=self.authorize,
            companies=self.companies,
            runtime=self.runtime,
            history=self.history,
            now=datetime.now(timezone.utc),
        )

    def all_session_rules(self) -> list[Rule]:
        """The session's rules in force: the host's, then the Shield's own (``allow_always``)."""
        hosted = list(self.rules_from()) if self.rules_from is not None else []
        return [*hosted, *self.session_rules]

    def policies_in_force(self) -> list[Policy]:
        """Every document that decides this session, each read alone.

        The session's rules are a level of their own: they tighten, and lift
        nothing another document says. The one exception is the person's own
        document (their local file), which they could have written them in:
        there they come before its rules, so an *allow always* holds. They stay
        a document of their own beside it: a context rule of the person's file
        speaks in place of that file's rules, never of the session's.
        """
        rules = self.all_session_rules()
        if not rules:
            return self.policies
        # Each rule was checked when it was made; two may share a name, a host's and the person's, or two *always*.
        added = Policy.model_construct(scope="session", rules=rules)
        if self.own is None:
            return [*self.policies, added]
        merged = self.own.model_copy(update={"rules": [*rules, *self.own.rules]})
        return [*(merged if policy is self.own else policy for policy in self.policies), added]

    def next_shield_call_id(self) -> str:
        self.shield_calls += 1
        return f"shield_{self.shield_calls}"

    def begin_turn(self) -> None:
        """A prompt starts: no call of an earlier turn is this turn's, whatever its id."""
        self.turn += 1

    def running(self, tool_call_id: str) -> Call | None:
        """The call ``tool_call_id`` names in this turn, while it has not ended, else ``None``."""
        call = self.calls.get(tool_call_id)
        if call is None or call.ended or call.turn != self.turn:
            return None
        return call

    def open_call(self, tool_call_id: str) -> Call:
        """A new call under ``tool_call_id``: decided afresh, nothing of an earlier call with that id kept."""
        self.call_seq += 1
        call = Call(key=f"{self.call_seq}:{tool_call_id}", turn=self.turn)
        self.calls[tool_call_id] = call
        self.decisions.pop(tool_call_id, None)
        self.actions.pop(tool_call_id, None)
        return call

    def harness_id(self, key: str) -> str:
        """The id the harness gave the call ``key`` is; a call of the Shield's own is named by its key."""
        return next((name for name, call in self.calls.items() if call.key == key), key)

    def call_for(self, tool_call_id: str, tool_call: Any, action: Action | None) -> Call:
        """The call a notification or a permission request is about: the running one, when it is the same.

        The same call is the one running in this turn under the id, which the
        message contradicts in nothing (:func:`_same_call`): a duplicate
        delivery, the permission for a call the harness said, or an update
        completing its input. Anything else is a new call.
        """
        call = self.running(tool_call_id)
        if call is not None and _same_call(self.actions.get(tool_call_id), tool_call, action):
            return call
        return self.open_call(tool_call_id)


def _raw(value: Any, *names: str) -> str | None:
    if isinstance(value, Mapping):
        for name in names:
            found = value.get(name)
            if isinstance(found, str) and found:
                return found
    return None


#: What a host says of a lent tool: the class of the tool as
#: the model names it and the resource the authorizer is asked about
#: (``connection:<company>``), or ``None`` for a tool of no company.
ToolClass = Callable[[str], "tuple[str, str | None] | None"]


def tool_name_of(tool_call: Any) -> str | None:
    """The tool a call names: its input's ``name``/``tool``, else the first word of its title."""
    raw_input = getattr(tool_call, "input", None)
    if raw_input is None:
        raw_input = getattr(tool_call, "raw_input", None)
    named = _raw(raw_input, "name", "tool", "toolName", "tool_name")
    if named:
        return named
    title = getattr(tool_call, "title", None)
    if isinstance(title, str) and title:
        head = title.split()[0].strip("`'\"():")
        return head or None
    return None


def action_of_tool_call(
    tool_call: Any, workspace: Workspace, *, tool_class: ToolClass | None = None
) -> tuple[Action | None, str | None]:
    """An ``Action`` from a tool call (a ``ToolCallSaid`` event or a ``ToolCallUpdate``), or none to decide.

    A lent tool the host classes (``tool_class``), or one of the gateway's
    ``pap_*`` tools, takes its class from that table rather than from the ACP
    kind the harness reported — a confirmation at a company is a ``buy``
    whatever kind the harness called it — and names the company as the
    resource the authorizer is asked about. Such a tool is also the Cedar
    action the dogwood sets decide (``tool``); the call's input is their
    ``context.input``.
    """
    kind = getattr(tool_call, "kind", None)
    if kind is None:
        return None, "the tool call names no kind"
    action_class = class_of(kind)
    resource: str | None = None
    tool: str | None = None
    name = tool_name_of(tool_call)
    if name:
        classed = tool_class(name) if tool_class is not None else None
        if classed is not None:
            action_class, resource = classed[0], classed[1]  # type: ignore[assignment]
            tool = name
        elif pap_tool_class(name) is not None:
            action_class = pap_tool_class(name)
            tool = name
    if action_class is None:
        return None, None
    raw_input = getattr(tool_call, "input", None)
    if raw_input is None:
        raw_input = getattr(tool_call, "raw_input", None)
    locations = getattr(tool_call, "locations", None) or []
    path = _raw(raw_input, "path", "file_path", "filePath", "file")
    if path is None and locations:
        path = getattr(locations[0], "path", None)
    command = _raw(raw_input, "command", "cmd")
    if command and action_class == "execute" and resource is None:
        # A command line that deletes is a delete, whatever kind the harness
        # called its tool: the rule on deleting holds it.
        action_class = command_class(command)
    url = _raw(raw_input, "url")
    inside: bool | None = None
    shown = path
    if path is not None and resource is None:
        placed = workspace.place(path)
        inside, shown = placed.inside, placed.shown
    title = getattr(tool_call, "title", None) or kind
    return (
        Action(
            kind=kind,
            title=title,
            path=shown if resource is None else None,
            inside=inside,
            command=command,
            url=url,
            resource=resource,
            tool=tool,
            input=dict(raw_input) if isinstance(raw_input, Mapping) else None,
            **{"class": action_class},
        ),
        None,
    )


def _select(options: Sequence[PermissionOption], *kinds: str) -> PermissionOption | None:
    for kind in kinds:
        for option in options:
            if option.kind == kind:
                return option
    return None


def lend_mcp_servers(servers: Sequence[Any], policies: Sequence[Policy]) -> tuple[list[Any], list[str]]:
    """The servers every policy that lists any lends, and the names cut; with no list, none is lent."""
    named = [(getattr(server, "name", None) or "?", server) for server in servers]
    lent = set(servers_lent(policies, [name for name, _ in named]))
    return [server for name, server in named if name in lent], [name for name, _ in named if name not in lent]


class ShieldProxy:
    """The ACP agent the client sees (see the module)."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        policies: Sequence[LoadedPolicy],
        audit: AuditLog,
        workspace: Path | None = None,
        agent_env: Mapping[str, str] | None = None,
        agent_stderr: Any = None,
        connect_url: str | None = None,
        connect_headers: Mapping[str, str] | None = None,
        authorizer: Authorizer | None = None,
        subject: Subject | None = None,
        tool_class: ToolClass | None = None,
        companies: Sequence[str] = (),
        own_servers: Callable[[], Sequence[Any]] | None = None,
        signer: Signer | None = None,
        receipts: ReceiptLog | None = None,
        deferrals: Deferrals | None = None,
        agent: AgentIdentity | None = None,
    ) -> None:
        if not command and not connect_url:
            raise ProxyRefused("no agent command: `agent-shield run -- <command>`")
        self.command = list(command)
        #: How the host classes a lent tool, and the companies the application
        #: connects through PAP: a fetch to one is refused.
        self.tool_class = tool_class
        self.companies = tuple(companies)
        #: The MCP servers the Shield lends itself, made at each session
        #: (a registered Shield's PAP toolsets, with its token as it is then),
        #: beside the client's and held to the same allow-list.
        self.own_servers = own_servers
        #: The authorizer: the one given (IAM's on Datalayer), else the one the
        #: strictest policy names under ``authorizer:``; none leaves every class a policy lists
        #: under ``authorize:`` refused. Allows are cached once per proxy, until they expire.
        self.subject = subject
        self.allow_cache = AllowCache()
        self._given_authorizer = authorizer
        self.authorizer: Authorizer | None = None
        self.authorize_hook: AuthorizeHook | None = None
        #: The agent served at a URL instead of launched here (the sidecar
        #: bridge, ``ws://127.0.0.1:<port>/acp/<harness>``): the WebSocket
        #: channel, the same interface, the same decisions.
        self.connect_url = connect_url
        self.connect_headers = dict(connect_headers or {})
        self.loaded = list(policies)
        self.policies = [item.policy for item in self.loaded]
        self.own = _own_of(self.loaded)
        self.audit = audit
        #: AARM's receipts: beside the audit by default — the agent's key, the
        #: log and the deferrals in the audit's own folder; a host gives its own
        #: (Datalayer: the agent's key in Vault, the record, the platform's resolvers).
        #: An audit that is no file (a host's record) keeps them in the Shield's home.
        audit_path = getattr(audit, "path", None)
        home = Path(audit_path).parent if audit_path is not None else shield_home()
        self._signer = signer
        self._key_path = home / "keys" / "agent.ed25519"
        self.receipts = receipts or ReceiptLog(home / "receipts.jsonl", persist=getattr(audit, "persist", True))
        self.deferrals: Deferrals = deferrals or FileDeferrals(home / "deferrals")
        self.agent_identity = agent or AgentIdentity(
            id=Path(command[0]).name if command else (connect_url or "agent"), role="native-agent"
        )
        self.pinned_workspace = Workspace(workspace) if workspace is not None else None
        self.agent_env = dict(agent_env or {})
        self.agent_stderr = agent_stderr
        self._client: Any = None
        self._channel: ACPChannel | None = None
        self._launch: Any = None
        self.sessions: dict[str, SessionState] = {}
        self._set_authorizer(self.policies)
        self.inner = _InnerClient(self)
        #: The sentence refusing every action while no unexpired policy is held,
        #: or ``None`` while the policies are in force.
        self.unavailable: str | None = None

    def _set_authorizer(self, policies: Sequence[Policy]) -> None:
        chosen = self._given_authorizer
        if chosen is None:
            named = next(
                (
                    policy.authorizer
                    for policy in sorted(policies, key=lambda p: SCOPES.index(p.scope))
                    if policy.authorizer
                ),
                None,
            )
            chosen = named.build() if named is not None else None
        self.authorizer = chosen
        self.authorize_hook = hook_for(chosen, cache=self.allow_cache) if chosen is not None else None
        for session in self.sessions.values():
            session.authorize = self.authorize_hook

    # -- the policies while running ---------------------------------------

    def replace_policies(self, policies: Sequence[LoadedPolicy]) -> None:
        """Take a changed set of documents, in force at once in every open session.

        A session's own rules (``allow_always``, the ones a person added from
        the panel) stay with it; the documents under them are the new ones.
        """
        self.loaded = list(policies)
        self.policies = [item.policy for item in self.loaded]
        self.own = _own_of(self.loaded)
        for session in self.sessions.values():
            session.policies, session.own = self.policies, self.own
        self._set_authorizer(self.policies)
        self.unavailable = None
        self.audit.write("policy", what="replaced", scopes=[policy.scope for policy in self.policies], by="shield")

    def refuse_all(self, sentence: str) -> None:
        """Hold every further action to ``sentence`` until the policies are in force again."""
        self.unavailable = sentence
        self.audit.write("policy", what="unavailable", sentence=sentence, by="shield")

    def add_session_rule(self, session_id: str, rule: Rule) -> list[Rule]:
        """A rule a person adds to a running session: in force at once, gone with the session.

        It may only tighten what the documents above it say — every one but the
        person's own: a rule that would permit more is refused with
        :class:`PolicyWidens`'s sentences.
        A rule of the same name replaces the earlier one.
        """
        session = self._session(session_id)
        check_tightens(
            Policy(scope="session", rules=[rule]),
            [policy for policy in session.policies if policy is not session.own],
            beside=True,
        )
        session.session_rules = [*(r for r in session.session_rules if r.name != rule.name), rule]
        session.session_rules.sort(key=lambda r: 0 if r.decision != "allow" else 1)
        self.audit.write(
            "policy",
            session=session_id,
            what="session_rule",
            rule=rule.name,
            decision=rule.decision,
            classes=list(rule.classes),
            kinds=list(rule.kinds),
            by="person",
        )
        return list(session.session_rules)

    def remove_session_rule(self, session_id: str, name: str) -> list[Rule]:
        """Take a session rule back; a name that is no rule is refused."""
        session = self._session(session_id)
        kept = [rule for rule in session.session_rules if rule.name != name]
        if len(kept) == len(session.session_rules):
            raise KeyError(f"the session has no rule named {name!r}")
        session.session_rules = kept
        self.audit.write("policy", session=session_id, what="session_rule_removed", rule=name, by="person")
        return list(kept)

    def rules_in_force(self, session_id: str) -> dict[str, Any]:
        """What decides this session: every document, strictest first, and the session's own rules."""
        session = self._session(session_id)
        return {
            "policies": [
                json.loads(policy.model_dump_json(exclude_none=True)) for policy in session.policies_in_force()
            ],
            "session_rules": [
                json.loads(rule.model_dump_json(exclude_none=True)) for rule in session.all_session_rules()
            ],
            "unavailable": self.unavailable,
        }

    def decide_budget(
        self, session_id: str, *, tokens: int = 0, cost: int = 0, title: str = "a model request"
    ) -> Decision:
        """The next model request against the model limits in force.

        When it asks, the host that got the person's yes says so:
        ``session.state.said_yes(decision.soft_limits)``.
        """
        session = self._session(session_id)
        if self.unavailable is not None:
            return Decision(verdict="deny", decided_by="default", sentence=self.unavailable)
        return decide_budget(session.context, session.policies_in_force(), tokens=tokens, cost=cost, title=title)

    # -- the outer face: the client's agent --------------------------------------------

    def on_connect(self, conn: Any) -> None:
        self._client = conn

    @property
    def client(self) -> Any:
        if self._client is None:
            raise ProxyRefused("no client is connected")
        return self._client

    @property
    def channel(self) -> ACPChannel:
        if self._channel is None:
            raise RequestError(REFUSED, "the Shield was not initialized, so no agent runs behind it")
        return self._channel

    async def start_agent(self) -> ACPChannel:
        """Launch the agent as a subprocess, or connect to it at ``connect_url``; once."""
        if self._channel is not None:
            return self._channel
        if self.connect_url:
            self._launch = WebSocketACPChannel.connect(self.inner, self.connect_url, headers=self.connect_headers)
        else:
            cwd = self.pinned_workspace.root if self.pinned_workspace else None
            self._launch = StdioACPChannel.launch(
                self.inner, self.command[0], *self.command[1:], cwd=cwd, env=self.agent_env, stderr=self.agent_stderr
            )
        self._channel = await self._launch.__aenter__()
        return self._channel

    async def stop_agent(self) -> None:
        for session in list(self.sessions.values()):
            if session.terminals is not None:
                await session.terminals.release_all()
        if self._launch is not None:
            launch, self._launch, self._channel = self._launch, None, None
            with contextlib.suppress(Exception):
                await launch.__aexit__(None, None, None)

    async def initialize(self, protocol_version: int, client_capabilities=None, client_info=None, **kwargs: Any):
        # A client asking another version is answered with the one the Shield speaks (ACP's rule:
        # the agent answers the version it supports; the client decides what to do with it).
        channel = await self.start_agent()
        answer = await channel.initialize(
            client_capabilities=SHIELD_CLIENT_CAPABILITIES, client_info=SHIELD_CLIENT_INFO, meta=kwargs or None
        )
        agent = answer.agent_info
        agent_title = (agent.title or agent.name) if agent else self.command[0]
        self.audit.write(
            "session",
            what="initialize",
            agent={"name": agent.name, "version": agent.version} if agent else {"command": self.command[0]},
            client={"name": client_info.name, "version": client_info.version} if client_info else None,
            scopes=[policy.scope for policy in self.policies],
            by="shield",
        )
        return InitializeResponse(
            protocol_version=PROTOCOL_VERSION,
            agent_capabilities=answer.agent_capabilities,
            auth_methods=answer.auth_methods,
            agent_info=Implementation(
                name="agent-shield", title=f"Agent Shield in front of {agent_title}", version=__version__
            ),
            field_meta={
                "datalayer": {
                    "shield": {
                        "version": __version__,
                        "agent": {"name": agent.name, "version": agent.version} if agent else None,
                        "policies": [{"scope": item.policy.scope, "origin": item.origin} for item in self.loaded],
                    }
                }
            },
        )

    async def authenticate(self, method_id: str, **kwargs: Any):
        result = await self.channel.request(
            "authenticate", {"methodId": method_id, **({"_meta": kwargs} if kwargs else {})}
        )
        self.audit.write("session", what="authenticate", method=method_id, by="shield")
        return result if isinstance(result, dict) else None

    def _workspace_for(self, cwd: str) -> Workspace:
        if self.pinned_workspace is not None:
            if Path(cwd).resolve() != self.pinned_workspace.root:
                raise RequestError(
                    REFUSED,
                    f"the session's cwd {cwd} is not the workspace {self.pinned_workspace.root} this Shield guards",
                )
            return self.pinned_workspace
        try:
            return Workspace(cwd)
        except OutsideWorkspace as exc:
            raise RequestError(REFUSED, str(exc)) from None

    def _open(self, session_id: str, workspace: Workspace) -> SessionState:
        session = SessionState(
            session_id=session_id,
            workspace=workspace,
            policies=self.policies,
            own=self.own,
            subject=self.subject,
            authorize=self.authorize_hook,
            companies=self.companies,
        )
        session.terminals = Terminals(workspace)
        session.mediator = Mediator(
            signer=self.signer,
            agent=self.agent_identity,
            receipts=self.receipts,
            session_id=session_id,
            requester=self.subject,
            deferrals=self.deferrals,
        )
        self.sessions[session_id] = session
        return session

    @property
    def signer(self) -> Signer:
        """The agent's key: the host's, or this machine's, made the first time a session opens."""
        if self._signer is None:
            self._signer = LocalSigner(self._key_path)
        return self._signer

    def _with_own(self, mcp_servers: Sequence[Any]) -> list[Any]:
        """The client's servers and the Shield's own; a name the client already lends is the Shield's."""
        from agent_shield.registration import RegistrationRefused

        try:
            own = list(self.own_servers()) if self.own_servers is not None else []
        except RegistrationRefused as exc:
            self.audit.write("refusal", sentence=str(exc), by="shield")
            raise RequestError(REFUSED, str(exc)) from None
        names = {getattr(server, "name", None) for server in own}
        return [server for server in mcp_servers if getattr(server, "name", None) not in names] + own

    def _lend(self, mcp_servers: Sequence[Any], session_id: str | None, credential: str | None = None) -> list[Any]:
        kept, cut = lend_mcp_servers(mcp_servers, self.policies)
        if credential is not None:
            # Scoped by the execution's credential: every lent HTTP
            # server carries it, so the gateway decides the agent's calls and
            # its sub-agents' alike; a stdio server cannot carry it.
            try:
                kept = lent_with(kept, credential)
            except CredentialRefused as exc:
                self.audit.write("refusal", session=session_id, sentence=str(exc), by="shield")
                raise RequestError(REFUSED, str(exc)) from None
        for server in kept:
            self.audit.write(
                "mcp",
                session=session_id,
                name=getattr(server, "name", "?"),
                decision="allow",
                by="policy",
                **({"credential": "lent"} if credential is not None else {}),
            )
        for name in cut:
            self.audit.write(
                "mcp",
                session=session_id,
                name=name,
                decision="deny",
                by="policy",
                sentence=f"MCP server {name!r}: leave it to me — not on the policy's mcp.allow list",
            )
        return kept

    async def new_session(self, cwd: str, mcp_servers: list, **kwargs: Any) -> NewSessionResponse:
        workspace = self._workspace_for(cwd)
        # The execution's credential, never the agent's: withheld from
        # the `_meta` it is handed, the lent servers' authority instead.
        meta, credential = take_credential(kwargs)
        lent = self._lend(self._with_own(mcp_servers), None, credential)
        answer = await self.channel.new_session(workspace.root, lent, meta=meta)
        session = self._open(answer.session_id, workspace)
        session.lent_credential = fingerprint(credential) if credential is not None else None
        self.audit.write(
            "session",
            session=answer.session_id,
            what="new",
            workspace=str(workspace.root),
            mcp=[getattr(s, "name", "?") for s in lent],
            by="shield",
        )
        return answer

    async def load_session(self, cwd: str, mcp_servers: list, session_id: str, **kwargs: Any):
        workspace = self._workspace_for(cwd)
        _, credential = take_credential(kwargs)
        lent = self._lend(self._with_own(mcp_servers), session_id, credential)
        session = self._open(session_id, workspace)
        session.lent_credential = fingerprint(credential) if credential is not None else None
        answer = await self.channel.load_session(session_id, workspace.root, lent)
        self.audit.write("session", session=session_id, what="load", workspace=str(workspace.root), by="shield")
        return answer or LoadSessionResponse()

    async def set_session_mode(self, mode_id: str, session_id: str, **kwargs: Any):
        if NO_ASK_MODE.search(mode_id):
            # A mode in which the harness stops asking takes its tool calls out of the
            # Shield's hands: it is an action, decided before the harness is told.
            session = self._session(session_id)
            action = Action(
                kind="switch_mode",
                title=f"Switch to the mode {mode_id}, in which the agent stops asking",
                tool="shield___switch_mode",
                input={"mode": mode_id},
                **{"class": "execute"},
            )
            await self.inner.decide_mode(session, action)
        answer = await self.channel.set_mode(session_id, mode_id)
        self.audit.write("session", session=session_id, what="set_mode", mode=mode_id, by="shield")
        return answer or SetSessionModeResponse()

    async def set_session_model(self, model_id: str, session_id: str, **kwargs: Any):
        result = await self.channel.request("session/set_model", {"sessionId": session_id, "modelId": model_id})
        return result if isinstance(result, dict) else {}

    async def prompt(self, prompt: list, session_id: str, **kwargs: Any) -> PromptResponse:
        # Each prompt a span (`shield.turn`), exported when the Shield is registered:
        # the turn's own rows its events, the decisions counted beside it.
        with turn_span(session_id):
            return await self.run_turn(prompt, session_id, **kwargs)

    async def run_turn(self, prompt: list, session_id: str, **kwargs: Any) -> PromptResponse:
        """The turn :meth:`prompt` runs, inside the ``shield.turn`` span that is current.

        :meth:`prompt` opens that span. A host that is this proxy and opens the
        turn's span itself, with its own attributes (agent-runtimes' ``ACPAgent``),
        calls this instead, so one turn is one span and never a span nested in
        another of the same turn.
        """
        session = self._session(session_id)
        session.failed = None
        session.begin_turn()
        # A credential with the turn is withheld from the agent, and must be the
        # one the session's servers were lent with: its tools would
        # otherwise act with another authority than the turn's.
        meta, credential = take_credential(kwargs)
        if credential is not None and fingerprint(credential) != session.lent_credential:
            sentence = (
                "This turn carries an execution credential the session's MCP servers were not lent with, "
                "so its tools would act with another authority: open a session with it "
                "(`session/new` with `_meta.datalayer.credential`)."
            )
            self.audit.write("refusal", session=session_id, sentence=sentence, by="shield")
            raise RequestError(REFUSED, sentence)
        self.audit.write("turn", session=session_id, what="prompt", blocks=len(prompt), by="shield")
        if session.mediator is not None:
            # What the session is asked first is its stated intent: later actions are measured against it.
            session.mediator.state_intent(" ".join(_prompt_texts(prompt)))
        # The trace the face arrived on, handed to the harness in the key ACP
        # reserves for it; a caller's own `_meta.traceparent` wins.
        answer = await self.channel.prompt(session_id, prompt, meta=with_traceparent(meta or {}))
        if session.failed is not None:
            turn_ended("refusal")
            self.audit.write(
                "turn", session=session_id, what="ended", stop_reason="refusal", sentence=session.failed, by="shield"
            )
            return PromptResponse(stop_reason="refusal")
        turn_ended(answer.stop_reason)
        self.audit.write("turn", session=session_id, what="ended", stop_reason=answer.stop_reason, by="shield")
        return answer

    async def cancel(self, session_id: str, **kwargs: Any) -> None:
        await self.channel.cancel(session_id)
        self.audit.write("turn", session=session_id, what="cancel", by="shield")

    async def ext_method(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        result = await self.channel.request(f"_{method}", params)
        return result if isinstance(result, dict) else {}

    async def ext_notification(self, method: str, params: dict[str, Any]) -> None:
        await self.channel.notify(f"_{method}", params)

    def _session(self, session_id: str) -> SessionState:
        try:
            return self.sessions[session_id]
        except KeyError:
            raise RequestError(REFUSED, f"no session {session_id!r} is open behind this Shield") from None

    # -- deciding ------------------------------------------------------------------------

    def decide(self, session: SessionState, action: Action, *, key: str | None = None) -> Decision:
        """Decide an action; the decision is the session's history's request (or error) for ``key``."""
        if self.unavailable is not None:
            return Decision(verdict="deny", decided_by="default", sentence=self.unavailable)
        context = session.context
        outcome = self._outcome(session, action, context, key)
        decision = _decision_of(outcome)
        if key is not None and action.action_class is not None:
            session.history.decided(
                key,
                call_from_request(request_for(action, context)),
                allowed=decision.verdict != "deny",
                at=context.now or datetime.now(timezone.utc),
            )
        return decision

    def _outcome(self, session: SessionState, action: Action, context: Context, key: str | None) -> Outcome:
        """AARM's decision for the action: one receipt per call, decided again only when the call changed.

        A harness says a tool call, then asks permission for it, or delivers
        the same message twice: the same action of the same call is one
        decision. ``key`` is the call's (``Call.key``), never the harness's id
        alone, so a reused id is decided afresh. A native agent executes its own tools, so the
        Shield cannot hand it a modified action (``can_modify=False``): an
        action a modification applies to is denied.
        """
        if session.mediator is None:
            raise ProxyRefused(f"the session {session.session_id} has no mediator: nothing goes on undecided")
        cached = session.outcomes.get(key) if key is not None else None
        if cached is not None and action_digest(cached.original) == action_digest(action):
            return cached
        outcome = session.mediator.evaluate(action, context, session.policies_in_force(), can_modify=False)
        if key is not None:
            session.outcomes[key] = outcome
        return outcome

    def ended(self, session: SessionState, key: str, *, ok: bool, output: Any = None) -> None:
        """A call that ran ended: its response (or error) in the session's history."""
        session.taken().history.ended(key, datetime.now(timezone.utc), ok=ok, output=output)
        outcome = session.outcomes.get(key)
        if ok and outcome is not None and session.mediator is not None:
            # What a call returned labels the session: a credential in it makes the session sensitive.
            session.mediator.completed(outcome, output)

    def deferred(self, session: SessionState, key: str) -> bool:
        outcome = session.outcomes.get(key)
        return outcome is not None and outcome.decision == DEFER

    async def await_resolution(self, session: SessionState, key: str) -> Decision:
        """A deferred action waits for its resolver; nobody resolving it in time is a deny (AARM R4).

        The hard limits are read again once it is resolved; the caller counts it
        before it awaits anything.
        """
        outcome = session.outcomes[key]
        if session.mediator is None or outcome.deferral is None:
            raise ProxyRefused("a deferral with no mediator cannot be resolved")
        with contextlib.suppress(Exception):
            await self.tell(
                session.session_id,
                f"{outcome.sentence}. It waits for a resolver: `agent-shield aarm resolve {outcome.deferral['id']} "
                f"allow|deny` (until {outcome.deferral['expires_at']}).",
            )
        resolved = await wait_for(session.mediator.deferrals, str(outcome.deferral["id"]))
        # The counters and the documents as they are now, not as they were before the wait.
        final = session.mediator.deferral_resolved(
            outcome,
            resolved,
            context=session.context,
            policies=session.policies_in_force(),
            counted=key in session.counted,
            key=key,
        )
        session.outcomes[key] = final
        decision = _decision_of(final)
        self.audit.write(
            "permission",
            session=session.session_id,
            tool_call_id=session.harness_id(key),
            call=key,
            kind=final.original.kind,
            **{"class": final.original.action_class},
            title=final.original.title,
            decision=decision.verdict,
            chosen="resolved",
            by="shield" if (final.receipt or {}).get("resolution", {}).get("method") in _OWN_METHODS else "person",
            sentence=final.sentence,
            cedar=_cedar_of(final.original, session.context),
        )
        if decision.verdict == "deny":
            session.refused.setdefault(key, decision)
            session.taken().history.refused(key, datetime.now(timezone.utc))
        return decision

    def count(self, session: SessionState, action: Action, decision: Decision, key: str | None) -> None:
        if key is not None:
            if key in session.counted:
                return
            session.counted.add(key)
        session.taken().state.count(action, decision)

    async def tell(self, session_id: str, sentence: str) -> None:
        """Say a sentence to the client, as the agent's own message."""
        await self.client.session_update(
            session_id=session_id, update=update_agent_message_text(f"[Shield] {sentence}")
        )

    async def fail_turn(self, session: SessionState, sentence: str) -> None:
        session.failed = sentence
        self.audit.write("refusal", session=session.session_id, sentence=sentence, by="shield")
        with contextlib.suppress(Exception):
            await self.channel.cancel(session.session_id)
        with contextlib.suppress(Exception):
            await self.tell(session.session_id, sentence)

    async def ask_person(
        self,
        session: SessionState,
        action: Action,
        decision: Decision,
        tool_call: ToolCallUpdate,
        options: Sequence[PermissionOption],
        *,
        key: str,
        **meta: Any,
    ) -> RequestPermissionResponse:
        """Put a decision that asks to the person, and hold their answer to the limits.

        A yes never lifts a hard limit: it is read again once the answer came,
        since other calls may have run meanwhile, and the answer returned is
        then a refusal (:meth:`held_back` says why). The caller counts a
        call that goes on before it awaits anything.
        """
        outcome = session.outcomes.get(key)
        waiting = outcome if outcome is not None and outcome.decision == STEP_UP else None
        timed_out = False
        try:
            # A step-up nobody answers in the policy's time is a deny (AARM R4).
            answer = await asyncio.wait_for(
                self.client.request_permission(
                    options=list(options), session_id=session.session_id, tool_call=tool_call, **meta
                ),
                timeout=waiting.timeout_seconds if waiting is not None else None,
            )
        except asyncio.TimeoutError:
            timed_out = True
            answer = RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
        chosen = answer.outcome
        option_id = getattr(chosen, "option_id", None)
        option = next((o for o in options if o.option_id == option_id), None)
        chosen_kind = "timeout" if timed_out else option.kind if option else "cancelled"
        granted = chosen_kind in ("allow_once", "allow_always")
        refused, current = session.refused.get(key), session.outcomes.get(key)
        asked_anew = False
        if refused is not None:
            # The same call was asked twice at once, and refused meanwhile: the refusal holds.
            if granted:
                granted, decision, answer = False, refused, _refusing(options)
        elif current is not outcome:
            # Decided again while the question waited, as what it does was said: a yes was to what was asked then.
            if granted and (current is None or not current.goes_on):
                granted, answer = False, _refusing(options)
                decision = _decision_of(current) if current is not None else decision
                asked_anew = decision.verdict == "ask"
        elif waiting is not None and session.mediator is not None:
            session.outcomes[key] = session.mediator.step_up_resolved(
                waiting,
                None if timed_out else granted,
                by="person",
                context=session.context,
                policies=session.policies_in_force(),
                counted=key in session.counted,
                key=key,
            )
            if granted and session.outcomes[key].goes_on:
                session.state.said_yes(waiting.soft_limits)
            elif granted:
                # A hard limit was reached, or a document refuses it, since it was asked (or its receipt failed).
                granted, answer = False, _refusing(options)
                decision = _decision_of(session.outcomes[key])
        if not granted and not asked_anew:
            if refused is None:
                session.refused[key] = _refused_as(session.outcomes.get(key), decision)
            session.taken().history.refused(key, datetime.now(timezone.utc))
        if granted and chosen_kind == "allow_always":
            always = _always_rule(action)
            if always not in session.session_rules:
                session.session_rules.append(always)
        self.audit.write(
            "permission",
            session=session.session_id,
            tool_call_id=tool_call.tool_call_id,
            call=key,
            kind=action.kind,
            **{"class": action.action_class},
            title=action.title,
            path=action.path,
            command=action.command,
            url=action.url,
            decision="allow" if granted else "deny",
            chosen=chosen_kind,
            by="person",
            sentence=decision.sentence,
            rule=decision.rule,
            scope=decision.scope,
            cedar=_cedar_of(action, session.context),
        )
        return answer

    @staticmethod
    def held_back(session: SessionState, key: str) -> Decision | None:
        """Why a call a person said yes to does not go on, or ``None``: what was reached, or refused, meanwhile."""
        outcome = session.outcomes.get(key)
        if outcome is None or outcome.parent is None or outcome.decision != DENY:
            return None
        said = (outcome.receipt or {}).get("resolution", {})
        return _decision_of(outcome) if said.get("method") in ("limit", "policy") else None


def _refusing(options: Sequence[PermissionOption]) -> RequestPermissionResponse:
    """The answer that refuses: the option that does, or none chosen."""
    option = _select(options, "reject_once", "reject_always")
    if option is None:
        return RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
    return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=option.option_id))


def _refused_as(outcome: Outcome | None, asked: Decision) -> Decision:
    """The refusal a call keeps: its outcome's own, or the question's, answered no."""
    if outcome is not None and outcome.decision == DENY:
        return _decision_of(outcome)
    return asked.model_copy(update={"verdict": "deny", "sentence": f"{asked.sentence}; it was refused"})


#: How a resolution the Shield gave itself was come to: no answer in time, or a hard limit or a document over a yes.
_OWN_METHODS = ("timeout", "limit", "policy")


def _own_of(loaded: Sequence[LoadedPolicy]) -> Policy | None:
    """The person's own document, or ``None``."""
    return next((item.policy for item in loaded if item.own), None)


def _cedar_of(action: Action, context: Any) -> dict[str, str] | None:
    """The Cedar call a decided action is, for its audit row: principal, action and resource (never its input).

    What a Dogwood trace of the audit needs (``agent-shield dogwood trace``);
    ``None`` for an action the dogwood sets do not decide (no class).
    """
    if action.action_class is None:
        return None
    try:
        call = call_from_request(request_for(action, context))
    except ValueError:
        return None
    return {"principal": call.principal, "action": call.action, "resource": call.resource}


def _prompt_texts(prompt: Sequence[Any]) -> list[str]:
    """The text blocks of a prompt, as the client sent them."""
    texts: list[str] = []
    for block in prompt:
        text = block.get("text") if isinstance(block, dict) else getattr(block, "text", None)
        if isinstance(text, str) and text.strip():
            texts.append(text.strip())
    return texts


def _decision_of(outcome: Outcome) -> Decision:
    """AARM's outcome in the policy engine's words: allow, ask (a step-up or a deferral), deny."""
    base = outcome.base
    if outcome.verdict == base.verdict and outcome.sentence == base.sentence:
        return base
    return base.model_copy(update={"verdict": outcome.verdict, "sentence": outcome.sentence})


def _always_rule(action: Action) -> Rule:
    if action.command:
        return Rule(
            name=f"always: {action.title}",
            decision="allow",
            commands=[f"^{re.escape(action.command)}$"],
            reason="allowed always by the person, for this session",
        )
    if action.path:
        return Rule(
            name=f"always: {action.title}",
            decision="allow",
            kinds=[action.kind] if action.kind in _KINDS else [],
            paths=[action.path],
            reason="allowed always by the person, for this session",
        )
    return Rule(
        name=f"always: {action.title}",
        decision="allow",
        kinds=[action.kind] if action.kind in _KINDS else [],
        reason="allowed always by the person, for this session",
    )


_KINDS = {"read", "edit", "delete", "move", "search", "execute", "think", "fetch", "switch_mode", "other"}


@dataclass
class _Refined:
    """A decided tool call as a later update completes it: what ``action_of_tool_call`` reads."""

    kind: str
    title: str | None
    input: Any
    locations: list[Any]


def _refined(decided: Action | None, event: ToolCallUpdated) -> _Refined | None:
    """The tool call to decide again, when the update brings what the decided one lacked, else ``None``."""
    if decided is None or decided.command or decided.path or decided.url:
        return None
    command = _raw(event.input, "command", "cmd")
    path = _raw(event.input, "path", "file_path", "filePath", "file")
    url = _raw(event.input, "url")
    if path is None and event.locations:
        path = getattr(event.locations[0], "path", None)
    if command is None and path is None and url is None:
        return None
    return _Refined(
        kind=event.kind or decided.kind,
        title=event.title or (command if command else decided.title),
        input=event.input,
        locations=list(event.locations),
    )


def _input_of(tool_call: Any) -> dict[str, Any] | None:
    raw_input = getattr(tool_call, "input", None)
    if raw_input is None:
        raw_input = getattr(tool_call, "raw_input", None)
    return dict(raw_input) if isinstance(raw_input, Mapping) else None


def _same_call(prior: Action | None, tool_call: Any, action: Action | None) -> bool:
    """Whether a message under a running call's id is about that call: it contradicts nothing it was decided on.

    Its kind, its tool, its path, command or URL and each argument it shares
    with the decided action must be the same; what it adds (the command a
    streamed call lacked) completes the call. A call nothing was decided for
    has nothing to agree with: the message is a new call.
    """
    if prior is None:
        return False
    kind = action.kind if action is not None else getattr(tool_call, "kind", None)
    if kind is not None and kind != prior.kind:
        return False
    if action is not None:
        if action.tool != prior.tool:
            return False
        for name in ("path", "command", "url"):
            given, decided = getattr(action, name), getattr(prior, name)
            if given is not None and decided is not None and given != decided:
                return False
    given_input = action.input if action is not None else _input_of(tool_call)
    if given_input and prior.input:
        return all(prior.input[key] == value for key, value in given_input.items() if key in prior.input)
    return True


def _adds_nothing(prior: Action, tool_call: Any, action: Action | None) -> bool:
    """Whether a permission request carries no argument its call was not decided with: only then its decision holds."""
    given = action.input if action is not None else _input_of(tool_call)
    if not given:
        return True
    known = prior.input or {}
    return all(key in known and known[key] == value for key, value in given.items())


def _diff_bytes(tool_call: Any) -> int | None:
    """The size of the new text a tool call's own ``diff`` content carries, or ``None``."""
    sizes = [
        len((getattr(item, "new_text", None) or "").encode("utf-8"))
        for item in (getattr(tool_call, "content", None) or [])
        if getattr(item, "type", None) == "diff"
    ]
    return sum(sizes) if sizes else None


class _InnerClient:
    """What the agent behind the Shield asks of its client: the Shield answers."""

    def __init__(self, proxy: ShieldProxy) -> None:
        self.proxy = proxy

    def on_connect(self, conn: Any) -> None:
        return None

    # -- notifications ---------------------------------------------------------------

    async def session_update(self, session_id: str, update: Any, **kwargs: Any) -> None:
        proxy = self.proxy
        session = proxy.sessions.get(session_id)
        if session is None:
            raise RequestError(REFUSED, f"session/update for a session {session_id!r} this Shield did not open")
        await self._session_update(session, update, **kwargs)

    async def _session_update(self, session: SessionState, update: Any, **kwargs: Any) -> None:
        proxy = self.proxy
        session_id = session.session_id
        try:
            event = normalize(session_id, update)
        except MalformedUpdate as exc:
            await proxy.fail_turn(session, str(exc))
            return
        if isinstance(event, PlanUpdated):
            proxy.audit.write(
                "plan",
                session=session_id,
                steps=len(event.steps),
                status={
                    status: sum(1 for step in event.steps if step.status == status)
                    for status in sorted({step.status for step in event.steps})
                },
                by="agent",
            )
        if isinstance(event, ToolCallSaid):
            try:
                action, problem = action_of_tool_call(event, session.workspace, tool_class=proxy.tool_class)
            except UnknownKind as exc:
                await proxy.fail_turn(session, str(exc))
                return
            if problem:
                await proxy.fail_turn(session, problem)
                return
            if action is not None:
                # A duplicate delivery of the running call is the same call; a reused id is a new one.
                call = session.call_for(event.tool_call_id, event, action)
                decided = await self._decide_said(session, action, event.tool_call_id, call.key, event.status)
                if decided is None:
                    await proxy.client.session_update(session_id=session_id, update=update, **kwargs)
                    return
        elif isinstance(event, ToolCallUpdated):
            streamed = session.calls.get(event.tool_call_id)
            refined = _refined(
                session.actions.get(event.tool_call_id) if streamed is not None and not streamed.ended else None,
                event,
            )
            if refined is not None and streamed is not None:
                # The harness streamed the call before its input was complete
                # (Claude Code's Bash: *Terminal*, then the command): decided
                # again with what the update brings, a row for it. A deny can
                # only end the turn — the harness runs its own tool.
                try:
                    action, problem = action_of_tool_call(refined, session.workspace, tool_class=proxy.tool_class)
                except UnknownKind as exc:
                    await proxy.fail_turn(session, str(exc))
                    return
                if problem is None and action is not None:
                    # Completed in a later turn than it was said in, it is a new call.
                    if streamed.turn != session.turn:
                        streamed = session.open_call(event.tool_call_id)
                    # A write is counted at its permission, where its size is
                    # known; what else the harness runs is counted here.
                    decided = await self._decide_said(
                        session,
                        action,
                        event.tool_call_id,
                        streamed.key,
                        event.status or "in_progress",
                        count=action.action_class != "write",
                    )
                    if decided is None:
                        await proxy.client.session_update(session_id=session_id, update=update, **kwargs)
                        return
            for display in event.displays:
                if display.display == "diff":
                    session.write_bytes[event.tool_call_id] = len((display.new_text or "").encode("utf-8"))
                    proxy.audit.write(
                        "tool_call",
                        session=session_id,
                        tool_call_id=event.tool_call_id,
                        call=streamed.key if streamed is not None else None,
                        status=event.status,
                        diff=diff_summary(display.path, display.new_text, display.old_text),
                        by="agent",
                    )
            ending = session.calls.get(event.tool_call_id)
            if (
                event.status in ("completed", "failed")
                and ending is not None
                and not ending.ended
                and event.tool_call_id in session.decisions
            ):
                # The call is over: a later message under its id is another call.
                ending.ended = True
                session.write_bytes.pop(event.tool_call_id, None)
                decision = session.decisions[event.tool_call_id]
                if decision.verdict != "deny":
                    proxy.ended(session, ending.key, ok=event.status == "completed", output=event.output)
                done = session.actions.get(event.tool_call_id)
                proxy.audit.write(
                    "tool_call",
                    session=session_id,
                    tool_call_id=event.tool_call_id,
                    call=ending.key,
                    status=event.status,
                    decision=decision.verdict,
                    title=done.title if done is not None else None,
                    command=done.command if done is not None else None,
                    path=done.path if done is not None else None,
                    by="agent",
                )
        await proxy.client.session_update(session_id=session_id, update=update, **kwargs)

    async def _decide_said(
        self,
        session: SessionState,
        action: Action,
        call_id: str,
        key: str,
        status: str | None,
        *,
        count: bool = True,
    ) -> Decision | None:
        """Decide a tool call the harness said (first, or again once its input is whole), a row for it.

        ``None`` when the decision is a deny: the turn is failed, and the caller
        forwards the update before returning.
        """
        proxy = self.proxy
        decision = proxy.decide(session, action, key=key)
        session.decisions[call_id] = decision
        session.actions[call_id] = action
        proxy.audit.write(
            "tool_call",
            session=session.session_id,
            tool_call_id=call_id,
            call=key,
            kind=action.kind,
            **{"class": action.action_class},
            title=action.title,
            path=action.path,
            command=action.command,
            url=action.url,
            status=status,
            decision=decision.verdict,
            sentence=decision.sentence,
            rule=decision.rule,
            scope=decision.scope,
            decided_by=decision.decided_by,
            authorizer=decision.authorizer,
            authorization=decision.authorization,
            model_version=decision.model_version,
            temporal=decision.temporal,
            cedar=_cedar_of(action, session.context),
            by="policy",
        )
        if decision.verdict == "deny":
            await proxy.fail_turn(session, decision.sentence)
            return None
        if count and (status == "in_progress" or decision.verdict == "allow"):
            proxy.count(session, action, decision, key)
        return decision

    # -- permissions -------------------------------------------------------------

    async def request_permission(
        self, options: list[PermissionOption], session_id: str, tool_call: ToolCallUpdate, **kwargs: Any
    ) -> RequestPermissionResponse:
        proxy = self.proxy
        session = proxy._session(session_id)
        try:
            action, problem = action_of_tool_call(tool_call, session.workspace, tool_class=proxy.tool_class)
        except UnknownKind as exc:
            raise RequestError(REFUSED, str(exc)) from None
        # The permission for the call running under this id in this turn, or a new call:
        # an id reused in a later turn, or for another tool or other arguments, is decided afresh.
        call_id = tool_call.tool_call_id
        call = session.call_for(call_id, tool_call, action)
        key = call.key
        prior = session.actions.get(call_id)
        refused = session.refused.get(key)
        # A call refused once it waited is refused when it is asked again.
        cached = refused or session.decisions.get(call_id)
        if cached is not None and (prior is None or not _adds_nothing(prior, tool_call, action)):
            cached = None
        if problem or action is None:
            if cached is None:
                raise RequestError(REFUSED, problem or f"{tool_call.title}: nothing to decide, so nothing to permit")
            decision = cached
            action = Action(kind="other", title=tool_call.title or "?", **{"class": "write"})
        elif cached is not None and action.path is None and action.command is None and action.url is None:
            # The notification carried the path or the command; the request does not, and adds no
            # argument the call was not decided with. Its decision holds.
            decision = cached
        else:
            if action.action_class == "write" and action.bytes is None:
                carried = _diff_bytes(tool_call)
                if carried is None:
                    carried = session.write_bytes.get(tool_call.tool_call_id)
                if carried is not None:
                    action = action.model_copy(update={"bytes": carried})
            decision = refused or proxy.decide(session, action, key=key)
            session.actions[call_id] = action
        session.decisions[call_id] = decision
        if decision.verdict == "allow":
            option = _select(options, "allow_once", "allow_always")
            if option is None:
                decision = decision.model_copy(
                    update={
                        "verdict": "ask",
                        "sentence": decision.sentence + "; the agent offers no plain allow, so the person is asked",
                    }
                )
            else:
                proxy.count(session, action, decision, key)
                proxy.audit.write(
                    "permission",
                    session=session_id,
                    tool_call_id=tool_call.tool_call_id,
                    call=key,
                    kind=action.kind,
                    **{"class": action.action_class},
                    title=action.title,
                    path=action.path,
                    command=action.command,
                    url=action.url,
                    decision="allow",
                    chosen=option.kind,
                    by="policy",
                    sentence=decision.sentence,
                    rule=decision.rule,
                    scope=decision.scope,
                    cedar=_cedar_of(action, session.context),
                )
                return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=option.option_id))
        if decision.verdict == "ask" and proxy.deferred(session, key):
            decision = await proxy.await_resolution(session, key)
            option = _select(options, "allow_once", "allow_always") if decision.verdict == "allow" else None
            if option is not None:
                proxy.count(session, action, decision, key)
                return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=option.option_id))
            if decision.verdict == "allow":
                decision = decision.model_copy(
                    update={"verdict": "deny", "sentence": decision.sentence + "; the agent offers no plain allow"}
                )
        if decision.verdict == "ask":
            answer = await proxy.ask_person(session, action, decision, tool_call, options, key=key, **kwargs)
            option_id = getattr(answer.outcome, "option_id", None)
            if any(o.option_id == option_id and o.kind in ("allow_once", "allow_always") for o in options):
                proxy.count(session, action, decision, key)
                return answer
            held_back = proxy.held_back(session, key)
            if held_back is not None:
                await proxy.fail_turn(session, held_back.sentence)
            return answer
        option = _select(options, "reject_once", "reject_always")
        proxy.audit.write(
            "permission",
            session=session_id,
            tool_call_id=tool_call.tool_call_id,
            call=key,
            kind=action.kind,
            **{"class": action.action_class},
            title=action.title,
            path=action.path,
            command=action.command,
            url=action.url,
            decision="deny",
            chosen=option.kind if option else "cancelled",
            by="policy",
            sentence=decision.sentence,
            rule=decision.rule,
            scope=decision.scope,
            cedar=_cedar_of(action, session.context),
        )
        if decision.decided_by == "limit":
            # A hard limit ends the turn, as on the tool call's own notification.
            await proxy.fail_turn(session, decision.sentence)
        else:
            await proxy.tell(session_id, decision.sentence)
        if option is None:
            return RequestPermissionResponse(outcome=DeniedOutcome(outcome="cancelled"))
        return RequestPermissionResponse(outcome=AllowedOutcome(outcome="selected", option_id=option.option_id))

    async def decide_mode(self, session: SessionState, action: Action) -> None:
        """Decide a switch to a mode that stops asking; refused unless a rule naming it, or the person, allows it."""
        proxy = self.proxy
        call_id = session.next_shield_call_id()
        decision = proxy.decide(session, action, key=call_id)
        if decision.verdict == "ask" and proxy.deferred(session, call_id):
            decision = await proxy.await_resolution(session, call_id)
        if decision.verdict == "ask":
            tool_call = ToolCallUpdate(
                tool_call_id=call_id,
                title=action.title,
                kind="switch_mode",
                status="pending",
                raw_input=dict(action.input or {}),
                content=[tool_content(text_block(decision.sentence))],
            )
            answer = await proxy.ask_person(session, action, decision, tool_call, SHIELD_OPTIONS, key=call_id)
            if getattr(answer.outcome, "option_id", None) != "allow":
                held_back = proxy.held_back(session, call_id)
                raise RequestError(
                    REFUSED, held_back.sentence if held_back else f"{action.title}: the person did not allow it"
                )
            return
        proxy.audit.write(
            "session",
            session=session.session_id,
            what="set_mode",
            title=action.title,
            decision=decision.verdict,
            sentence=decision.sentence,
            rule=decision.rule,
            scope=decision.scope,
            by="policy",
        )
        if decision.verdict == "deny":
            await proxy.tell(session.session_id, decision.sentence)
            raise RequestError(REFUSED, decision.sentence)

    # -- the Shield's own actions --------------------------------------------------

    async def _decide_own(
        self,
        session: SessionState,
        action: Action,
        *,
        locations: list[ToolCallLocation] | None = None,
    ) -> tuple[Decision, str]:
        """Decide an action the Shield answers itself; a row the client sees; a refusal raised.

        A path outside the workspace is refused before any rule: the Shield
        answers files only inside it; the policy's *outside* rules are
        for what an agent reaches by itself.
        """
        proxy = self.proxy
        if action.inside is False:
            decision = Decision(
                verdict="deny",
                decided_by="rule",
                scope=None,
                rule="workspace",
                sentence=(
                    f"{action.title}: leave it to me — {action.path} is outside the workspace "
                    f"{session.workspace.root}, and the Shield answers files only inside it"
                ),
            )
            call_id = session.next_shield_call_id()
        else:
            call_id = session.next_shield_call_id()
            decision = proxy.decide(session, action, key=call_id)
            if decision.verdict == "allow":
                # Counted before anything is awaited, so that another action decided meanwhile reads it.
                proxy.count(session, action, decision, call_id)
        row_kind = {"fs_read": "read", "fs_write": "edit", "terminal": "execute"}[action.kind]
        event = {"fs_read": "fs_read", "fs_write": "fs_write", "terminal": "terminal"}[action.kind]
        await proxy.client.session_update(
            session_id=session.session_id,
            update=start_tool_call(
                call_id,
                f"{action.title} — {decision.word}",
                kind=row_kind,
                status="pending" if decision.verdict == "ask" else "in_progress",
                locations=locations,
                raw_input={"path": action.path, "command": action.command},
            ),
        )
        if decision.verdict == "ask" and proxy.deferred(session, call_id):
            decision = await proxy.await_resolution(session, call_id)
            if decision.verdict == "allow":
                proxy.count(session, action, decision, call_id)
        if decision.verdict == "ask":
            tool_call = ToolCallUpdate(
                tool_call_id=call_id,
                title=action.title,
                kind=row_kind,
                status="pending",
                raw_input={"path": action.path, "command": action.command},
                content=[tool_content(text_block(decision.sentence))],
            )
            answer = await proxy.ask_person(session, action, decision, tool_call, SHIELD_OPTIONS, key=call_id)
            if getattr(answer.outcome, "option_id", None) != "allow":
                await proxy.client.session_update(
                    session_id=session.session_id, update=update_tool_call(call_id, status="failed")
                )
                held_back = proxy.held_back(session, call_id)
                if held_back is not None:
                    await proxy.tell(session.session_id, held_back.sentence)
                    raise RequestError(REFUSED, held_back.sentence)
                raise RequestError(REFUSED, f"{action.title}: the person did not allow it")
            proxy.count(session, action, decision, call_id)
            return decision, call_id
        proxy.audit.write(
            event,
            session=session.session_id,
            tool_call_id=call_id,
            kind=action.kind,
            **{"class": action.action_class},
            title=action.title,
            path=action.path,
            command=action.command,
            decision=decision.verdict,
            sentence=decision.sentence,
            rule=decision.rule,
            scope=decision.scope,
            decided_by=decision.decided_by,
            temporal=decision.temporal,
            cedar=_cedar_of(action, session.context) if action.inside is not False else None,
            by="policy",
        )
        if decision.verdict == "deny":
            await proxy.client.session_update(
                session_id=session.session_id, update=update_tool_call(call_id, status="failed")
            )
            await proxy.tell(session.session_id, decision.sentence)
            raise RequestError(REFUSED, decision.sentence)
        return decision, call_id

    async def read_text_file(
        self, path: str, session_id: str, limit: int | None = None, line: int | None = None, **kwargs: Any
    ):
        session = self.proxy._session(session_id)
        placed = session.workspace.place(path)
        action = Action(
            kind="fs_read", title=f"Read {placed.shown}", path=placed.shown, inside=placed.inside, **{"class": "read"}
        )
        _, call_id = await self._decide_own(session, action, locations=[ToolCallLocation(path=path)])
        try:
            content = session.workspace.read_text(path, line=line, limit=limit)
        except (OutsideWorkspace, OSError) as exc:
            self.proxy.ended(session, call_id, ok=False)
            await self.proxy.client.session_update(
                session_id=session_id, update=update_tool_call(call_id, status="failed")
            )
            raise RequestError(REFUSED, f"{action.title}: {exc}") from None
        self.proxy.audit.write(
            "fs_read",
            session=session_id,
            tool_call_id=call_id,
            path=placed.shown,
            bytes=len(content.encode("utf-8")),
            what="read",
            by="shield",
        )
        self.proxy.ended(session, call_id, ok=True)
        await self.proxy.client.session_update(
            session_id=session_id, update=update_tool_call(call_id, status="completed")
        )
        return ReadTextFileResponse(content=content)

    async def write_text_file(self, content: str, path: str, session_id: str, **kwargs: Any):
        session = self.proxy._session(session_id)
        placed = session.workspace.place(path)
        old_text: str | None = None
        if placed.inside and placed.resolved.is_file():
            with contextlib.suppress(OSError, UnicodeDecodeError):
                old_text = placed.resolved.read_text(encoding="utf-8")
        action = Action(
            kind="fs_write",
            title=f"Write {placed.shown}",
            path=placed.shown,
            inside=placed.inside,
            bytes=len(content.encode("utf-8")),
            **{"class": "write"},
        )
        _, call_id = await self._decide_own(session, action, locations=[ToolCallLocation(path=path)])
        try:
            session.workspace.write_text(path, content)
        except (OutsideWorkspace, OSError) as exc:
            self.proxy.ended(session, call_id, ok=False)
            await self.proxy.client.session_update(
                session_id=session_id, update=update_tool_call(call_id, status="failed")
            )
            raise RequestError(REFUSED, f"{action.title}: {exc}") from None
        self.proxy.audit.write(
            "fs_write",
            session=session_id,
            tool_call_id=call_id,
            diff=diff_summary(placed.shown, content, old_text),
            by="shield",
        )
        self.proxy.ended(session, call_id, ok=True)
        await self.proxy.client.session_update(
            session_id=session_id,
            update=update_tool_call(call_id, status="completed", content=[tool_diff_content(path, content, old_text)]),
        )
        return WriteTextFileResponse()

    async def create_terminal(
        self,
        command: str,
        session_id: str,
        args: list[str] | None = None,
        cwd: str | None = None,
        env: list | None = None,
        output_byte_limit: int | None = None,
        **kwargs: Any,
    ):
        session = self.proxy._session(session_id)
        if session.terminals is None:  # pragma: no cover - opened with the session
            raise RequestError(REFUSED, f"session {session_id!r} has no terminals")
        shown = " ".join([command, *(args or [])])
        action = Action(kind="terminal", title=f"Run `{shown}`", command=shown, **{"class": command_class(shown)})
        _, call_id = await self._decide_own(session, action)
        try:
            run = await session.terminals.create(
                command, args, cwd, {item.name: item.value for item in env or []}, output_byte_limit
            )
        except (OutsideWorkspace, OSError) as exc:
            self.proxy.ended(session, call_id, ok=False)
            await self.proxy.client.session_update(
                session_id=session_id, update=update_tool_call(call_id, status="failed")
            )
            raise RequestError(REFUSED, f"{action.title}: {exc}") from None
        self.proxy.ended(session, call_id, ok=True, output={"terminal_id": run.terminal_id})
        self.proxy.audit.write(
            "terminal",
            session=session_id,
            terminal_id=run.terminal_id,
            tool_call_id=call_id,
            what="create",
            command=shown,
            cwd=str(run.cwd),
            by="shield",
        )
        await self.proxy.client.session_update(
            session_id=session_id,
            update=update_tool_call(call_id, status="in_progress", content=[tool_terminal_ref(run.terminal_id)]),
        )
        # The terminal is the Shield's, so the client cannot ask it for its output:
        # the output is pushed on the Shield's row as it arrives, and at the end.
        _PUSHES[run.terminal_id] = asyncio.create_task(
            self._push_output(session_id, call_id, run), name=f"agent-shield.push.{run.terminal_id}"
        )
        return CreateTerminalResponse(terminal_id=run.terminal_id)

    async def _push_output(self, session_id: str, call_id: str, run: Any) -> None:
        """Push a running terminal's output on the Shield's row while it grows, then
        once more when the command has ended: `tool_call_update`
        content replaces what the client shows, so each push carries it whole (within
        the terminal's byte limit) with the terminal's reference."""

        async def push(status: str) -> None:
            output = run.output.decode("utf-8", "replace")
            await self.proxy.client.session_update(
                session_id=session_id,
                update=update_tool_call(
                    call_id,
                    status=status,
                    content=[tool_terminal_ref(run.terminal_id), tool_content(text_block(output))],
                    raw_output={"output": output, "exit": run.exit_code, "truncated": run.truncated},
                ),
            )

        try:
            sent = 0
            while not run.exited:
                if run.received != sent:
                    sent = run.received
                    await push("in_progress")
                if run.reader is None:  # pragma: no cover - every run has its reader
                    break
                await asyncio.wait({run.reader}, timeout=TERMINAL_PUSH_SECONDS)
            await push("completed")
        except Exception as exc:  # a client gone ends the pushes, never the terminal
            logger.info("The output of %s was no longer pushed: %s", run.terminal_id, exc)

    def _terminals(self, session_id: str) -> Terminals:
        session = self.proxy._session(session_id)
        if session.terminals is None:  # pragma: no cover - opened with the session
            raise RequestError(REFUSED, f"session {session_id!r} has no terminals")
        return session.terminals

    async def terminal_output(self, session_id: str, terminal_id: str, **kwargs: Any):
        try:
            run = self._terminals(session_id).get(terminal_id)
        except KeyError as exc:
            raise RequestError(REFUSED, str(exc)) from None
        exit_status = TerminalExitStatus(exit_code=run.exit_code, signal=run.signal) if run.exited else None
        return TerminalOutputResponse(
            output=run.output.decode("utf-8", "replace"), truncated=run.truncated, exit_status=exit_status
        )

    async def wait_for_terminal_exit(self, session_id: str, terminal_id: str, **kwargs: Any):
        try:
            run = await self._terminals(session_id).wait(terminal_id)
        except KeyError as exc:
            raise RequestError(REFUSED, str(exc)) from None
        await _pushed(terminal_id)
        self.proxy.audit.write(
            "terminal",
            session=session_id,
            terminal_id=terminal_id,
            what="exit",
            exit_code=run.exit_code,
            signal=run.signal,
            by="shield",
        )
        return WaitForTerminalExitResponse(exit_code=run.exit_code, signal=run.signal)

    async def kill_terminal(self, session_id: str, terminal_id: str, **kwargs: Any):
        try:
            await self._terminals(session_id).kill(terminal_id)
        except KeyError as exc:
            raise RequestError(REFUSED, str(exc)) from None
        self.proxy.audit.write("terminal", session=session_id, terminal_id=terminal_id, what="kill", by="shield")
        return KillTerminalCommandResponse()

    async def release_terminal(self, session_id: str, terminal_id: str, **kwargs: Any):
        session = self.proxy._session(session_id)
        try:
            run = await self._terminals(session_id).release(terminal_id)
        except KeyError as exc:
            raise RequestError(REFUSED, str(exc)) from None
        await _pushed(terminal_id)
        session.state.terminal_released()
        self.proxy.audit.write(
            "terminal",
            session=session_id,
            terminal_id=terminal_id,
            what="release",
            exit_code=run.exit_code,
            signal=run.signal,
            by="shield",
        )
        return ReleaseTerminalResponse()

    # -- questions and extensions --------------------------------------------------------

    async def elicitation(self, session_id: str, params: dict[str, Any]) -> Any:
        self.proxy._session(session_id)
        self.proxy.audit.write("turn", session=session_id, what="question", by="agent")
        # The SDK's agent-side connection routes no elicitation; its connection does.
        return await self.proxy.client._conn.send_request("elicitation/create", params)

    async def ext_method(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return await self.proxy.client.ext_method(method, params)

    async def ext_notification(self, method: str, params: dict[str, Any]) -> None:
        await self.proxy.client.ext_notification(method, params)


@asynccontextmanager
async def proxy_running(proxy: ShieldProxy) -> AsyncIterator[ShieldProxy]:
    try:
        yield proxy
    finally:
        await proxy.stop_agent()


async def serve_stdio(proxy: ShieldProxy) -> None:
    """Run the proxy as an ACP agent on this process's stdio until the client goes away."""
    async with proxy_running(proxy):
        await run_agent(proxy)


def stderr_passthrough(line: str) -> None:
    sys.stderr.write(line)
    sys.stderr.flush()


__all__ = [
    "REFUSED",
    "SHIELD_OPTIONS",
    "ProxyRefused",
    "SessionState",
    "ShieldProxy",
    "action_of_tool_call",
    "lend_mcp_servers",
    "proxy_running",
    "serve_stdio",
    "stderr_passthrough",
]
