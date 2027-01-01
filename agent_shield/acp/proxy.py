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
import shlex
import sys
from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from glob import escape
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
from agent_shield.aarm.mediator import TooManyPaths, labels_on, paths_told_apart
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
    hard_limit_reached,
    hook_for,
    pap_tool_class,
    request_for,
    servers_lent,
    strictest,
)
from agent_shield.policy.reading import reads_only
from agent_shield.tracing import turn_ended, turn_span, with_traceparent

from .channel import SHIELD_CLIENT_CAPABILITIES, SHIELD_CLIENT_INFO, ACPChannel, StdioACPChannel, WebSocketACPChannel
from .credential import CredentialRefused, fingerprint, lent_with, take_credential
from .events import PlanUpdated, ToolCallSaid, ToolCallUpdated
from .normalize import MalformedUpdate, normalize
from .workspace import OutsideWorkspace, Placed, Terminals, Workspace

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


#: The calls a session holds the decisions of: past it the oldest is let go, and said again it is decided afresh.
CALLS_HELD = 1024

#: The paths one call may name, and those kept of it once it ended.
PATHS_NAMED, PATHS_KEPT = 4096, 64

#: The statuses of a call the harness runs, or ran.
_RUNS = ("in_progress", "completed")

#: The environment variables that change what a command runs, or what it does: a
#: command given one is not one that only reads, and the person sees its value.
_CHANGES_WHAT_RUNS = re.compile(
    r"PATH|CDPATH|IFS|ENV|HOME|SHELL|ZDOTDIR|SHELLOPTS|BASH\w*|PROMPT_COMMAND|PS4|(?:LD|DYLD)_\w+|GCONV_PATH"
    r"|PYTHON\w*|PIP_\w+|UV_\w+|NODE_\w+|(?i:npm_config_)\w+|PERL\w*|RUBY\w*|GEM_\w+|LUA_\w+|CLASSPATH"
    r"|_?JAVA_\w*|JDK_JAVA_OPTIONS|MAVEN_OPTS|GRADLE_OPTS|RUSTC\w*|CARGO_\w+|GOFLAGS|MAKEFLAGS|CC|CXX|LD"
    r"|GIT_\w+|SSH_ASKPASS|SUDO_ASKPASS|EDITOR|VISUAL|PAGER|MANPAGER|BROWSER|LESS\w*|RIPGREP_CONFIG_PATH"
    r"|XDG_CONFIG_\w+"
)
#: Those among them whose value is never shown: their name says it is a secret.
_SECRET_NAMED = re.compile(r"(?i)token|password|passwd|secret|credential|_key$|_auth$")


class ProxyRefused(RuntimeError):
    """What stops the proxy before the agent runs, said in a sentence."""


class UnreadableCall(UnknownKind):
    """A tool call that says two things at once, or a command that is none: refused, with what it said."""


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
    #: The harness asked for it and was answered that it may run.
    permitted: bool = False
    #: The harness said that it runs, or ran, no answer being waited for.
    ran: bool = False
    #: The documents it was last decided by, or read again under once it ran.
    under: list[Policy] = field(default_factory=list)
    #: Every path its messages named, each with whether it is inside the workspace. It is decided on
    #: the one the documents are the strictest about, and labels the session by all of them.
    paths: dict[str, bool | None] = field(default_factory=dict)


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
    #: The calls counted in the limits, each with the bytes counted for it: what is known later is added once.
    counted: dict[str, int] = field(default_factory=dict)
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
    #: Kept by file: a harness may show the diffs of one call one after the other.
    write_bytes: dict[str, dict[str, int]] = field(default_factory=dict)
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
    #: Why a call somebody said yes to does not go on (:meth:`ShieldProxy.held_back`).
    held: dict[str, Decision] = field(default_factory=dict)
    #: The calls a person or a resolver is asked about now.
    asking: set[str] = field(default_factory=set)
    #: The harness says again what it did before (``session/load``): told to the client, decided and counted already.
    replaying: bool = False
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
        earlier = self.calls.pop(tool_call_id, None)
        if earlier is not None:
            self.forget(earlier.key)
        elif len(self.calls) >= CALLS_HELD:
            oldest = next(iter(self.calls))
            self.forget(self.calls.pop(oldest).key)
            self._let_go(oldest)
        self.call_seq += 1
        call = Call(key=f"{self.call_seq}:{tool_call_id}", turn=self.turn)
        self.calls[tool_call_id] = call
        self._let_go(tool_call_id)
        return call

    def _let_go(self, tool_call_id: str) -> None:
        for held in (self.decisions, self.actions, self.write_bytes):
            held.pop(tool_call_id, None)

    def forget(self, key: str) -> None:
        """Keep nothing more of a call that ended, or that another took the place of; its events stay in the history."""
        for held in (self.outcomes, self.refused, self.counted, self.held):
            held.pop(key, None)
        self.asking.discard(key)

    def harness_id(self, key: str) -> str:
        """The id the harness gave the call ``key`` is; a call of the Shield's own is named by its key."""
        return key.partition(":")[2] or key

    def paths_of(self, key: str | None) -> Mapping[str, bool | None]:
        """Every path the call ``key`` names, each with whether it is inside the workspace."""
        call = self.calls.get(self.harness_id(key)) if key is not None else None
        return call.paths if call is not None and call.key == key else {}

    def call_for(self, tool_call_id: str, tool_call: Any, action: Action | None) -> Call:
        """The call a notification or a permission request is about: the running one, when it is the same.

        The same call is the one running in this turn under the id, which the
        message contradicts in nothing (:func:`_same_call`): a duplicate
        delivery, the permission for a call the harness said, or an update
        completing its input. Anything else is a new call.
        """
        call = self.running(tool_call_id)
        if call is not None and _same_call(self.actions.get(tool_call_id), tool_call, action, call.paths):
            return call
        return self.open_call(tool_call_id)


def _raw(value: Any, *names: str) -> str | None:
    if isinstance(value, Mapping):
        for name in names:
            found = value.get(name)
            if isinstance(found, str) and found:
                return found
    return None


#: The names harnesses give a call's path, its command, and the tool it is of.
_PATHS = ("path", "file_path", "filePath", "file")
#: Those of several files at once; a list under a name of one is read the same.
_LISTS = (*_PATHS, "paths", "files", "file_paths")
#: The two ends of a move: each is a path of its own. The plain words are any tool's, so they are read of a move only.
_ENDS = ("old_path", "new_path", "oldPath", "newPath", "source_path", "destination_path", "target_path")
_ENDS_OF_A_MOVE = ("source", "destination", "target", "from", "to")
_COMMANDS = ("command", "cmd")
_TOOLS = ("name", "tool", "toolName", "tool_name")


def _raw_input(tool_call: Any) -> Any:
    raw_input = getattr(tool_call, "input", None)
    return raw_input if raw_input is not None else getattr(tool_call, "raw_input", None)


def _command_named(raw_input: Any) -> str | None:
    """The command line a call names, a list of words as the shell reads it; one it does not say plainly is refused."""
    if not isinstance(raw_input, Mapping):
        return None
    said: dict[str, str] = {}
    for name in _COMMANDS:
        value = raw_input.get(name)
        if not value:
            continue
        if isinstance(value, str):
            said[name] = value
        elif isinstance(value, (list, tuple)) and all(isinstance(word, str) for word in value):
            said[name] = shlex.join(value)
        else:
            raise UnreadableCall(f"the tool call's `{name}` is no command line, so it cannot be decided")
    if len(set(said.values())) > 1:
        shown = " and ".join(f"`{name}` ({value})" for name, value in said.items())
        raise UnreadableCall(f"the tool call names two commands, {shown}, so it cannot be decided")
    return next(iter(said.values()), None)


def _diffs(message: Any) -> list[Any]:
    """The ``diff`` contents of a tool call, as the harness sent it or as :func:`normalize` gives it."""
    content = getattr(message, "content", None) or getattr(message, "displays", None) or []
    return [item for item in content if "diff" in (getattr(item, "type", None), getattr(item, "display", None))]


def _paths_named(tool_call: Any, workspace: Workspace) -> dict[str, bool | None]:
    """Every path a call names, in its input, its locations and its diffs; an input that names two is refused."""
    raw_input = _raw_input(tool_call)
    said = {name: workspace.place(path) for name in _PATHS if (path := _raw(raw_input, name)) is not None}
    if len({placed.shown for placed in said.values()}) > 1:
        shown = " and ".join(f"`{name}` ({placed.given})" for name, placed in said.items())
        raise UnreadableCall(f"the tool call names two paths, {shown}, so it cannot be decided")
    found: dict[str, bool | None] = {placed.shown: placed.inside for placed in said.values()}
    others = [*(getattr(tool_call, "locations", None) or []), *_diffs(tool_call)]
    listed = [raw_input.get(name) for name in _LISTS] if isinstance(raw_input, Mapping) else []
    given = [path for paths in listed if isinstance(paths, (list, tuple)) for path in paths if isinstance(path, str)]
    ends = (*_ENDS, *(_ENDS_OF_A_MOVE if getattr(tool_call, "kind", None) == "move" else ()))
    given.extend(path for name in ends if (path := _raw(raw_input, name)) is not None)
    given = list(dict.fromkeys(path for path in [*given, *(other.path for other in others)] if path))
    if len(given) > PATHS_NAMED:
        raise UnreadableCall(f"the tool call names {len(given)} files, more than the {PATHS_NAMED} one call may")
    for path in given:
        placed = workspace.place(path)
        found.setdefault(placed.shown, placed.inside)
    return found


#: What a host says of a lent tool: the class of the tool as
#: the model names it and the resource the authorizer is asked about
#: (``connection:<company>``), or ``None`` for a tool of no company.
ToolClass = Callable[[str], "tuple[str, str | None] | None"]


def tool_name_of(tool_call: Any) -> str | None:
    """The tool a call names: its input's ``name``/``tool``, else the first word of its title."""
    return _raw(_raw_input(tool_call), *_TOOLS) or _titled(tool_call)


def _titled(tool_call: Any) -> str | None:
    """The first word of a call's title, a ``Tool:`` before it left out."""
    title = getattr(tool_call, "title", None)
    if isinstance(title, str) and title:
        words = title.split()
        head = words[1] if len(words) > 1 and words[0].lower() == "tool:" else words[0] if words else ""
        return head.strip("`'\"():") or None
    return None


def _strictest_class(classes: Sequence[str]) -> Any:
    """The class that asks the most; a command line that deletes is a delete, whatever its tool was called."""
    found = strictest(list(classes))
    return "delete" if found == "execute" and "delete" in classes else found


def _classes(classes: Iterable[str | None]) -> dict[str, Any]:
    """The fields of an action that does all of these: the strictest is the one it is called by."""
    every = sorted({each for each in classes if each is not None})
    own = _strictest_class(every)
    return {"action_class": own, "also": tuple(each for each in every if each != own)}


def _classes_of_kind(kind: str, command: str | None) -> list[str]:
    """What the harness's kind and the command say a call does: the kind alone for a command that only reads."""
    of_kind = class_of(kind)
    if not command:
        return [of_kind] if of_kind is not None else []
    if of_kind in (None, "execute"):
        return [command_class(command)]
    return [of_kind] if reads_only(command) else [of_kind, command_class(command)]


def action_of_tool_call(
    tool_call: Any,
    workspace: Workspace,
    *,
    tool_class: ToolClass | None = None,
    among: Callable[[Action, Mapping[str, bool | None]], Action] | None = None,
) -> tuple[Action | None, str | None]:
    """An ``Action`` from a tool call (a ``ToolCallSaid`` event or a ``ToolCallUpdate``), or none to decide.

    Its class is the strictest of what its tool, its command and its kind say,
    and the others are kept beside it (``Action.also``): an edit that runs a
    command is a write too.
    Every path it names is placed: a call that names one outside the workspace
    is of a path outside it, and ``among`` chooses which of several it is
    decided on. One that names two paths, or two commands, under two names of
    its input raises :class:`UnreadableCall`.

    A lent tool the host classes (``tool_class``), or one of the gateway's
    ``pap_*`` tools, takes its class from that table rather than from the ACP
    kind the harness reported, when its title names the tool and it runs no
    command — a confirmation at a company is a ``buy``
    whatever kind the harness called it — and names the company as the
    resource the authorizer is asked about. Such a tool is also the Cedar
    action the dogwood sets decide (``tool``); the call's input is their
    ``context.input``.
    """
    kind = getattr(tool_call, "kind", None)
    if kind is None:
        return None, "the tool call names no kind"
    raw_input = _raw_input(tool_call)
    command = _command_named(raw_input)
    titled, named = _titled(tool_call), _raw(raw_input, *_TOOLS)
    lent: list[tuple[str, str, str | None]] = []
    for name in dict.fromkeys(each for each in (titled, named) if each):
        classed = tool_class(name) if tool_class is not None else None
        if classed is not None:
            lent.append((classed[0], name, classed[1]))
        elif (of_pap := pap_tool_class(name)) is not None:
            lent.append((of_pap, name, None))
    classes = [each[0] for each in lent]
    # Said by the title, the tool is the one called; an argument that names one may be any tool's.
    by_title = any(
        titled is not None and (titled == name or titled.endswith((f"/{name}", f".{name}", f"_{name}")))
        for _, name, _ in lent
    )
    if not by_title or command is not None:
        classes.extend(_classes_of_kind(kind, command))
    else:
        class_of(kind)
    does = _classes(classes)
    action_class = does["action_class"]
    if action_class is None:
        return None, None
    tool: str | None = None
    resource: str | None = None
    if lent:
        _, tool, resource = next(each for each in lent if each[0] == strictest([one[0] for one in lent]))
    action = Action(
        kind=kind,
        title=getattr(tool_call, "title", None) or kind,
        command=command,
        url=_raw(raw_input, "url"),
        resource=resource,
        tool=tool,
        input=dict(raw_input) if isinstance(raw_input, Mapping) else None,
        **does,
    )
    if resource is not None and by_title:
        return action, None
    paths = _paths_named(tool_call, workspace)
    if earlier := getattr(tool_call, "earlier", None):
        new = {path: inside for path, inside in paths.items() if path not in earlier}
        # Of two as strict, a file read later is found by the same reading; any other is another thing done.
        paths = {**earlier, **new} if action_class == "read" else {**new, **earlier}
    if not paths:
        return action, None
    if len(paths) > 1 and among is not None:
        return among(action, paths), None
    path, inside = next((each for each in paths.items() if not each[1]), next(iter(paths.items())))
    return action.model_copy(update={"path": path, "inside": inside}), None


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
        """The session of that id: one open already goes on with what it counted, did, decided and was told."""
        known = self.sessions.get(session_id)
        if known is not None:
            if known.workspace.root != workspace.root:
                known.workspace, known.terminals = workspace, Terminals(workspace)
            return known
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
        known = self.sessions.get(session_id)
        if known is not None and known.terminals is not None and known.workspace.root != workspace.root:
            await known.terminals.release_all()
        session = self._open(session_id, workspace)
        session.lent_credential = fingerprint(credential) if credential is not None else None
        # A session open here has decided and counted what the harness now says again.
        session.replaying = known is not None
        try:
            answer = await self.channel.load_session(session_id, workspace.root, lent)
            if known is not None:
                await self.channel.drain(session_id)
        finally:
            session.replaying = False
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
        """Decide an action; the decision is the session's history's request (or error) for ``key``.

        A call decided before keeps its decision while it still stands
        (:meth:`stopped`). Decided again, it is not held to what it counted
        and did itself.
        """
        if self.unavailable is not None:
            return Decision(verdict="deny", decided_by="default", sentence=self.unavailable)
        if key is not None and key in session.refused:
            return session.refused[key]
        context = session.context
        earlier = session.outcomes.get(key) if key is not None else None
        if earlier is None or key is None or session.mediator is None:
            outcome = self._on_every_path(session, key, self._outcome(session, action, context, key))
        else:
            same = action_digest(earlier.original) == action_digest(action)
            if same and earlier.goes_on and self.stopped(session, key, earlier) is not None:
                session.outcomes.pop(key)
                same = False
            if not same:
                context = _beside(context, session, key, earlier)
            with session.mediator.context.beside(None if same else earlier.id):
                outcome = self._on_every_path(session, key, self._outcome(session, action, context, key))
        decision = _decision_of(outcome)
        call = session.calls.get(session.harness_id(key)) if key is not None else None
        if call is not None and call.key == key:
            call.under = session.policies_in_force()
        if key is not None and action.action_class is not None:
            session.history.decided(
                key,
                call_from_request(request_for(action, context)),
                allowed=decision.verdict != "deny",
                at=context.now or datetime.now(timezone.utc),
            )
        return decision

    def _on_every_path(self, session: SessionState, key: str | None, outcome: Outcome) -> Outcome:
        """A call's outcome over every path it names: what each labels the session with, and what has to stand."""
        paths = tuple(session.paths_of(key).items())
        if key is None or outcome.action.path is None or len(paths) < 2 or paths == outcome.paths:
            return outcome
        outcome = replace(outcome, labels=outcome.labels | labels_on(outcome.action, paths), paths=paths)
        session.outcomes[key] = outcome
        if session.mediator is not None and (outcome.goes_on or key in session.counted):
            session.mediator.context.carry(outcome.labels, outcome.id)
        return outcome

    def stopped(
        self, session: SessionState, key: str, outcome: Outcome | None, *, running: bool = False
    ) -> Decision | None:
        """Why a call decided as ``outcome`` does not go on now, or ``None``: what was decided then still stands.

        Time passed since: a person answered, a resolver did, or the client was
        told. The policies may be held no more, the call may have been refused
        or decided again under its key, and the documents, the session's
        rules, what it did and what it used are read as they are now
        (``Mediator.still``). An outcome that waits for an answer, and is the
        call's still, is the caller's to resolve.
        """
        if self.unavailable is not None:
            return Decision(verdict="deny", decided_by="default", sentence=self.unavailable)
        if key in session.refused:
            return session.refused[key]
        current = session.outcomes.get(key)
        if current is None or session.mediator is None:
            return Decision(
                verdict="deny", decided_by="default", sentence="The call is no longer one the Shield holds: ask again"
            )
        if current.waits and current is outcome:
            return None
        if not current.goes_on:
            return _decision_of(current)
        return session.mediator.still(
            current,
            context=session.context,
            policies=session.policies_in_force(),
            counted=key in session.counted,
            key=key,
            running=running,
        )

    def released(self, session: SessionState, key: str, action: Action) -> None:
        """A call refused once it was allowed and counted: nothing is counted of it, unless it ran."""
        call = session.calls.get(session.harness_id(key))
        if call is None or call.key != key or not call.ran:
            _uncount(session, key, action)

    def strictest_of(self, session: SessionState, actions: Sequence[Action]) -> Action:
        """The one the documents answer the most strictly, of several things a call does; the first of equals."""
        if len(actions) == 1 or session.mediator is None:
            return actions[0]
        context, policies = session.context, session.policies_in_force()
        answers = [session.mediator.would(action, context, policies).answer for action in actions]
        return actions[max(range(len(actions)), key=lambda index: _ANSWERS.index(answers[index]))]

    def strictest_reading(self, session: SessionState, readings: Sequence[Action]) -> Action:
        """The same over the ways one terminal's line reads, the first being the line as it runs.

        Allowed as it runs by an *allow always* of this session, another
        reading of it is only looked at for a refusal.
        """
        if len(readings) > 1 and session.mediator is not None:
            context, policies = session.context, session.policies_in_force()
            as_run = session.mediator.would(readings[0], context, policies)
            if as_run.answer == "allow" and as_run.rule in {rule.name for rule in session.session_rules}:
                refused = (
                    each for each in readings[1:] if session.mediator.would(each, context, policies).answer == "deny"
                )
                return next(refused, readings[0])
        return self.strictest_of(session, readings)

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
        if outcome is not None and session.mediator is not None and (ok or output is not None):
            # What a call returned labels the session, a call that failed like any other:
            # a credential in it makes the session sensitive.
            session.mediator.completed(outcome, output)
        session.forget(key)

    def deferred(self, session: SessionState, key: str) -> bool:
        outcome = session.outcomes.get(key)
        return outcome is not None and outcome.decision == DEFER

    async def await_resolution(self, session: SessionState, key: str) -> Decision:
        """A deferred action waits for its resolver; nobody resolving it in time is a deny (AARM R4).

        What was decided, used and done meanwhile is read again once it is
        resolved (:meth:`stopped`); the caller counts it before it awaits
        anything.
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
        session.asking.add(key)
        try:
            resolved = await wait_for(session.mediator.deferrals, str(outcome.deferral["id"]))
        finally:
            session.asking.discard(key)
        asked_anew = False
        final, by_shield = outcome, True
        if session.outcomes.get(key) is outcome and key not in session.refused:
            # The counters and the documents as they are now, not as they were before the wait.
            final = session.mediator.deferral_resolved(
                outcome,
                resolved,
                context=session.context,
                policies=session.policies_in_force(),
                counted=key in session.counted,
                key=key,
                stopped=self.unavailable,
            )
            session.outcomes[key] = final
            decision = _decision_of(final)
            by_shield = (final.receipt or {}).get("resolution", {}).get("method") in _OWN_METHODS
        elif (stop := self.stopped(session, key, outcome)) is not None:
            # Decided again, or refused, while it waited: what was resolved is what it was then.
            asked_anew = stop.verdict == "ask"
            decision = stop.model_copy(update={"verdict": "deny"})
        elif (resolved.get("resolution") or {}).get("outcome") != "allow":
            decision = outcome.base.model_copy(
                update={"verdict": "deny", "sentence": f"{outcome.sentence}; its resolver refused it"}
            )
            by_shield = False
        else:
            final = session.outcomes[key]
            decision, by_shield = _decision_of(final), False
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
            by="shield" if by_shield else "person",
            sentence=decision.sentence,
            cedar=_cedar_of(final.original, session.context),
        )
        if decision.verdict == "deny" and not asked_anew and key in session.outcomes:
            session.refused.setdefault(key, decision)
            self.released(session, key, final.original)
            session.taken().history.refused(key, datetime.now(timezone.utc))
        return decision

    def count(self, session: SessionState, action: Action, decision: Decision, key: str | None) -> None:
        """Count a call that goes on, once; the bytes it is known to write only later are added then."""
        state = session.taken().state
        if key is not None:
            size = (action.bytes or 0) if action.does("write") else 0
            counted = session.counted.get(key)
            session.counted[key] = max(size, counted or 0)
            if counted is not None:
                state.bytes_written += max(0, size - counted)
                return
        state.count(action, decision)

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
        """Put a decision that asks to the person, and hold their answer to what is so once it came.

        A yes lifts no hard limit, no refusal of a document and no later
        decision of the call (:meth:`stopped`): the answer returned is then a
        refusal (:meth:`held_back` says why). The caller counts a call that
        goes on before it awaits anything. *Allow always* is not offered for a
        call no rule can name.
        """
        if _always_rule(action) is None and any(option.kind == "allow_once" for option in options):
            options = [option for option in options if option.kind != "allow_always"]
        outcome = session.outcomes.get(key)
        waiting = outcome if outcome is not None and outcome.decision == STEP_UP else None
        timed_out = False
        session.asking.add(key)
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
        finally:
            session.asking.discard(key)
        chosen = answer.outcome
        option_id = getattr(chosen, "option_id", None)
        option = next((o for o in options if o.option_id == option_id), None)
        chosen_kind = "timeout" if timed_out else option.kind if option else "cancelled"
        granted = chosen_kind in ("allow_once", "allow_always")
        current, refused = session.outcomes.get(key), session.refused.get(key)
        stop: Decision | None = None
        if waiting is not None and current is waiting and refused is None and session.mediator is not None:
            final = session.mediator.step_up_resolved(
                waiting,
                None if timed_out else granted,
                by="person",
                context=session.context,
                policies=session.policies_in_force(),
                counted=key in session.counted,
                key=key,
                stopped=self.unavailable,
            )
            session.outcomes[key] = final
            if granted and final.goes_on:
                session.state.said_yes(waiting.soft_limits)
            elif granted:
                # Something was reached, or refuses it, since it was asked (or its receipt failed).
                stop = _decision_of(final)
        elif granted:
            # Decided again, or refused, while the question waited: a yes was to what was asked then.
            stop = self.stopped(session, key, outcome)
            if (
                current is not None
                and current is outcome
                and current.goes_on
                and (stop is None or stop.verdict == "ask")
            ):
                # Allowed, and asked about all the same: their yes is to this very call, and is its answer from now on.
                stop = None
                session.outcomes[key] = replace(current, allowed_by=("step_up", "person"))
        # What is asked about now was not when they answered: it is asked anew, and no refusal is kept.
        asked_anew = stop is not None and stop.verdict == "ask"
        if stop is not None:
            granted, decision, answer = False, stop, _refusing(options)
            if refused is None and not asked_anew:
                session.held[key] = stop
        if not granted and not asked_anew and current is not None:
            if refused is None:
                session.refused[key] = _refused_as(session.outcomes.get(key), decision)
            self.released(session, key, action)
            session.taken().history.refused(key, datetime.now(timezone.utc))
        if granted and chosen_kind == "allow_always":
            always = _always_rule(action)
            if always is not None and always not in session.session_rules:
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
        return session.held.get(key)


#: What :meth:`Mediator.would` answers, from the least strict to the most.
_ANSWERS = ("allow", "step_up", "defer", "deny")


def _beside(context: Context, session: SessionState, key: str, outcome: Outcome) -> Context:
    """The context without what one call, decided before, counted and did: it is decided again."""
    size = session.counted.get(key)
    if size is not None:
        state, terminal = context.state, outcome.original.kind == "terminal"
        state = replace(
            state,
            tool_calls=max(0, state.tool_calls - 1),
            bytes_written=max(0, state.bytes_written - size),
            terminals_open=max(0, state.terminals_open - (1 if terminal else 0)),
        )
        context = replace(context, state=state)
    if context.history is not None and any(policy.dogwood is not None for policy in session.policies):
        context = replace(context, history=context.history.without(key))
    return context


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


def _uncount(session: SessionState, key: str, action: Action) -> None:
    """Take back what was counted for a call that does not run after all."""
    size = session.counted.pop(key, None)
    if size is None:
        return
    state = session.taken().state
    state.tool_calls = max(0, state.tool_calls - 1)
    state.bytes_written = max(0, state.bytes_written - size)
    if action.kind == "terminal":
        state.terminal_released()


def _terminal_actions(command: str, args: Sequence[str], env: Mapping[str, str]) -> list[Action]:
    """What a terminal runs, and the other ways its line reads: the documents' strictest answer to any decides it.

    The line is the one a shell would be given for these words, after the
    variables that change what runs. Beside it: the line without them, and the
    words joined as they are, which a rule on the line's start or end may
    have been written for.
    """
    line = shlex.join([command, *args]) if args else command
    changing = {name: value for name, value in env.items() if _CHANGES_WHAT_RUNS.fullmatch(name)}
    others = sorted(name for name in env if name not in changing)
    set_first = [
        f"{name}={'***' if _SECRET_NAMED.search(name) else shlex.quote(value)}" for name, value in changing.items()
    ]
    shown = " ".join([*set_first, line])
    title = f"Run `{shown}`"
    if others:
        more = f" and {len(others) - 12} more" if len(others) > 12 else ""
        title += f" with {', '.join(others[:12])}{more} set"
    readings = dict.fromkeys([shown, line, " ".join([command, *args])])
    return [
        Action(
            kind="terminal",
            title=title,
            command=reading,
            input={"command": shown, "env": sorted(env)} if env else None,
            **{"class": _strictest_class([command_class(shown), command_class(reading)])},
        )
        for reading in readings
    ]


def _always_rule(action: Action) -> Rule | None:
    """The rule of an *allow always*: that command or that path, for that class; ``None`` when it names neither."""
    if action.command:
        named: dict[str, Any] = {"commands": [f"^{re.escape(action.command)}$"]}
    elif action.path:
        named = {"paths": [escape(action.path)], "kinds": [action.kind] if action.kind in _KINDS else []}
    else:
        return None
    return Rule(
        name=f"always: {action.title}",
        decision="allow",
        classes=[action.action_class, *action.also] if action.action_class is not None else [],
        reason="allowed always by the person, for this session",
        **named,
    )


_KINDS = {"read", "edit", "delete", "move", "search", "execute", "think", "fetch", "switch_mode", "other"}


@dataclass
class _Said:
    """A tool call as its messages say it together: what :func:`action_of_tool_call` reads."""

    kind: str | None
    title: str | None
    input: Any
    locations: Sequence[Any] = ()
    #: Its contents; its diffs name files too.
    content: Sequence[Any] = ()
    #: The paths its earlier messages named.
    earlier: Mapping[str, bool | None] = field(default_factory=dict)


def _together(prior: Action | None, message: Any, earlier: Mapping[str, bool | None] | None = None) -> _Said:
    """A call as a later message completes it: what the message does not say is as it was decided."""
    given = _raw_input(message)
    title, kind = getattr(message, "title", None), getattr(message, "kind", None)
    locations = list(getattr(message, "locations", None) or [])
    if prior is None:
        return _Said(kind, title, given, locations, _diffs(message))
    if isinstance(given, Mapping):
        # The message's own name for the path or the command takes the place of the earlier one's.
        over = {name for names in (_PATHS, _COMMANDS) if any(given.get(each) for each in names) for name in names}
        given = {**{name: value for name, value in (prior.input or {}).items() if name not in over}, **given}
    else:
        given = prior.input
    if prior.path is not None:
        earlier = {prior.path: prior.inside, **(earlier or {})}
    if title is None:
        title = prior.title if prior.command else (_command_named(given) or prior.title)
    return _Said(kind or prior.kind, title, given, locations, _diffs(message), earlier or {})


def _names_something(message: Any) -> bool:
    given = _raw_input(message)
    named = (*_LISTS, *_ENDS, *_COMMANDS, *_TOOLS, "url")
    return bool(getattr(message, "locations", None) or _diffs(message)) or (
        isinstance(given, Mapping) and any(given.get(name) for name in named)
    )


def _input_of(tool_call: Any) -> dict[str, Any] | None:
    raw_input = _raw_input(tool_call)
    return dict(raw_input) if isinstance(raw_input, Mapping) else None


def _plain_command(command: str | None) -> str | None:
    """A command line as it is compared: the one a shell was given to run is that line (``bash -lc "ls"``)."""
    if command is None:
        return None
    if re.match(r"\S*sh\s+-l?c\s", command):
        with contextlib.suppress(ValueError):
            words = shlex.split(command)
            if len(words) == 3 and words[0].rpartition("/")[2] in ("sh", "bash", "zsh", "dash"):
                command = words[2]
    return command.strip()


def _arguments(action: Action) -> dict[str, Any]:
    """A call's arguments but those read on their own, however they are named; what a command is for is no argument."""
    apart = {*_COMMANDS, *(("description",) if action.command else ())}
    return {
        name: value
        for name, value in (action.input or {}).items()
        if name not in apart and not (name in (*_PATHS, "url") and isinstance(value, str))
    }


def _differs(prior: Action, action: Action) -> bool:
    """Whether a call says something else than what it was decided on: what it is, runs or is of, or an argument."""
    if _arguments(prior) != _arguments(action):
        return True
    return _plain_command(prior.command) != _plain_command(action.command) or any(
        getattr(prior, name) != getattr(action, name)
        for name in ("kind", "action_class", "also", "tool", "resource", "path", "inside", "url")
    )


def _found_by_reading(prior: Action, action: Action) -> bool:
    """Whether a call that reads only says where more: the files a search found, known once it ran."""
    return action.action_class == "read" and not _differs(
        prior, action.model_copy(update={"path": prior.path, "inside": prior.inside})
    )


def _same_call(prior: Action | None, tool_call: Any, action: Action | None, paths: Mapping[str, Any]) -> bool:
    """Whether a message under a running call's id is about that call: it contradicts nothing it was decided on.

    Its kind, its tool, its path (one of ``paths``, when it named several),
    command or URL and each argument it shares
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
        if action.path is not None and prior.path is not None and action.path not in (prior.path, *paths):
            return False
        for name in ("command", "url"):
            given, decided = getattr(action, name), getattr(prior, name)
            if given is not None and decided is not None and _plain_command(given) != _plain_command(decided):
                return False
    given_input = action.input if action is not None else _input_of(tool_call)
    if given_input and prior.input:
        plain = {*_COMMANDS, *_PATHS} if action is not None else set()
        return all(
            prior.input[key] == value for key, value in given_input.items() if key in prior.input and key not in plain
        )
    return True


def _written(session: SessionState, call_id: str, message: Any) -> int | None:
    """The size of the new text of every file a call showed a ``diff`` of so far, ``message`` included, or ``None``."""
    sizes: dict[str, int] = {}
    for item in _diffs(message):
        path = session.workspace.place(item.path).shown if item.path else ""
        sizes[path] = sizes.get(path, 0) + len((item.new_text or "").encode("utf-8"))
    known = session.write_bytes.get(call_id, {})
    if sizes:
        # The same file shown again is the same write: the larger of the two.
        known = session.write_bytes[call_id] = {
            **known,
            **{path: max(size, known.get(path, 0)) for path, size in sizes.items()},
        }
    return sum(known.values()) if known else None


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
        if session.replaying and isinstance(event, (ToolCallSaid, ToolCallUpdated)):
            await proxy.client.session_update(session_id=session_id, update=update, **kwargs)
            return
        if isinstance(event, ToolCallSaid):
            if not await self._said(session, event):
                await proxy.client.session_update(session_id=session_id, update=update, **kwargs)
                return
        elif isinstance(event, ToolCallUpdated):
            if not await self._updated(session, event):
                await proxy.client.session_update(session_id=session_id, update=update, **kwargs)
                return
            streamed = session.calls.get(event.tool_call_id)
            for display in event.displays:
                if display.display == "diff":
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
                if len(ending.paths) > PATHS_KEPT:
                    ending.paths = {}
                session.write_bytes.pop(event.tool_call_id, None)
                decision = session.decisions[event.tool_call_id]
                if decision.verdict != "deny":
                    proxy.ended(session, ending.key, ok=event.status == "completed", output=event.output)
                session.forget(ending.key)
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

    def _action_of(self, session: SessionState, tool_call: Any) -> tuple[Action | None, str | None]:
        """What a tool call does, decided on the path the documents are the strictest about when it names several."""
        return action_of_tool_call(
            tool_call,
            session.workspace,
            tool_class=self.proxy.tool_class,
            among=lambda action, paths: self._on_strictest_path(session, action, paths),
        )

    def _on_strictest_path(self, session: SessionState, action: Action, paths: Mapping[str, bool | None]) -> Action:
        try:
            on = paths_told_apart(action, paths.items(), session.policies_in_force())
        except TooManyPaths as error:
            raise UnreadableCall(f"{action.title}: leave it to me — {error}") from None
        return self.proxy.strictest_of(session, on)

    def _completed_by(self, session: SessionState, call: Call | None, prior: Action, message: Any) -> Action:
        """A decided call with what a later message about it adds; ``prior`` itself when it says nothing else."""
        action, problem = self._action_of(session, _together(prior, message, call.paths if call is not None else None))
        if problem or action is None:
            return prior
        update: dict[str, Any] = {"bytes": prior.bytes}
        if action.tool is None and prior.tool is not None:
            update.update(tool=prior.tool, resource=prior.resource)
        # What it was decided as is not taken back by a message that says less.
        classes = [prior.action_class, *prior.also, action.action_class, *action.also]
        if action.action_class == "delete" and not action.also and class_of(action.kind) in (None, "execute"):
            # A command that deletes, said as any command before it was known.
            classes = [each for each in classes if each != "execute"]
        update.update(_classes(classes))
        action = action.model_copy(update=update)
        return action if _differs(prior, action) else prior

    def _noted(self, session: SessionState, call: Call, message: Any) -> None:
        """Every path a message names is the call's from now on, and labels the session if the call went on already."""
        named = _paths_named(message, session.workspace)
        if named.keys() <= call.paths.keys():
            return
        if len(call.paths.keys() | named.keys()) > PATHS_NAMED:
            raise UnreadableCall(f"the tool call names more than the {PATHS_NAMED} files one call may")
        call.paths = {**call.paths, **named}
        outcome = session.outcomes.get(call.key)
        if outcome is not None:
            self.proxy._on_every_path(session, call.key, outcome)

    async def _said(self, session: SessionState, event: ToolCallSaid) -> bool:
        """Decide a tool call the harness said; ``False`` once the turn is failed."""
        try:
            action, problem = self._action_of(session, event)
            if action is None:
                if problem:
                    await self.proxy.fail_turn(session, problem)
                return not problem
            # A duplicate delivery of the running call is the same call; a reused id is a new one.
            call = session.call_for(event.tool_call_id, event, action)
            prior = session.actions.get(event.tool_call_id)
            if prior is not None:
                action = self._completed_by(session, call, prior, event)
            self._noted(session, call, event)
        except UnknownKind as exc:
            await self.proxy.fail_turn(session, str(exc))
            return False
        size = _written(session, event.tool_call_id, event)
        if size is not None and action.does("write"):
            action = action.model_copy(update={"bytes": size})
        return await self._decide_said(session, action, event.tool_call_id, call.key, event.status) is not None

    async def _updated(self, session: SessionState, event: ToolCallUpdated) -> bool:
        """Hold a call to what an update says of it; ``False`` once the turn is failed.

        A harness streams a call before its input is complete (Claude Code's
        Bash: *Terminal*, then the command), and may say of a call it was
        permitted something else than what was decided: what the update
        changes is decided, a row for it. A deny can only end the turn — the
        harness runs its own tool — and so does anything short of an allow for
        a call changed once it was permitted.
        """
        proxy, call_id = self.proxy, event.tool_call_id
        call, prior = session.calls.get(call_id), session.actions.get(call_id)
        try:
            action: Action | None
            if prior is not None:
                action = self._completed_by(session, call, prior, event)
                if action is prior:
                    action = None
                elif call is not None and call.ended:
                    # Over, and contradicted: another call under its id, of which only this is known.
                    action, _ = self._action_of(session, replace(_together(None, event), kind=event.kind or prior.kind))
            elif event.kind is not None or _names_something(event):
                # A call never said, or one of thinking that turns out to do something.
                action, _ = self._action_of(session, replace(_together(None, event), kind=event.kind or "other"))
            else:
                action = None
            if action is not None and (call is None or call.ended or call.turn != session.turn):
                # Gone on with in a later turn, it is of the files it was of.
                paths = call.paths if call is not None and not call.ended else {}
                call = session.open_call(call_id)
                call.paths = dict(paths)
            if call is not None and not call.ended:
                self._noted(session, call, event)
        except UnknownKind as exc:
            await proxy.fail_turn(session, str(exc))
            return False
        if call is None or call.ended:
            return True
        size = _written(session, call_id, event)
        if size is not None:
            of = action or session.actions.get(call_id)
            if of is not None and of.does("write") and of.bytes != size:
                resized = of.model_copy(update={"bytes": size})
                if action is None and call.permitted:
                    return await self._resized(session, call, resized, event.status)
                action = resized
        return await self._held_to(session, call, prior, action, event.status)

    async def _resized(self, session: SessionState, call: Call, action: Action, status: str | None) -> bool:
        """A write that was permitted, whose size is known only now: counted, and over a hard limit the turn ends."""
        proxy, key = self.proxy, call.key
        call_id, outcome = session.harness_id(key), session.outcomes.get(key)
        session.actions[call_id] = action
        if outcome is not None:
            session.outcomes[key] = replace(outcome, action=action, original=action)
        proxy.count(session, action, session.decisions[call_id], key)
        reached = hard_limit_reached(action, session.taken().state, session.policies_in_force(), counted=True)
        if reached is not None:
            await proxy.fail_turn(session, reached.sentence)
            return False
        return await self._held_to(session, call, action, None, status)

    async def _held_to(
        self, session: SessionState, call: Call, prior: Action | None, action: Action | None, status: str | None
    ) -> bool:
        """Decide what an update changed of a call (``action``), then count it if it runs."""
        proxy, call_id = self.proxy, session.harness_id(call.key)
        if action is not None:
            found = prior is not None and _found_by_reading(prior, action)
            permitted, call.permitted = call.permitted, call.permitted and found
            decided = await self._decide_said(session, action, call_id, call.key, status)
            if decided is None:
                return False
            if permitted and not found and decided.verdict != "allow":
                await proxy.fail_turn(session, f"{decided.sentence}. The agent was permitted something else")
                return False
        decision, done = session.decisions.get(call_id), session.actions.get(call_id)
        if decision is None or done is None:
            return True
        if status in _RUNS:
            refused = session.refused.get(call.key)
            if refused is None:
                refused = decision if decision.verdict == "deny" else self._refused_running(session, call, status)
            if refused is not None:
                # It is counted and labels the session like any other that ran.
                if session.failed is None:
                    await proxy.fail_turn(session, f"{refused.sentence}. The agent ran it all the same")
            if status == "completed" or call.key not in session.asking:
                call.ran = True
                self._runs(session, done, decision, call.key)
        if done.bytes is not None and call.key in session.counted:
            proxy.count(session, done, decision, call.key)
        return True

    def _refused_running(self, session: SessionState, call: Call, status: str) -> Decision | None:
        """Why a call that went on is refused, or asked about, now that the harness says it runs, or ``None``.

        Nobody is left to ask of a call that runs: either ends the turn. Read whole when it starts. Once it runs, only when the documents
        changed: what other calls did since is none of its doing.
        """
        proxy, documents = self.proxy, session.policies_in_force()
        outcome = session.outcomes.get(call.key)
        if proxy.unavailable is None:
            starts = status == "in_progress" and not call.ran
            if outcome is None or not outcome.goes_on or not (starts or documents != call.under):
                return None
        call.under = documents
        return proxy.stopped(session, call.key, outcome, running=True)

    def _runs(self, session: SessionState, action: Action, decision: Decision, key: str) -> None:
        """A call the harness runs: counted, and what it touches labels the session, asked about or not."""
        if key not in session.counted:
            if decision.verdict == "deny":
                # It ran all the same: a refusal is counted nothing, what runs is.
                decision = decision.model_copy(update={"verdict": "ask", "counted": True})
            self.proxy.count(session, action, decision, key)
        # Counted already, it may have become another thing since.
        outcome = session.outcomes.get(key)
        if outcome is not None and session.mediator is not None:
            session.mediator.context.carry(outcome.labels, outcome.id)

    async def _decide_said(
        self, session: SessionState, action: Action, call_id: str, key: str, status: str | None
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
        runs = status == "completed" or (status == "in_progress" and key not in session.asking)
        call = session.calls.get(call_id)
        if runs and call is not None and call.key == key:
            call.ran = True
        if decision.verdict == "allow":
            proxy.count(session, action, decision, key)
        elif runs:
            # Refused or asked about, it runs already: the session did it.
            self._runs(session, action, decision, key)
        if decision.verdict == "deny":
            await proxy.fail_turn(session, decision.sentence)
            return None
        return decision

    # -- permissions -------------------------------------------------------------

    async def request_permission(
        self, options: list[PermissionOption], session_id: str, tool_call: ToolCallUpdate, **kwargs: Any
    ) -> RequestPermissionResponse:
        proxy = self.proxy
        session = proxy._session(session_id)
        # The permission for the call running under this id in this turn, or a new call:
        # an id reused in a later turn, or for another tool or other arguments, is decided afresh.
        call_id = tool_call.tool_call_id
        try:
            prior = session.actions.get(call_id) if session.running(call_id) is not None else None
            asked = _together(None, tool_call)
            if asked.kind is None and prior is not None:
                # What is asked for names no kind: it is the running call's.
                asked.kind = prior.kind
            action, problem = self._action_of(session, asked)
            call = session.call_for(call_id, tool_call, action)
            prior = session.actions.get(call_id)
            if prior is not None:
                # What the request does not carry is as the call was decided; an argument it adds is decided.
                action = self._completed_by(session, call, prior, tool_call)
            elif action is None:
                raise RequestError(REFUSED, problem or f"{tool_call.title}: nothing to decide, so nothing to permit")
            self._noted(session, call, tool_call)
        except UnknownKind as exc:
            raise RequestError(REFUSED, str(exc)) from None
        key = call.key
        if action.does("write"):
            carried = _written(session, call_id, tool_call)
            if carried is not None and carried != action.bytes:
                action = action.model_copy(update={"bytes": carried})
        decision = proxy.decide(session, action, key=key)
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
                call.permitted = True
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
                call.permitted = True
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
                call.permitted = True
                return answer
            held_back = proxy.held_back(session, key)
            if held_back is not None:
                await proxy.fail_turn(session, held_back.sentence)
            return answer
        option = _select(options, "reject_once", "reject_always")
        proxy.released(session, key, action)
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
        call_id = session.next_shield_call_id()
        try:
            await self._decide_mode(session, action, call_id)
        finally:
            session.forget(call_id)

    async def _decide_mode(self, session: SessionState, action: Action, call_id: str) -> None:
        proxy = self.proxy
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
        call_id = session.next_shield_call_id()
        try:
            return await self._decided_own(session, action, call_id, locations), call_id
        except BaseException:
            session.forget(call_id)
            raise

    async def _decided_own(
        self, session: SessionState, action: Action, call_id: str, locations: list[ToolCallLocation] | None
    ) -> Decision:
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
        else:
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
        if decision.verdict == "allow":
            # The client was told meanwhile: what was decided before has to stand still.
            stop = proxy.stopped(session, call_id, session.outcomes.get(call_id))
            if stop is not None:
                decision = stop.model_copy(update={"verdict": "deny"})
                _uncount(session, call_id, action)
                session.taken().history.refused(call_id, datetime.now(timezone.utc))
        elif decision.verdict == "ask" and proxy.deferred(session, call_id):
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
            return decision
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
        return decision

    async def _moved(self, session: SessionState, action: Action, call_id: str, path: str, decided: Placed) -> None:
        """Refuse a file whose path leads elsewhere than where it was decided: a link was changed meanwhile."""
        now = session.workspace.place(path)
        if now.resolved == decided.resolved and now.inside:
            return
        sentence = f"{action.title}: leave it to me — {path} leads to {now.resolved} now, not to what was decided"
        self.proxy.audit.write(
            "refusal",
            session=session.session_id,
            tool_call_id=call_id,
            path=action.path,
            sentence=sentence,
            by="shield",
        )
        self.proxy.ended(session, call_id, ok=False)
        await self.proxy.client.session_update(
            session_id=session.session_id, update=update_tool_call(call_id, status="failed")
        )
        raise RequestError(REFUSED, sentence)

    async def read_text_file(
        self, path: str, session_id: str, limit: int | None = None, line: int | None = None, **kwargs: Any
    ):
        session = self.proxy._session(session_id)
        placed = session.workspace.place(path)
        action = Action(
            kind="fs_read", title=f"Read {placed.shown}", path=placed.shown, inside=placed.inside, **{"class": "read"}
        )
        _, call_id = await self._decide_own(session, action, locations=[ToolCallLocation(path=path)])
        await self._moved(session, action, call_id, path, placed)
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
        await self._moved(session, action, call_id, path, placed)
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
        given = {item.name: item.value for item in env or []}
        readings = _terminal_actions(command, args or [], given)
        shown = readings[0].command
        action = self.proxy.strictest_reading(session, readings)
        _, call_id = await self._decide_own(session, action)
        try:
            run = await session.terminals.create(command, args, cwd, given, output_byte_limit)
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
    "UnreadableCall",
    "action_of_tool_call",
    "lend_mcp_servers",
    "proxy_running",
    "serve_stdio",
    "stderr_passthrough",
]
