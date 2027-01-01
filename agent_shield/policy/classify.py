# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""ACP kinds to classes, and the commands the default policy asks about.

The classes: ``read``, ``search``, ``fetch`` → **read**; ``edit``, ``move`` →
**write**; ``delete`` → **delete**; ``execute`` → **execute** — unless the command line
runs a deleting family (``rm``, ``rmdir``, a destructive ``mv``, a truncating
``>``, ``git clean``, ``git reset --hard``, ``git checkout --``, ``find
-delete``: ``DELETING_COMMANDS``), which is **delete** (``command_class``); ``think`` and
``switch_mode`` → none (nothing to decide); ``other`` → **write**, because a
kind the agent could not name fails closed.

The command patterns are the one source the default policy's rules are built
from (``default.py``), so the classifier and the policy cannot drift.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from agent_shield.vocabulary import CLASS_STRICTNESS, ActionClass

#: ACP ``ToolKind`` → action class; ``None`` means nothing to decide.
KIND_CLASS: dict[str, ActionClass | None] = {
    "read": "read",
    "search": "read",
    "fetch": "read",
    "edit": "write",
    "move": "write",
    "delete": "delete",
    "execute": "execute",
    "think": None,
    "switch_mode": None,
    "other": "write",
}

#: The Shield's own kinds for what it answers itself.
SHIELD_KINDS: dict[str, ActionClass] = {
    "fs_read": "read",
    "fs_write": "write",
    "terminal": "execute",
}


#: The gateway's ``pap`` toolset: what each tool does to the
#: world, as agentspecs' table of the toolset says it — the strictest class
#: when a tool may do two things (a confirmation is a ``buy`` when a term moves
#: money, and the Shield cannot see the terms). A harness is lent these tools
#: and never speaks PAP itself; the gateway classes them the same.
PAP_TOOL_CLASSES: dict[str, ActionClass] = {
    "pap_company": "read",
    "pap_sign_in": "read",
    "pap_sign_in_status": "read",
    "pap_read": "read",
    "pap_mcp_tools": "read",
    "pap_ask": "send",
    "pap_handoff": "send",
    "pap_propose": "send",
    "pap_mcp_call": "write",
    "pap_confirm": "buy",
    "pap_disconnect": "write",
}


def strictest(classes: list[str] | tuple[str, ...]) -> ActionClass | None:
    """The class that asks the most, of several; ``None`` for none."""
    found = [cls for cls in CLASS_STRICTNESS if cls in classes]
    return found[-1] if found else None


def pap_tool_class(tool_name: str) -> ActionClass | None:
    """The class of a ``pap_*`` tool as the model names it, prefixed by its server or not."""
    for name, cls in PAP_TOOL_CLASSES.items():
        if tool_name == name or tool_name.endswith("_" + name):
            return cls
    return None


class UnknownKind(ValueError):
    """A tool kind the protocol does not name: the turn ends with this sentence."""


def class_of(kind: str) -> ActionClass | None:
    """The class of an ACP kind or a Shield kind, or ``None`` when nothing is to decide."""
    if kind in KIND_CLASS:
        return KIND_CLASS[kind]
    if kind in SHIELD_KINDS:
        return SHIELD_KINDS[kind]
    raise UnknownKind(f"'{kind}' is not a tool kind ACP names, so it cannot be classed")


#: The commands that ask first whatever the execute rule says,
#: each a name the sentence uses and a regular expression on the command line.
FLAGGED_COMMANDS: dict[str, str] = {
    "a command naming a credential": (
        r"(?i)(api[_-]?key|secret|token|password|passwd|credential|\.env\b|id_(rsa|ed25519)|"
        r"\.ssh/|\.aws/|\.netrc|\.datalayer/|datalayerrc)"
    ),
    "sudo": r"(?:^|[\s;&|(])(?:sudo|doas|su)\b",
    "a package install from the network": (
        r"\b(?:pip3?|pipx|uv|npm|pnpm|yarn|bun|apt(?:-get)?|brew|cargo|gem|conda|mamba|go)"
        r"(?:\s+pip)?\s+(?:install|add|i|get)\b"
    ),
    # From the last `git` before it, so that a long line is read once.
    "git push": r"\bgit\b(?:(?!\bgit\b)[^;&|])*\bpush\b",
}

_COMPILED = {name: re.compile(pattern) for name, pattern in FLAGGED_COMMANDS.items()}


def flagged(command: str) -> str | None:
    """The name of the first flag a command line raises, or ``None``."""
    for name, pattern in _COMPILED.items():
        if pattern.search(command):
            return name
    return None


#: The shell commands that delete, by family: a command line that runs one is
#: classed **delete**, not execute, so an application's rule on deleting holds
#: it. Each is the name the sentence uses. ``mv`` whenever it has a target (the
#: engine cannot see whether something is there, so a move is taken as
#: replacing it: fail closed), ``>`` only when it truncates a file (``>>``
#: appends, ``2>&1`` and ``/dev/null`` write nothing).
DELETING_COMMANDS: tuple[str, ...] = (
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "truncate",
    "mv (it replaces what is at its target)",
    "a truncating redirection",
    "git clean",
    "git reset --hard",
    "git checkout --",
    "find -delete",
    "a command quoted too many times to be read",
)
(
    _RM,
    _RMDIR,
    _UNLINK,
    _SHRED,
    _TRUNCATE,
    _MV,
    _REDIRECTION,
    _GIT_CLEAN,
    _GIT_RESET,
    _GIT_CHECKOUT,
    _FIND,
    _TOO_DEEP,
) = DELETING_COMMANDS

#: Programs that delete wherever their plain name stands: ``sh -c 'rm x'``, ``xargs rm``.
_ANYWHERE = {"rm": _RM, "rmdir": _RMDIR, "mv": _MV}
#: And where a command stands only, a path to them read too: ``grep truncate src`` deletes nothing.
_AS_A_COMMAND = {**_ANYWHERE, "unlink": _UNLINK, "shred": _SHRED, "truncate": _TRUNCATE}
#: After one of these, any word may be the command that is run.
_RUNS_ANOTHER = frozenset(
    "sudo doas su env command exec builtin xargs parallel nohup setsid time timeout nice ionice stdbuf busybox "
    "watch eval coproc if then else elif while until do ! { -exec -execdir -ok -okdir".split()
)
#: And after one of these, which run a program and nothing else.
_WRAPS_ANOTHER = frozenset(
    "flock chroot unshare nsenter taskset chrt setarch linux32 linux64 prlimit numactl strace ltrace valgrind "
    "runuser pkexec systemd-run systemd-inhibit firejail bwrap fakeroot faketime dbus-run-session catchsegv "
    "setpriv capsh runcon gosu su-exec tini dumb-init entr noglob nocorrect repeat".split()
)
#: The programs that run a text they are given, or that is piped to them, wherever they are named.
_SHELLS = frozenset("sh bash dash zsh ksh ash fish csh tcsh ssh xargs parallel eval".split())
#: Those of them that run the text after ``-c``, and nothing else then.
_READS_C = frozenset("sh bash dash zsh ksh ash".split())
#: The programs to which every word is a text: they print it, or look for it.
_TAKES_TEXT = frozenset("echo printf grep egrep fgrep rg jq test [".split())
#: Those that print the words themselves.
_PRINTS = frozenset({"echo", "printf"})
#: And what ``git`` is asked where a message is a text.
_GIT_TAKES_TEXT = frozenset({"commit", "log", "tag"})
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
#: A path to a program as systems keep them: it is one wherever it stands, whatever runs it (``flock f /bin/rm x``).
_IN_A_BIN = re.compile(r"(?:^|/)s?bin/+[^/]+$")
#: The stream a redirection names before it: ``2>f``, ``{fd}<f``.
_A_STREAM = re.compile(r"[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}")

#: The options of ``git`` itself that stand before its command: alone, and with a value after them.
_GIT_ALONE = frozenset(
    "-p --paginate -P --no-pager --no-replace-objects --bare --literal-pathspecs --glob-pathspecs "
    "--noglob-pathspecs --icase-pathspecs --no-optional-locks --no-lazy-fetch --no-advice".split()
)
_GIT_VALUED = frozenset("-C -c --git-dir --work-tree --namespace --super-prefix --config-env --attr-source".split())

#: How many times over a command is read inside the quotes of another.
_DEEPEST = 6
_SEPARATORS = frozenset(";&|()`\n")
#: A quoted text with none of these is one word and runs nothing: ``$IFS`` and ``{rm,x}`` part words as a blank does.
_A_COMMAND_INSIDE = re.compile(r"[\s;&|()<>`${]")
#: What a ``#`` stands after where it starts a comment.
_BEFORE_A_COMMENT = frozenset(" \t\n;&|()<>`")
_END_OF_A_COMMENT = {False: re.compile(r"\n"), True: re.compile(r"[\n`]")}
_READ_ALONE = re.compile(r"[\s;&|()`<>'\"\\]")


#: The escapes of ``$'…'``.
_ESCAPE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|([0-7]{1,3})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|(c.|.))", re.DOTALL
)
_ESCAPED = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _unescaped(text: str) -> str:
    """What ``$'…'`` says, as a shell reads it: ``$'\\x72m'`` is ``rm``, and a NUL ends it."""

    def read(found: re.Match[str]) -> str:
        hexadecimal, octal, short, long, plain = found.groups()
        if plain is not None:
            if len(plain) == 2:
                return "\x7f" if plain == "c?" else chr(ord(plain[1]) & 0x1F)
            return _ESCAPED.get(plain, plain if plain in "\\'\"?" else found.group())
        code = int(octal, 8) & 0xFF if octal else int(hexadecimal or short or long, 16)
        return chr(code) if code <= 0x10FFFF else ""

    return _ESCAPE.sub(read, text).partition("\0")[0]


@dataclass
class _Line:
    """What a command line runs (:func:`_commands`)."""

    #: The words of each simple command.
    commands: list[list[str]] = field(default_factory=lambda: [[]])
    #: The quoted texts that may hold a command, each with its command and whether the shell runs a part of it.
    quoted: list[tuple[int, str, bool]] = field(default_factory=list)
    #: The commands of a ``$(…)``, a ``<(…)`` or backquotes: what they print is a word, or a file, of another.
    within: set[int] = field(default_factory=set)
    #: The commands whose output goes to a pipe or is added to a file.
    passed: set[int] = field(default_factory=set)
    #: Those of them that close a group: what every command before them prints goes there too.
    closing: set[int] = field(default_factory=set)
    #: A redirection truncates a file.
    truncates: bool = False
    #: What a command prints is the name of another: ``$(…)`` where a command stands.
    named: bool = False
    #: It defines a function: what its commands print goes where the function is called.
    defines: bool = False

    def sent(self) -> set[int]:
        """The commands whose output may be given to another command of the line."""
        everything = range(len(self.commands))
        if self.defines:
            return set(everything)
        last = max((at for at in self.passed if at in self.closing or self._closes(at)), default=-1)
        redirected = any(words[:1] == ["exec"] and at in self.passed for at, words in enumerate(self.commands))
        return set(everything) if redirected else {*self.within, *self.passed, *range(last + 1)}

    def _closes(self, at: int) -> bool:
        return self.commands[at][:1] in (["}"], ["done"], ["fi"], ["esac"])


def _commands(line: str) -> _Line:  # noqa: C901
    """What a command line runs, as a shell reads it, in one pass.

    Among the quoted texts are the words made of several (``'r''m x'``), and
    each says whether the shell itself runs a part of it (``"$(…)"``). A
    comment is none of it, its quotes neither.
    """
    read = _Line()
    commands, quoted = read.commands, read.quoted
    #: The brackets open, each with whether it is one of a substitution.
    opened: list[bool] = []
    substituted = 0
    word: list[str] = []
    started = target = source = quotes = backquoted = document = False
    index, end = 0, len(line)

    def close() -> None:
        nonlocal started, target, source, quotes
        if started:
            text = "".join(word)
            if quotes and len(word) > 1 and _A_COMMAND_INSIDE.search(text):
                quoted.append((len(commands) - 1, text, False))
            if target:
                read.truncates = read.truncates or text != "/dev/null"
                target = False
            elif source:
                # What is read from is no word of the command: `</dev/null rm x`.
                source = False
            else:
                commands[-1].append(text)
        word.clear()
        started = quotes = False

    def redirected() -> None:
        nonlocal started
        if started and not quotes and _A_STREAM.fullmatch("".join(word)):
            word.clear()
            started = False
        close()

    while index < end:
        character = line[index]
        if character == "#" and not started and (index == 0 or line[index - 1] in _BEFORE_A_COMMENT):
            # To the end of the line, or of the backquotes it is in.
            over = _END_OF_A_COMMENT[backquoted].search(line, index)
            start, index = index, over.start() if over else end
            comment = line[start:index]
            if document and ("`" in comment or "$(" in comment):
                # A line of a here-document is no comment, and a shell runs what it substitutes there.
                quoted.append((len(commands) - 1, comment.replace("#", ""), True))
            continue
        if character in "'\"":
            dollar = bool(word) and word[-1].endswith("$")
            if dollar:
                # $'…' and $"…" are quotes too.
                word[-1] = word[-1][:-1]
            escapes = character == "'" and dollar
            index += 1
            inside: list[str] = []
            runs = False
            while index < end and line[index] != character:
                if line[index] == "\\" and index + 1 < end and (escapes or character == '"'):
                    index += 1
                    if escapes:
                        inside.append("\\")
                elif character == '"' and (line[index] == "`" or line.startswith("$(", index)):
                    runs = True
                inside.append(line[index])
                index += 1
            text = _unescaped("".join(inside)) if escapes else "".join(inside)
            if _A_COMMAND_INSIDE.search(text):
                quoted.append((len(commands) - 1, text, runs))
            word.append(text)
            started = quotes = True
        elif character == "\\":
            index += 1
            if index < end and line[index] != "\n":
                word.append(line[index])
                started = quotes = True
        elif character == "&" and line.startswith("&>", index):
            close()  # `&>f` and `&>>f` are redirections.
        elif character in _SEPARATORS:
            printed = (character == "(" and word == ["$"]) or (character == "`" and not backquoted and not started)
            read.named = read.named or (printed and all(_ASSIGNMENT.match(each) for each in commands[-1]))
            # `a || b` gives b nothing.
            either = character == "|" and line.startswith("||", index)
            if character == "|" and not either:
                read.passed.add(len(commands) - 1)
            if character == "(":
                opened.append(source or target or (bool(word) and word[-1].endswith("$")))
                substituted += opened[-1]
                read.defines = read.defines or line.startswith("()", index)
            closes = character == ")" or (character == "`" and backquoted)
            if character == ")" and opened:
                substituted -= opened.pop()
            close()
            backquoted = backquoted != (character == "`")
            read.truncates = read.truncates or target  # `>(…)`: what is written to is not read here.
            target = source = False
            commands.append([])
            if closes:
                read.closing.add(len(commands) - 1)
            if backquoted or substituted:
                read.within.add(len(commands) - 1)
            index += either
        elif character == "<":
            redirected()
            source = True
            document = document or line.startswith("<<", index)
            if line.startswith("<&", index):
                index += 1
        elif character == ">":
            redirected()
            source = False
            if line.startswith(">>", index):
                index += 1
                read.passed.add(len(commands) - 1)
            else:
                if line.startswith((">|", ">&"), index):
                    index += 1
                    # `>&1` and `>&-` name a stream, not a file.
                    if line[index] == "&" and index + 1 < end and (line[index + 1].isdigit() or line[index + 1] == "-"):
                        index += 2
                        continue
                target = True
        elif character.isspace():
            close()
        else:
            # Everything up to the next character one of the cases above reads.
            start, index = index, (run.start() if (run := _READ_ALONE.search(line, index)) else end)
            word.append(line[start:index])
            started = True
            continue
        index += 1
    close()
    read.truncates = read.truncates or target
    read.defines = read.defines or any(words[:1] == ["function"] for words in commands)
    return read


def _last(words: list[str], wanted: Callable[[str], bool]) -> int:
    """Where the last word of a kind stands, -1 when none does."""
    return next((at for at in range(len(words) - 1, -1, -1) if wanted(words[at])), -1)


def _git_commands(words: list[str]) -> list[tuple[int, bool]]:
    """Of ``git``'s options read from each word on: where its command stands, and whether that may be the word after.

    Read once, from the last word back, however many times ``git`` is named.
    """
    end = len(words)
    found = [(end, False)] * (end + 2)
    for index in range(end - 1, -1, -1):
        option = words[index]
        if not option.startswith("-"):
            found[index] = (index, False)
        elif option in _GIT_VALUED:
            found[index] = found[index + 2]
        elif option in _GIT_ALONE or "=" in option:
            found[index] = found[index + 1]
        else:
            # An option not known here may take a value: the command is the word found or the next.
            found[index] = (found[index + 1][0], True)
    return found


def _command_deletes(words: list[str], runs: bool = True, another: bool = False) -> str | None:  # noqa: C901
    """The family one simple command is of, or ``None``; with ``another``, any of its words may be the one run."""
    # Looked for once: `git reset git reset …` is read in one pass too.
    hard = _last(words, lambda word: len(word) > 3 and "--hard".startswith(word))
    dashes = _last(words, lambda word: word == "--")
    delete = _last(words, lambda word: word == "-delete")
    commands: list[tuple[int, bool]] = []
    for index, written in enumerate(words):
        braced = written.startswith("{")
        # `{rm,-rf,x}` is three words, and `rm$IFS` is `rm` and a blank.
        for word in written.strip("{}").split(",") if braced else (written,):
            # A `!` before it is how an alias of git names a program.
            name = word.partition("$")[0].removeprefix("!")
            stands = runs or _IN_A_BIN.search(name) is not None
            family = _ANYWHERE.get(name) or (_AS_A_COMMAND.get(name.rpartition("/")[2]) if stands else None)
            if family is not None and (family != _MV or braced or name != word or index + 1 < len(words)):
                return family
        program = written.rpartition("/")[2]
        if program == "git":
            commands = commands or _git_commands(words)
            first, unsure = commands[index + 1]
            for at in (first, commands[min(first + 1, len(words))][0]) if unsure else (first,):
                if at >= len(words):
                    continue
                if words[at] == "clean":
                    return _GIT_CLEAN
                if words[at] == "reset" and hard > at:
                    return _GIT_RESET
                if words[at] == "checkout" and dashes > at:
                    return _GIT_CHECKOUT
        elif program == "find" and delete > index:
            return _FIND
        another = another or program in _RUNS_ANOTHER or program in _WRAPS_ANOTHER
        runs = another or (runs and _ASSIGNMENT.match(written) is not None)
    return None


def _runs_a_text(words: list[str]) -> bool:
    """Whether a command may run a text it is given: a shell is named in it, or it starts as one that runs another."""
    program = next((word for word in words if not _ASSIGNMENT.match(word)), "")
    return (
        program in (".", "source")
        or program.rpartition("/")[2] in _RUNS_ANOTHER
        or any(word.rpartition("/")[2] in _SHELLS for word in words)
    )


def _runs_what_it_is_given(words: list[str]) -> bool:
    """Whether a command may run what another prints, or wrote: not ``sh -c 'ls'``, whose text is all it runs."""
    if not _runs_a_text(words):
        return False
    given = next((at + 1 for at, word in enumerate(words[:-1]) if re.fullmatch(r"-[a-z]*c", word)), None)
    if words[0].rpartition("/")[2] not in _READS_C or given is None or re.search(r"[$`]", words[given]):
        return True
    return any(_runs_a_text(each) for each in _commands(words[given]).commands)


def _plain(program: str) -> str:
    """A program's name without the folder systems keep it in."""
    return program.removeprefix("/usr").removeprefix("/bin/")


def _takes_text(words: list[str]) -> bool:
    """Whether every word of a command is a text to its program: none is run."""
    if not words:
        return True
    name = _plain(words[0])
    if name == "git":
        at, unsure = _git_commands(words)[1]
        configured = any(word == "-c" or word.startswith("--config-env") for word in words[1:at])
        return not unsure and not configured and at < len(words) and words[at] in _GIT_TAKES_TEXT
    # `rg --pre` names a program it runs on every file.
    return name in _TAKES_TEXT and not (name == "rg" and any(word.startswith("--pre") for word in words))


def deleting(command: str) -> str | None:
    """The name of the first deleting family a command line runs, or ``None``.

    Read as a shell reads it, in time that grows with its length alone: its
    words, what its quotes hold read again as a command line. A text that is
    only printed or looked for (``echo 'rm x'``) deletes nothing, unless the
    line runs what it is given (``echo 'rm x' | sh``). What a command
    only names at run time (a variable, an alias, a script's own text) is not
    seen here.
    """
    # Each with whether what it prints is run, and whether it is run itself or only holds what is (`echo "$(…)"`).
    lines = [(command, False, True)]
    for _ in range(_DEEPEST):
        inside: list[tuple[str, bool, bool]] = []
        for line, printed, itself in lines:
            read = _commands(line)
            commands = read.commands
            texts = [_takes_text(words) for words in commands]
            runners = [_runs_a_text(words) for words in commands]
            given, sent = any(map(_runs_what_it_is_given, commands)), read.sent()
            # Whether what each prints is run: it reaches a command that runs what it is given, or names one.
            run = [
                printed or (given and at in sent) or (read.named and itself and at in read.within)
                for at in range(len(commands))
            ]
            for at, (words, text) in enumerate(zip(commands, texts, strict=True)):
                if text and not run[at]:
                    continue
                prints = bool(words) and _plain(words[0]) in _PRINTS
                family = _command_deletes(words, another=prints)
                if family is not None:
                    return family
                if prints and len(words) > 1:
                    inside.append((" ".join(words[1:]), False, True))
            if read.truncates:
                return _REDIRECTION
            inside.extend(
                # A part of it the shell runs (`sh -c "$(…)"`) gives a text that is run in its turn.
                (
                    text,
                    runs and (not commands[at] or (run[at] if texts[at] else runners[at])),
                    run[at] or not texts[at],
                )
                for at, text, runs in read.quoted
                if runs or run[at] or not texts[at]
            )
        if not inside:
            return None
        lines = inside
    return _TOO_DEEP


def command_class(command: str | None, default: ActionClass | None = "execute") -> ActionClass | None:
    """The class of a command line: **delete** when it runs a deleting family, else ``default``."""
    if command and deleting(command):
        return "delete"
    return default


__all__ = [
    "CLASS_STRICTNESS",
    "DELETING_COMMANDS",
    "FLAGGED_COMMANDS",
    "KIND_CLASS",
    "PAP_TOOL_CLASSES",
    "SHIELD_KINDS",
    "UnknownKind",
    "class_of",
    "command_class",
    "deleting",
    "flagged",
    "pap_tool_class",
    "strictest",
]
