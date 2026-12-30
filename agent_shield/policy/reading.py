# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A command line that only reads the workspace: every word of it understood, or it is not one.

:func:`reads_only` answers for one command line. It is true only when:

- the line is **one program** of a short list (:data:`READING_PROGRAMS`),
  named plainly: no path to it, no variable before it, nothing quoted;
- nothing in it is the shell's to act on: no ``; & | < >``, no ``$`` or
  backquote, no backslash, no brace, bracket or ``!``, no comment, no line
  break. Quotes are read as a shell reads them — what is inside single quotes
  is one word as written, inside double quotes too, where ``$``, a backquote,
  a backslash and ``!`` are refused. An unquoted ``*`` or ``?`` stands only in
  a path, and never in a name that starts with a dot (``.*`` is also ``..``);
- **every option is one the list knows** for that program, with a value of
  the kind it takes. An option that writes a file, runs a program or reads a
  list of files from elsewhere is in no list (``git log --output``,
  ``tree -o``, ``find -exec``, ``find -delete``, ``file -C``,
  ``wc --files0-from``);
- **every path stays in the workspace**, as written: not absolute, no ``..``
  segment, no ``~`` — whether it is an operand or the value of an option,
  quoted or not.

Anything else is not a reading command: the caller asks, or refuses. The
check is of the words alone and touches no file, so a link inside the
workspace that points outside it is not seen here. ``git`` reads the
repository the workspace is in, as far as that repository goes.

A policy Rule names these commands by :data:`READS_THE_WORKSPACE` in its
``commands`` (:func:`command_matches`). Read as a regular expression it
matches nothing, so anything else that reads the document fails closed.

This module imports the standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

#: In a Rule's ``commands``: the command line only reads the workspace (:func:`reads_only`).
#: As a regular expression it matches no command line.
READS_THE_WORKSPACE = "(?!)a command that only reads the workspace"

#: The kinds of value an option or an operand takes.
PATH, NUMBER, WORD, REVISION = "path", "number", "word", "revision"

_NUMBER = re.compile(r"[+-]?\d+[A-Za-z]{0,3}")

#: What the shell acts on outside quotes; inside double quotes.
_BARE_REFUSED = frozenset(";&|<>$`\\(){}[]!#")
_DOUBLE_REFUSED = frozenset("$`\\!")


@dataclass(frozen=True)
class _Word:
    """One word of a command line, as the program receives it."""

    text: str
    wild: tuple[int, ...] = ()
    """Where an unquoted ``*`` or ``?`` stands in the text: what the shell expands."""

    quoted: bool = False


def _words(command: str) -> list[_Word] | None:  # noqa: C901
    """The words of a command line, or ``None`` when a shell would do more with it than hand them over."""
    words: list[_Word] = []
    text: list[str] = []
    wild: list[int] = []
    length = 0
    started = quoted = False
    index, end = 0, len(command)
    while index < end:
        character = command[index]
        if character in " \t":
            if started:
                words.append(_Word("".join(text), tuple(wild), quoted))
                text, wild, length, started, quoted = [], [], 0, False, False
        elif character in "'\"":
            close = command.find(character, index + 1)
            if close < 0:
                return None
            inside = command[index + 1 : close]
            if any(each < " " or each == "\x7f" for each in inside):
                return None
            if character == '"' and any(each in _DOUBLE_REFUSED for each in inside):
                return None
            text.append(inside)
            length += len(inside)
            started = quoted = True
            index = close
        elif character < " " or character == "\x7f" or character in _BARE_REFUSED:
            return None
        else:
            before = text[-1][-1:] if text else ""
            if character == "~" and not (before and (before.isalnum() or before in "^~@_")):
                # A tilde the shell may expand: at the start of a word, after `=` or `:`.
                return None
            if character in "*?":
                wild.append(length)
            text.append(character)
            length += 1
            started = True
        index += 1
    if started:
        words.append(_Word("".join(text), tuple(wild), quoted))
    return words


def _inside(word: _Word) -> bool:
    """Whether a path, as written, stays in the workspace."""
    text = word.text
    if not text or text == "-" or text.startswith(("/", "~")):
        return False
    offset = 0
    for segment in text.split("/"):
        if segment == "..":
            return False
        if segment.startswith(".") and any(offset <= at < offset + len(segment) for at in word.wild):
            # `.*` and `.?` are also `..`.
            return False
        offset += len(segment) + 1
    return True


def _revision(word: _Word) -> bool:
    """Whether a word given to git names a revision, a range, or a path of the repository: none leaves it.

    ``main..feature`` and ``HEAD~3`` are revisions; ``HEAD:src/a.py`` is a
    path at a revision, and each side of the colon is held as a path is.
    """
    if not word.text or word.text.startswith("-") or not _inside(word):
        return False
    return all(_inside(_Word(part)) for part in word.text.split(":") if part)


def _is(kind: str, word: _Word) -> bool:
    if kind == PATH:
        return _inside(word)
    if kind == REVISION:
        return _revision(word)
    if word.wild:
        return False
    return _NUMBER.fullmatch(word.text) is not None if kind == NUMBER else True


@dataclass(frozen=True)
class Reading:
    """What one reading program is understood to take: nothing else is a reading command."""

    flags: str = ""
    """Its one-letter options that take no value."""

    values: Mapping[str, str] = field(default_factory=dict)
    """Its one-letter options that take a value, with the value's kind."""

    long: frozenset[str] = frozenset()
    """Its long options that may stand alone."""

    long_values: Mapping[str, str] = field(default_factory=dict)
    """Its long options that take a value (``--name=value``, or the next word when it may not stand alone)."""

    operands: str | None = PATH
    """The kind of its operands; ``None`` when it takes none."""

    first: str | None = None
    """The kind of its first operand, when it is not a path (the pattern of ``grep``)."""

    first_unless: frozenset[str] = frozenset()
    """The options that say the pattern themselves: with one, every operand is a path."""

    count: bool = False
    """Whether ``-<n>`` is a count (``head -20``, ``git log -5``)."""


def _understood(program: Reading, words: Sequence[_Word]) -> bool:  # noqa: C901
    """Whether every word after the program's name is one the program is understood to take."""
    operands: list[_Word] = []
    said: set[str] = set()
    options = True
    index, end = 0, len(words)
    while index < end:
        word = words[index]
        text = word.text
        index += 1
        if options and text == "--":
            options = False
        elif options and text.startswith("--"):
            if word.wild:
                return False
            name, equals, value = text[2:].partition("=")
            said.add(name)
            kind = program.long_values.get(name)
            if equals:
                if kind is None or not _is(kind, _Word(value)):
                    return False
            elif name in program.long:
                continue
            elif kind is not None and index < end and _is(kind, words[index]):
                index += 1
            else:
                return False
        elif options and text.startswith("-") and len(text) > 1:
            if word.wild:
                return False
            if program.count and text[1:].isdigit():
                continue
            at = 1
            while at < len(text):
                letter = text[at]
                at += 1
                if letter in program.flags:
                    continue
                kind = program.values.get(letter)
                if kind is None:
                    return False
                said.add(letter)
                if at < len(text):
                    if not _is(kind, _Word(text[at:])):
                        return False
                elif index < end and _is(kind, words[index]):
                    index += 1
                else:
                    return False
                break
        else:
            operands.append(word)
    if program.operands is None:
        return not operands
    kinds = [program.operands] * len(operands)
    if operands and program.first is not None and not (said & program.first_unless):
        kinds[0] = program.first
    return all(_is(kind, word) for kind, word in zip(kinds, operands, strict=True))


def _flags(*names: str) -> frozenset[str]:
    return frozenset(name for each in names for name in each.split())


_GIT_LOG = Reading(
    flags="pswbzEFPiMC",
    values={"n": NUMBER, "S": WORD, "G": WORD, "U": NUMBER},
    long=_flags(
        "oneline graph all stat shortstat numstat name-only name-status patch no-patch decorate no-decorate",
        "merges no-merges first-parent reverse follow abbrev-commit no-abbrev-commit full-history date-order",
        "topo-order author-date-order raw summary branches tags remotes color no-color cherry-pick left-right",
        "no-ext-diff no-textconv find-renames find-copies ignore-all-space ignore-space-change word-diff",
        "regexp-ignore-case extended-regexp fixed-strings invert-grep all-match",
    ),
    long_values={
        "max-count": NUMBER,
        "skip": NUMBER,
        "since": WORD,
        "after": WORD,
        "until": WORD,
        "before": WORD,
        "author": WORD,
        "committer": WORD,
        "grep": WORD,
        "format": WORD,
        "pretty": WORD,
        "date": WORD,
        "abbrev": NUMBER,
        "decorate": WORD,
        "color": WORD,
        "diff-filter": WORD,
        "stat": WORD,
        "unified": NUMBER,
        "word-diff": WORD,
        "find-renames": WORD,
    },
    operands=REVISION,
    count=True,
)

#: The programs that only read, each with the options it is understood to take.
READING_PROGRAMS: Mapping[str, Reading] = {
    "ls": Reading(
        flags="1AaBCdFGghiklmnopQqRrSstUuvXx",
        values={"I": WORD, "w": NUMBER, "T": NUMBER},
        long=_flags(
            "all almost-all author classify directory human-readable inode recursive reverse size dereference",
            "numeric-uid-gid group-directories-first no-group si full-time color",
        ),
        long_values={
            "color": WORD,
            "sort": WORD,
            "time": WORD,
            "time-style": WORD,
            "format": WORD,
            "block-size": WORD,
            "ignore": WORD,
            "hide": WORD,
            "width": NUMBER,
            "indicator-style": WORD,
        },
    ),
    "cat": Reading(
        flags="AbEensTtuv",
        long=_flags("number number-nonblank show-all show-ends show-tabs show-nonprinting squeeze-blank"),
    ),
    "head": Reading(
        flags="qvz",
        values={"n": NUMBER, "c": NUMBER},
        long=_flags("quiet silent verbose zero-terminated"),
        long_values={"lines": NUMBER, "bytes": NUMBER},
        count=True,
    ),
    "tail": Reading(
        flags="qvz",
        values={"n": NUMBER, "c": NUMBER},
        long=_flags("quiet silent verbose zero-terminated"),
        long_values={"lines": NUMBER, "bytes": NUMBER},
        count=True,
    ),
    "wc": Reading(flags="clmwL", long=_flags("bytes chars lines words max-line-length")),
    "grep": Reading(
        flags="cEFGHhIiLlnoqRrsvwxzPaTb",
        values={"e": WORD, "f": PATH, "m": NUMBER, "A": NUMBER, "B": NUMBER, "C": NUMBER},
        long=_flags(
            "count extended-regexp fixed-strings basic-regexp perl-regexp with-filename no-filename ignore-case",
            "no-ignore-case files-with-matches files-without-match line-number only-matching quiet silent",
            "recursive dereference-recursive no-messages invert-match word-regexp line-regexp text null",
            "byte-offset initial-tab color colour",
        ),
        long_values={
            "regexp": WORD,
            "file": PATH,
            "max-count": NUMBER,
            "after-context": NUMBER,
            "before-context": NUMBER,
            "context": NUMBER,
            "include": WORD,
            "exclude": WORD,
            "exclude-dir": WORD,
            "color": WORD,
            "colour": WORD,
            "binary-files": WORD,
            "directories": WORD,
            "devices": WORD,
            "label": WORD,
        },
        first=WORD,
        first_unless=frozenset({"e", "f", "regexp", "file"}),
    ),
    "tree": Reading(
        flags="aAdfFghilnNpQrsStuvCD",
        values={"L": NUMBER, "P": WORD, "I": WORD},
        long=_flags("dirsfirst noreport gitignore prune"),
        long_values={"filelimit": NUMBER},
    ),
    "pwd": Reading(flags="LP", long=_flags("logical physical"), operands=None),
    "file": Reading(
        flags="bhiLkNnprs0",
        long=_flags("brief mime mime-type mime-encoding dereference no-dereference keep-going"),
    ),
    "stat": Reading(
        flags="Lft",
        values={"c": WORD},
        long=_flags("dereference file-system terse"),
        long_values={"format": WORD, "printf": WORD},
    ),
    "du": Reading(
        flags="0abcDHhkLlmPSsx",
        values={"d": NUMBER, "B": WORD, "t": WORD},
        long=_flags(
            "all apparent-size bytes total dereference human-readable si summarize one-file-system",
            "separate-dirs count-links null inodes",
        ),
        long_values={"max-depth": NUMBER, "block-size": WORD, "threshold": WORD, "exclude": WORD},
    ),
}

#: The git commands that only read the repository, each with the options it is understood to take.
#: ``git`` is followed by one of them at once: an option of git's own (``-C``, ``-c``, ``--git-dir``) is refused.
READING_GIT: Mapping[str, Reading] = {
    "status": Reading(
        flags="sbvz",
        long=_flags(
            "short branch porcelain long verbose ignored untracked-files show-stash ahead-behind",
            "no-ahead-behind renames no-renames",
        ),
        long_values={"porcelain": WORD, "untracked-files": WORD, "ignored": WORD},
    ),
    "log": _GIT_LOG,
    "show": _GIT_LOG,
    "ls-files": Reading(
        flags="cdmoskztvu",
        values={"x": WORD},
        long=_flags(
            "cached deleted modified others ignored stage killed unmerged directory no-empty-directory",
            "exclude-standard full-name recurse-submodules abbrev",
        ),
        long_values={"exclude": WORD, "abbrev": NUMBER},
    ),
    "blame": Reading(
        flags="bcefklnpstw",
        values={"L": WORD},
        long=_flags(
            "root show-stats porcelain line-porcelain incremental show-name show-number show-email minimal",
            "first-parent color-lines color-by-age",
        ),
        long_values={"date": WORD, "abbrev": NUMBER},
        operands=REVISION,
    ),
}

#: What ``find`` is understood to be asked: each with the kind of its value, ``None`` when it takes none.
#: Nothing that runs, deletes or writes a file is here.
READING_FIND: Mapping[str, str | None] = {
    **dict.fromkeys(
        _flags(
            "-empty -not -a -and -o -or -print -print0 -ls -prune -quit -depth -xdev -mount -readable -writable",
            "-executable -daystart -true -false -follow -noleaf",
        )
    ),
    **dict.fromkeys(
        _flags(
            "-name -iname -path -ipath -wholename -iwholename -regex -iregex -type -size -mtime -mmin -atime -amin",
            "-ctime -cmin -user -group -perm -links -printf",
        ),
        WORD,
    ),
    "-newer": PATH,
    "-maxdepth": NUMBER,
    "-mindepth": NUMBER,
}


def _find(words: Sequence[_Word]) -> bool:
    """Whether what ``find`` is given is start points in the workspace and tests that only read."""
    index, end = 0, len(words)
    while index < end and words[index].text in ("-H", "-L", "-P") and not words[index].wild:
        index += 1
    while index < end and not words[index].text.startswith("-") and words[index].text not in ("(", ")", "!"):
        if not _inside(words[index]):
            return False
        index += 1
    while index < end:
        word = words[index]
        index += 1
        if word.text in ("(", ")", "!") and word.quoted:
            continue
        if word.wild or word.text not in READING_FIND:
            return False
        kind = READING_FIND[word.text]
        if kind is None:
            continue
        if index >= end or not _is(kind, words[index]):
            return False
        index += 1
    return True


def reads_only(command: str | None) -> bool:
    """Whether a command line only reads the workspace (see the module): every word understood, or ``False``."""
    if not isinstance(command, str):
        return False
    words = _words(command)
    if not words:
        return False
    name = words[0]
    if name.quoted or name.wild:
        return False
    if name.text == "find":
        return _find(words[1:])
    if name.text == "git":
        if len(words) < 2 or words[1].quoted or words[1].wild:
            return False
        program = READING_GIT.get(words[1].text)
        return program is not None and _understood(program, words[2:])
    program = READING_PROGRAMS.get(name.text)
    return program is not None and _understood(program, words[1:])


def command_matches(pattern: str, command: str) -> bool:
    """Whether a command line is one a Rule's ``commands`` entry names.

    An entry is a regular expression on the whole command line, searched —
    or :data:`READS_THE_WORKSPACE`, which names the commands that only read
    the workspace.
    """
    if pattern == READS_THE_WORKSPACE:
        return reads_only(command)
    return re.search(pattern, command) is not None


__all__ = [
    "NUMBER",
    "PATH",
    "READING_FIND",
    "READING_GIT",
    "READING_PROGRAMS",
    "READS_THE_WORKSPACE",
    "REVISION",
    "WORD",
    "Reading",
    "command_matches",
    "reads_only",
]
