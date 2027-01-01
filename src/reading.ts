/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * A command line that only reads the workspace: every word of it understood,
 * or it is not one — as `agent_shield.policy.reading` decides it in Python.
 *
 * `readsOnly` answers for one command line. It is true only when:
 *
 * - the line is **one program** of a short list, named plainly: no path to
 *   it, no variable before it, nothing quoted;
 * - nothing in it is the shell's to act on: no `; & | < >`, no `$` or
 *   backquote, no backslash, no brace, bracket or `!`, no comment, no line
 *   break. Quotes are read as a shell reads them — what is inside single
 *   quotes is one word as written, inside double quotes too, where `$`, a
 *   backquote, a backslash and `!` are refused. An unquoted `*` or `?` stands
 *   only in a path, and never in a name that starts with a dot (`.*` is also
 *   `..`);
 * - **every option is one the list knows** for that program, with a value of
 *   the kind it takes. An option that writes a file, runs a program or reads
 *   a list of files from elsewhere is in no list (`tree -o`, `find -exec`,
 *   `find -delete`, `file -C`, `wc --files0-from`);
 * - **every path stays in the workspace**, as written: not absolute, no `..`
 *   segment, no `~` — whether it is an operand or the value of an option,
 *   quoted or not.
 *
 * Anything else is not a reading command: the caller asks, or refuses. The
 * check is of the words alone and touches no file, so a link inside the
 * workspace that points outside it is not seen here.
 *
 * `git` is in no list, whatever follows it: `git status`, `log`, `show`,
 * `blame` and `ls-files` run what the repository's own configuration names (a
 * pager, a filesystem monitor, a text conversion, an alias), and that
 * configuration is a file of the workspace the agent may have written. A
 * command that can run a program is decided as one that runs.
 *
 * The line is read character by character, with no regular expression, and
 * the lists are built once, when the module loads. Letters and digits are the
 * ASCII ones: a digit or a letter of another script, which Python takes for
 * one, is not understood here, so such a line is not a reading command.
 * Framework-free.
 */

/**
 * In a Rule's `commands`: the command line only reads the workspace
 * (`readsOnly`). As a regular expression it matches no command line.
 */
export const READS_THE_WORKSPACE = '(?!)a command that only reads the workspace';

/** The kinds of value an option or an operand takes; 0 is none. */
const PATH = 1;
const NUMBER = 2;
const WORD = 3;
type Kind = typeof PATH | typeof NUMBER | typeof WORD;

/** A long option that may stand alone, beside the kind of the value it may take. */
const ALONE = 4;
/** A one-letter option that takes no value. */
const FLAG = 4;

const TAB = 9;
const SPACE = 32;
const BANG = 33;
const DOUBLE = 34;
const DOLLAR = 36;
const SINGLE = 39;
const STAR = 42;
const PLUS = 43;
const DASH = 45;
const DOT = 46;
const SLASH = 47;
const ZERO = 48;
const NINE = 57;
const QUESTION = 63;
const BACKSLASH = 92;
const BACKQUOTE = 96;
const TILDE = 126;
const DELETE = 127;

/** What the shell acts on outside quotes, by character code. */
const BARE_REFUSED = new Uint8Array(128);
for (const character of ';&|<>$`\\(){}[]!#') {
  BARE_REFUSED[character.charCodeAt(0)] = 1;
}

const isDigit = (code: number): boolean => code >= ZERO && code <= NINE;
const isLetter = (code: number): boolean => (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

/** One word of a command line, as the program receives it. */
interface Word {
  text: string;
  /** Where an unquoted `*` or `?` stands in the text — what the shell expands — or null when there is none. */
  wild: number[] | null;
  quoted: boolean;
}

/** Whether a tilde after this character is one the shell leaves alone: 0 is the start of a word. */
const keepsTilde = (before: number): boolean =>
  isDigit(before) || isLetter(before) || before === 94 || before === TILDE || before === 64 || before === 95;

/** The words of a command line, or null when a shell would do more with it than hand them over. */
function wordsOf(command: string): Word[] | null {
  const words: Word[] = [];
  const end = command.length;
  let text = '';
  let wild: number[] | null = null;
  let started = false;
  let quoted = false;
  // Where the run of plain characters not yet added to the text starts, or -1.
  let run = -1;
  // The character before, in this word: 0 at its start and after empty quotes.
  let before = 0;
  for (let index = 0; index < end; index++) {
    const code = command.charCodeAt(index);
    if (code === SPACE || code === TAB) {
      if (started) {
        if (run >= 0) {
          text += command.slice(run, index);
          run = -1;
        }
        words.push({ text, wild, quoted });
        text = '';
        wild = null;
        started = false;
        quoted = false;
        before = 0;
      }
    } else if (code === SINGLE || code === DOUBLE) {
      const close = command.indexOf(code === SINGLE ? "'" : '"', index + 1);
      if (close < 0) {
        return null;
      }
      for (let at = index + 1; at < close; at++) {
        const inside = command.charCodeAt(at);
        if (inside < SPACE || inside === DELETE) {
          return null;
        }
        if (code === DOUBLE && (inside === DOLLAR || inside === BACKQUOTE || inside === BACKSLASH || inside === BANG)) {
          return null;
        }
      }
      if (run >= 0) {
        text += command.slice(run, index);
        run = -1;
      }
      text += command.slice(index + 1, close);
      before = close > index + 1 ? command.charCodeAt(close - 1) : 0;
      started = true;
      quoted = true;
      index = close;
    } else if (code < SPACE || code === DELETE || (code < 128 && BARE_REFUSED[code] === 1)) {
      return null;
    } else {
      if (code === TILDE && !keepsTilde(before)) {
        // A tilde the shell may expand: at the start of a word, after `=` or `:`.
        return null;
      }
      if (code === STAR || code === QUESTION) {
        const at = text.length + (run >= 0 ? index - run : 0);
        if (wild === null) {
          wild = [at];
        } else {
          wild.push(at);
        }
      }
      if (run < 0) {
        run = index;
      }
      before = code;
      started = true;
    }
  }
  if (started) {
    if (run >= 0) {
      text += command.slice(run, end);
    }
    words.push({ text, wild, quoted });
  }
  return words;
}

/** Whether a path, as written, stays in the workspace. */
function inside(text: string, wild: number[] | null): boolean {
  const end = text.length;
  if (end === 0) {
    return false;
  }
  const first = text.charCodeAt(0);
  if (first === SLASH || first === TILDE || (end === 1 && first === DASH)) {
    return false;
  }
  let start = 0;
  for (let index = 0; index <= end; index++) {
    if (index < end && text.charCodeAt(index) !== SLASH) {
      continue;
    }
    if (index > start && text.charCodeAt(start) === DOT) {
      if (index - start === 2 && text.charCodeAt(start + 1) === DOT) {
        return false;
      }
      if (wild !== null) {
        // `.*` and `.?` are also `..`.
        for (let each = 0; each < wild.length; each++) {
          const at = wild[each] as number;
          if (at >= start && at < index) {
            return false;
          }
        }
      }
    }
    start = index + 1;
  }
  return true;
}

/** Whether a word is a number as these programs take one: a sign, digits, up to three letters of a unit. */
function isNumber(text: string): boolean {
  const end = text.length;
  let index = 0;
  if (index < end) {
    const sign = text.charCodeAt(0);
    if (sign === PLUS || sign === DASH) {
      index = 1;
    }
  }
  const digits = index;
  while (index < end && isDigit(text.charCodeAt(index))) {
    index++;
  }
  if (index === digits || end - index > 3) {
    return false;
  }
  while (index < end) {
    if (!isLetter(text.charCodeAt(index))) {
      return false;
    }
    index++;
  }
  return true;
}

function isKind(kind: Kind, text: string, wild: number[] | null): boolean {
  if (kind === PATH) {
    return inside(text, wild);
  }
  if (wild !== null) {
    return false;
  }
  return kind === NUMBER ? isNumber(text) : true;
}

/** What one reading program is understood to take: nothing else is a reading command. */
interface Reading {
  /** Its one-letter options by character code: `FLAG` when it takes no value, else the kind of its value, 0 when unknown. */
  short: Uint8Array;
  /** Its long options: `ALONE` when it may stand alone, with the kind of the value it may take. */
  long: Map<string, number>;
  /** The kind of its operands; 0 when it takes none. */
  operands: Kind | 0;
  /** The kind of its first operand, when it is not a path (the pattern of `grep`); 0 otherwise. */
  first: Kind | 0;
  /** The options that say the pattern themselves: with one, every operand is a path. */
  firstUnless: Set<string> | null;
  /** Whether `-<n>` is a count (`head -20`). */
  count: boolean;
}

interface ReadingSaid {
  flags?: string;
  values?: Record<string, Kind>;
  long?: string;
  longValues?: Record<string, Kind>;
  operands?: Kind | 0;
  first?: Kind;
  firstUnless?: string[];
  count?: boolean;
}

function reading(said: ReadingSaid): Reading {
  const short = new Uint8Array(128);
  for (const [letter, kind] of Object.entries(said.values ?? {})) {
    short[letter.charCodeAt(0)] = kind;
  }
  for (const letter of said.flags ?? '') {
    short[letter.charCodeAt(0)] = FLAG;
  }
  const long = new Map<string, number>();
  for (const [name, kind] of Object.entries(said.longValues ?? {})) {
    long.set(name, kind);
  }
  for (const name of (said.long ?? '').split(' ')) {
    if (name) {
      long.set(name, (long.get(name) ?? 0) | ALONE);
    }
  }
  return {
    short,
    long,
    operands: said.operands ?? PATH,
    first: said.first ?? 0,
    firstUnless: said.firstUnless ? new Set(said.firstUnless) : null,
    count: said.count ?? false,
  };
}

/** The programs that only read, each with the options it is understood to take. */
const READING_PROGRAMS = new Map<string, Reading>([
  [
    'ls',
    reading({
      flags: '1AaBCdFGghiklmnopQqRrSstUuvXx',
      values: { I: WORD, w: NUMBER, T: NUMBER },
      long:
        'all almost-all author classify directory human-readable inode recursive reverse size dereference ' +
        'numeric-uid-gid group-directories-first no-group si full-time color',
      longValues: {
        color: WORD,
        sort: WORD,
        time: WORD,
        'time-style': WORD,
        format: WORD,
        'block-size': WORD,
        ignore: WORD,
        hide: WORD,
        width: NUMBER,
        'indicator-style': WORD,
      },
    }),
  ],
  [
    'cat',
    reading({
      flags: 'AbEensTtuv',
      long: 'number number-nonblank show-all show-ends show-tabs show-nonprinting squeeze-blank',
    }),
  ],
  [
    'head',
    reading({
      flags: 'qvz',
      values: { n: NUMBER, c: NUMBER },
      long: 'quiet silent verbose zero-terminated',
      longValues: { lines: NUMBER, bytes: NUMBER },
      count: true,
    }),
  ],
  [
    'tail',
    reading({
      flags: 'qvz',
      values: { n: NUMBER, c: NUMBER },
      long: 'quiet silent verbose zero-terminated',
      longValues: { lines: NUMBER, bytes: NUMBER },
      count: true,
    }),
  ],
  ['wc', reading({ flags: 'clmwL', long: 'bytes chars lines words max-line-length' })],
  [
    'grep',
    reading({
      flags: 'cEFGHhIiLlnoqRrsvwxzPaTb',
      values: { e: WORD, f: PATH, m: NUMBER, A: NUMBER, B: NUMBER, C: NUMBER },
      long:
        'count extended-regexp fixed-strings basic-regexp perl-regexp with-filename no-filename ignore-case ' +
        'no-ignore-case files-with-matches files-without-match line-number only-matching quiet silent ' +
        'recursive dereference-recursive no-messages invert-match word-regexp line-regexp text null ' +
        'byte-offset initial-tab color colour',
      longValues: {
        regexp: WORD,
        file: PATH,
        'max-count': NUMBER,
        'after-context': NUMBER,
        'before-context': NUMBER,
        context: NUMBER,
        include: WORD,
        exclude: WORD,
        'exclude-dir': WORD,
        color: WORD,
        colour: WORD,
        'binary-files': WORD,
        directories: WORD,
        devices: WORD,
        label: WORD,
      },
      first: WORD,
      firstUnless: ['e', 'f', 'regexp', 'file'],
    }),
  ],
  [
    'tree',
    reading({
      flags: 'aAdfFghilnNpQrsStuvCD',
      values: { L: NUMBER, P: WORD, I: WORD },
      long: 'dirsfirst noreport gitignore prune',
      longValues: { filelimit: NUMBER },
    }),
  ],
  ['pwd', reading({ flags: 'LP', long: 'logical physical', operands: 0 })],
  [
    'file',
    reading({
      flags: 'bhiLkNnprs0',
      long: 'brief mime mime-type mime-encoding dereference no-dereference keep-going',
    }),
  ],
  [
    'stat',
    reading({
      flags: 'Lft',
      values: { c: WORD },
      long: 'dereference file-system terse',
      longValues: { format: WORD, printf: WORD },
    }),
  ],
  [
    'du',
    reading({
      flags: '0abcDHhkLlmPSsx',
      values: { d: NUMBER, B: WORD, t: WORD },
      long:
        'all apparent-size bytes total dereference human-readable si summarize one-file-system ' +
        'separate-dirs count-links null inodes',
      longValues: { 'max-depth': NUMBER, 'block-size': WORD, threshold: WORD, exclude: WORD },
    }),
  ],
]);

/**
 * What `find` is understood to be asked: each with the kind of its value, 0
 * when it takes none. Nothing that runs, deletes or writes a file is here.
 */
const READING_FIND = new Map<string, Kind | 0>();
for (const name of (
  '-empty -not -a -and -o -or -print -print0 -ls -prune -quit -depth -xdev -mount -readable -writable ' +
  '-executable -daystart -true -false -follow -noleaf'
).split(' ')) {
  READING_FIND.set(name, 0);
}
for (const name of (
  '-name -iname -path -ipath -wholename -iwholename -regex -iregex -type -size -mtime -mmin -atime -amin ' +
  '-ctime -cmin -user -group -perm -links -printf'
).split(' ')) {
  READING_FIND.set(name, WORD);
}
READING_FIND.set('-newer', PATH);
READING_FIND.set('-maxdepth', NUMBER);
READING_FIND.set('-mindepth', NUMBER);

/** Whether every word after the program's name is one the program is understood to take. */
function understood(program: Reading, words: Word[]): boolean {
  const end = words.length;
  // The first operand is kept: an option after it may still say the pattern, and then it is a path.
  let first: Word | null = null;
  let said = false;
  let options = true;
  let index = 1;
  while (index < end) {
    const word = words[index] as Word;
    const text = word.text;
    index++;
    const dashed = options && text.length > 1 && text.charCodeAt(0) === DASH;
    if (dashed && text.charCodeAt(1) === DASH) {
      if (text.length === 2) {
        options = false;
        continue;
      }
      if (word.wild !== null) {
        return false;
      }
      const equals = text.indexOf('=', 2);
      const name = equals < 0 ? text.slice(2) : text.slice(2, equals);
      const known = program.long.get(name) ?? 0;
      const kind = (known & 3) as Kind | 0;
      if (equals >= 0) {
        if (kind === 0 || !isKind(kind, text.slice(equals + 1), null)) {
          return false;
        }
      } else if ((known & ALONE) === 0) {
        if (kind === 0 || index >= end) {
          return false;
        }
        const value = words[index] as Word;
        if (!isKind(kind, value.text, value.wild)) {
          return false;
        }
        index++;
      }
      if (program.firstUnless !== null && program.firstUnless.has(name)) {
        said = true;
      }
    } else if (dashed) {
      if (word.wild !== null) {
        return false;
      }
      if (program.count) {
        let at = 1;
        while (at < text.length && isDigit(text.charCodeAt(at))) {
          at++;
        }
        if (at === text.length) {
          continue;
        }
      }
      for (let at = 1; at < text.length; at++) {
        const letter = text.charCodeAt(at);
        const known = letter < 128 ? (program.short[letter] as number) : 0;
        if (known === FLAG) {
          continue;
        }
        if (known === 0) {
          return false;
        }
        const kind = known as Kind;
        if (at + 1 < text.length) {
          if (!isKind(kind, text.slice(at + 1), null)) {
            return false;
          }
        } else {
          if (index >= end) {
            return false;
          }
          const value = words[index] as Word;
          if (!isKind(kind, value.text, value.wild)) {
            return false;
          }
          index++;
        }
        if (program.firstUnless !== null && program.firstUnless.has(text.charAt(at))) {
          said = true;
        }
        break;
      }
    } else if (program.operands === 0) {
      return false;
    } else if (first === null) {
      first = word;
    } else if (!isKind(program.operands, text, word.wild)) {
      return false;
    }
  }
  if (first === null) {
    return true;
  }
  const kind = program.first !== 0 && !said ? program.first : program.operands;
  return kind !== 0 && isKind(kind, first.text, first.wild);
}

/** A word `find` reads as a parenthesis or a negation. */
const groups = (text: string): boolean => text === '(' || text === ')' || text === '!';

/** Whether what `find` is given is start points in the workspace and tests that only read. */
function findReads(words: Word[]): boolean {
  const end = words.length;
  let index = 1;
  while (index < end) {
    const word = words[index] as Word;
    if (word.wild !== null || (word.text !== '-H' && word.text !== '-L' && word.text !== '-P')) {
      break;
    }
    index++;
  }
  while (index < end) {
    const word = words[index] as Word;
    if (word.text.charCodeAt(0) === DASH || groups(word.text)) {
      break;
    }
    if (!inside(word.text, word.wild)) {
      return false;
    }
    index++;
  }
  while (index < end) {
    const word = words[index] as Word;
    index++;
    if (word.quoted && groups(word.text)) {
      continue;
    }
    if (word.wild !== null) {
      return false;
    }
    const kind = READING_FIND.get(word.text);
    if (kind === undefined) {
      return false;
    }
    if (kind === 0) {
      continue;
    }
    if (index >= end) {
      return false;
    }
    const value = words[index] as Word;
    if (!isKind(kind, value.text, value.wild)) {
      return false;
    }
    index++;
  }
  return true;
}

/** The programs of the list with an option that writes, deletes or runs: a file's own name may be one. */
const ACTING_BY_OPTION = new Set(['find', 'tree', 'file']);

/** Whether a command line only reads the workspace (see the module): every word understood, or false. */
export function readsOnly(command: string | null | undefined): boolean {
  if (typeof command !== 'string') {
    return false;
  }
  const words = wordsOf(command);
  if (words === null || words.length === 0) {
    return false;
  }
  const name = words[0] as Word;
  if (name.quoted || name.wild !== null) {
    return false;
  }
  // `find ?delete` is also the file named `-delete`; `./*` is no option.
  if (ACTING_BY_OPTION.has(name.text) && words.some(word => word.wild !== null && word.wild[0] === 0)) {
    return false;
  }
  if (name.text === 'find') {
    return findReads(words);
  }
  const program = READING_PROGRAMS.get(name.text);
  return program !== undefined && understood(program, words);
}
