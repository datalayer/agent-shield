/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * What an agent does when it calls a tool: its Rules, in four behaviours, as
 * `agent_shield.rules` decides it in Python.
 *
 * A rule is written in a person's words — *ask me before it sends anything* —
 * and applies to what a tool does: a class of action (read, write, send, buy,
 * delete, publish, execute) or named tools. The classes are a catalogue's,
 * written on every tool by somebody who looked; a tool nobody classed is
 * unknown, and unknown is the most restricted.
 *
 * The decision (`decisionFor`), in order:
 *
 * 1. a tool of a server the agent is not connected to, or that its connection
 *    leaves out (`only`), is left to the person: an agent reaches nothing it
 *    does not name;
 * 2. a tool that can act, on a connection that only reads, is left to the
 *    person — and so is a tool nobody classed: unknown is taken to write;
 * 3. a rule that names the tool decides what the tool does of its own — and
 *    what the arguments of the call make it do *besides* is still decided by
 *    its class: *label a message: do it* does not become *trash it: do it*;
 * 4. a tool nobody classed is left to the person;
 * 5. otherwise each of its classes is decided by the rule on that class — the
 *    strictest, of several — or, with no rule, reading is done and
 *    anything that acts waits for a person — and the most restricted wins;
 * 6. a tool of the host's own that its catalogue marks to ask first
 *    (`ActionTables.asksFirst`) asks first where step 5 would do it: only a
 *    rule that names it lets it go unasked.
 *
 * Before any call, the first two steps decide what the agent is *given*
 * (`gives`). A conversation's switches only take tools away (`enabledTools`).
 *
 * The engine is pure and owns no catalogue: the host passes the action tables
 * (`ActionTables`) and the agent (`RulesSpec`). `tests/fixtures/rules_cases.json`
 * is what this file and the Python engine have to agree on. A rule that cannot
 * be read (an unknown behaviour) throws `RuleError`: whoever decides a call
 * refuses it.
 *
 * Nothing is kept between calls and nothing is copied that can be read where
 * it is: a decision's `classes` may be the catalogue's own array, so it is
 * read, never changed. Patterns are matched character by character, without
 * a regular expression. Framework-free.
 */

import { ACTION_CLASSES, type ActionClass } from './policy.js';

/** The arguments of a tool call. */
export type ToolArguments = Readonly<Record<string, unknown>>;

/** When the arguments of a call make a tool do more than its own classes. */
export interface Condition {
  argument: string;
  equals?: readonly unknown[];
  includes?: readonly unknown[];
  classes?: readonly string[];
}

/** What the tools of one MCP server do, as a catalogue says it. */
export interface ServerActions {
  /** What a tool the catalogue does not name does; empty when nobody said. */
  default?: readonly string[];
  /** The classes of each tool, by its name or by a pattern (`get_*`). */
  tools: Readonly<Record<string, readonly string[]>>;
  conditions?: Readonly<Record<string, readonly Condition[]>>;
  /** The argument of a tool that carries what it sends. */
  signs?: Readonly<Record<string, string>>;
}

/** Where a call of a tool that forwards mail says what it forwards, from where, and to whom. */
export interface Forwarding {
  /** The argument naming the message forwarded; a call without it does not forward. */
  message: string;
  /** The argument holding the address of the mailbox it sends from. */
  mailbox: string;
  /** The arguments holding its recipients. */
  recipients: readonly string[];
}

/** The catalogue a host passes in: what every tool it knows does. */
export interface ActionTables {
  /** What the tools of each MCP server do, by server id. */
  servers?: Readonly<Record<string, ServerActions>>;
  /** What each tool of the host's own catalogue does, by id. */
  backend?: Readonly<Record<string, readonly string[]>>;
  /** The tools that forward a message, by `server.tool`. */
  forwarding?: Readonly<Record<string, Forwarding>>;
  /** The tools of the host's own catalogue marked to ask first, by id. */
  asksFirst?: readonly string[];
}

/** An agent's connection to an MCP server. */
export interface Connection {
  /** The server, `id` or `id:version`. */
  server: string;
  /** `read` for a connection that only reads; anything else writes. */
  access?: string;
  /** The tools it reaches, by name or pattern; all of them when empty. */
  only?: readonly string[];
}

/** One rule of an agent, in its author's words. */
export interface RuleSpec {
  action: string;
  /** Classes of action, or tools as `server.tool` or a catalogue id. */
  appliesTo: readonly string[];
  behaviour: string;
}

/** What the engine reads of an agent: its rules, its connections, its own tools. */
export interface RulesSpec {
  rules: readonly RuleSpec[];
  mcpServers: readonly Connection[];
  /** The tools the agent brings itself, each with what it says it does. */
  ownTools?: Readonly<Record<string, readonly string[]>>;
}

/** A rule that cannot be read: nothing is decided from it. */
export class RuleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RuleError';
  }
}

export const DO_IT = 'do_it';
export const IF_ASKED = 'if_asked';
export const ASK_FIRST = 'ask_first';
export const LEAVE_TO_ME = 'leave_to_me';
export type Behaviour = typeof DO_IT | typeof IF_ASKED | typeof ASK_FIRST | typeof LEAVE_TO_ME;

/** The four behaviours, from the freest to the most restricted. */
export const BEHAVIOURS: readonly Behaviour[] = [DO_IT, IF_ASKED, ASK_FIRST, LEAVE_TO_ME];

export const READ = 'read';

/**
 * What an agent does about a class no rule of its own covers. Reading needs
 * no rule; anything that acts waits for a person: never `do_it`.
 */
export const DEFAULT_BEHAVIOURS: Readonly<Record<ActionClass, Behaviour>> = Object.fromEntries(
  ACTION_CLASSES.map(item => [item, item === READ ? DO_IT : ASK_FIRST])
) as Record<ActionClass, Behaviour>;

/** Why a call was decided as it was. */
export const NOT_CONNECTED = 'not_connected';
export const LEFT_OUT = 'left_out';
export const READ_ONLY = 'read_only';
export const RULE_ON_TOOL = 'rule_on_tool';
export const UNCLASSED = 'unclassed';
export const RULE_ON_CLASS = 'rule_on_class';
export const BY_DEFAULT = 'default';
/** The host's catalogue marks the tool to ask first, and no rule names it. */
export const MARKED = 'marked';
/** A rule a person added to the running session tightened it. */
export const SESSION_RULE = 'session_rule';
export type Because =
  | typeof NOT_CONNECTED
  | typeof LEFT_OUT
  | typeof READ_ONLY
  | typeof RULE_ON_TOOL
  | typeof UNCLASSED
  | typeof RULE_ON_CLASS
  | typeof BY_DEFAULT
  | typeof MARKED
  | typeof SESSION_RULE;

/** Where each class stands in `ACTION_CLASSES`, and each behaviour in `BEHAVIOURS`: built once. */
const CLASS_AT = new Map<string, number>(ACTION_CLASSES.map((item, at) => [item, at]));
const RANK = new Map<string, number>(BEHAVIOURS.map((item, at) => [item, at]));
/** The rank of the default behaviour of each class, in the order of `ACTION_CLASSES`. */
const DEFAULT_RANK: readonly number[] = ACTION_CLASSES.map(item => RANK.get(DEFAULT_BEHAVIOURS[item]) as number);

const NONE: readonly string[] = [];

const VERBS: Readonly<Record<string, string>> = {
  read: 'read',
  write: 'create or change things',
  send: 'send',
  buy: 'buy',
  delete: 'delete',
  publish: 'share or publish',
  execute: 'run a command or code',
};

const SAYS: Readonly<Record<Behaviour, string>> = {
  do_it: 'do it',
  if_asked: 'do it if you asked',
  ask_first: 'ask you first',
  leave_to_me: 'leave it to you',
};

const has = Object.prototype.hasOwnProperty;

/** What a record holds under a key of its own: never what every object inherits. */
function own<T>(record: Readonly<Record<string, T>> | undefined, key: string): T | undefined {
  return record !== undefined && has.call(record, key) ? record[key] : undefined;
}

/** A value as Python's `repr` writes a word, for the sentences that quote one. */
function quoted(value: unknown): string {
  if (typeof value !== 'string') {
    return String(value);
  }
  const mark = value.includes("'") && !value.includes('"') ? '"' : "'";
  let text = '';
  for (const character of value) {
    if (character === '\\' || character === mark) {
      text += `\\${character}`;
    } else if (character === '\n') {
      text += '\\n';
    } else if (character === '\r') {
      text += '\\r';
    } else if (character === '\t') {
      text += '\\t';
    } else {
      text += character;
    }
  }
  return `${mark}${text}${mark}`;
}

/** What Python's `str.strip` takes off, which is not quite what `trim` does. */
const isSpace = (code: number): boolean =>
  code <= 0x20
    ? (code >= 0x09 && code <= 0x0d) || code >= 0x1c
    : code >= 0x85 &&
      (code === 0x85 ||
        code === 0xa0 ||
        code === 0x1680 ||
        (code >= 0x2000 && code <= 0x200a) ||
        code === 0x2028 ||
        code === 0x2029 ||
        code === 0x202f ||
        code === 0x205f ||
        code === 0x3000);

/** A text without the spaces at its ends, as Python's `str.strip` leaves it: the text itself when it has none. */
function stripped(text: string): string {
  let from = 0;
  let to = text.length;
  while (from < to && isSpace(text.charCodeAt(from))) {
    from++;
  }
  while (to > from && isSpace(text.charCodeAt(to - 1))) {
    to--;
  }
  return from === 0 && to === text.length ? text : text.slice(from, to);
}

/** The id of a reference, `id` or `id:version`. */
function idOf(ref: string): string {
  const at = ref.lastIndexOf(':');
  return at > 0 && ref.indexOf('.', at + 1) >= 0 ? ref.slice(0, at) : ref;
}

const SERVER = /^[A-Za-z0-9_-]+/;
/** What stands between a server's id and the dot before its tool, after the `:`. */
const NUMBERS = /\p{Nd}+(?:\.\p{Nd}+)*/uy;
/** A version at the end of a reference. */
const VERSION = /:\p{Nd}+(?:\.\p{Nd}+)*$/u;

/**
 * A tool reference as [server, tool]: `tavily.tavily_search`, the server with
 * or without its version (`mail:0.0.1.send_message`), or a tool id alone,
 * where the server is null. The server ends at the first dot, or at the one
 * after its version; what follows is the tool, whatever it is written with.
 */
export function splitRef(ref: string): [string | null, string] {
  const server = SERVER.exec(ref)?.[0];
  if (server !== undefined) {
    let dot = server.length;
    if (ref.charAt(dot) === ':') {
      NUMBERS.lastIndex = dot + 1;
      if (NUMBERS.test(ref)) {
        dot = NUMBERS.lastIndex;
        if (dot < ref.length && ref.charAt(dot) !== '.') {
          // `mail:1.2.3x`: the last number is the start of the tool's name.
          dot = ref.lastIndexOf('.', dot);
        }
      }
    }
    if (dot >= 0 && dot < ref.length - 1 && ref.charAt(dot) === '.') {
      return [server, ref.slice(dot + 1)];
    }
  }
  return [null, idOf(ref)];
}

/** Whether a reference that reads as no `server.tool` is written as one: its server cannot be checked. */
const ofNoServer = (ref: string): boolean => ref.replace(VERSION, '').includes('.');

/** A reference read once: its server (null for a tool id alone), its tool, and the two as they are compared. */
type Ref = readonly [server: string | null, name: string, wanted: string];

/**
 * The references already read, by their text. Reading one is a pure function
 * of its text, and the same few are read at every call; kept, their parts are
 * the same strings each time, which is what makes the catalogue's lookups
 * fast. Emptied when it holds `REFS_KEPT`, so it never grows past that.
 */
const REFS = new Map<string, Ref>();
const REFS_KEPT = 2048;

function refOf(ref: string): Ref {
  let read = REFS.get(ref);
  if (read === undefined) {
    const [server, name] = splitRef(ref);
    read = [server, name, server === null ? name : `${server}.${name}`];
    if (REFS.size >= REFS_KEPT) {
      REFS.clear();
    }
    REFS.set(ref, read);
  }
  return read;
}

/** Whether a tool name is a pattern: it stands for several. */
export function isPattern(name: string): boolean {
  return name.includes('*') || name.includes('?');
}

/** How many code units the character at a place takes: two for one outside the basic plane. */
const unitsAt = (text: string, at: number): number => {
  const code = text.charCodeAt(at);
  if (code >= 0xd800 && code <= 0xdbff && at + 1 < text.length) {
    const next = text.charCodeAt(at + 1);
    return next >= 0xdc00 && next <= 0xdfff ? 2 : 1;
  }
  return 1;
};

/**
 * Whether a name matches a pattern: `*` is any run of characters, `?` any one.
 *
 * Nothing else is special — no bracket expressions — and case counts: the
 * same pattern means the same thing here and in Python. Read in one pass,
 * going back only to the last `*`.
 */
export function matches(name: string, pattern: string): boolean {
  const names = name.length;
  const patterns = pattern.length;
  let n = 0;
  let p = 0;
  let star = -1;
  let mark = 0;
  while (n < names) {
    if (p < patterns) {
      const code = pattern.charCodeAt(p);
      if (code === 42) {
        star = p++;
        mark = n;
        continue;
      }
      if (code === 63) {
        n += unitsAt(name, n);
        p++;
        continue;
      }
      if (code === name.charCodeAt(n)) {
        n++;
        p++;
        continue;
      }
    }
    if (star < 0) {
      return false;
    }
    mark += unitsAt(name, mark);
    n = mark;
    p = star + 1;
  }
  while (p < patterns && pattern.charCodeAt(p) === 42) {
    p++;
  }
  return p === patterns;
}

/**
 * Whether a value is one every reader compares the same way: a word, true or
 * false, or a number that is finite and — when it is whole — held exactly.
 */
export function isComparable(value: unknown): boolean {
  if (typeof value === 'string' || typeof value === 'boolean') {
    return true;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value));
  }
  if (typeof value === 'bigint') {
    return value <= BigInt(Number.MAX_SAFE_INTEGER) && value >= -BigInt(Number.MAX_SAFE_INTEGER);
  }
  return false;
}

/** Whether an argument's value is the one a condition names; words whatever their case. */
function same(value: unknown, wanted: unknown): boolean {
  if (typeof value === 'string' && typeof wanted === 'string') {
    return value === wanted || stripped(value).toLowerCase() === stripped(wanted).toLowerCase();
  }
  if (typeof value === 'string' || typeof wanted === 'string') {
    return false;
  }
  if (typeof value === 'boolean' || typeof wanted === 'boolean') {
    return value === wanted;
  }
  // A number no reader holds exactly is equal to nothing.
  return isComparable(value) && isComparable(wanted) && Number(value) === Number(wanted);
}

function sameAsAny(value: unknown, wanted: readonly unknown[]): boolean {
  for (let at = 0; at < wanted.length; at++) {
    if (same(value, wanted[at])) {
      return true;
    }
  }
  return false;
}

/** Whether the arguments of a call make a condition true. */
export function conditionHolds(condition: Condition, args: ToolArguments): boolean {
  if (!has.call(args, condition.argument)) {
    return false;
  }
  const value = args[condition.argument];
  const equals = condition.equals;
  if (equals !== undefined && equals.length > 0 && sameAsAny(value, equals)) {
    return true;
  }
  const includes = condition.includes;
  if (includes !== undefined && includes.length > 0) {
    if (Array.isArray(value) || value instanceof Set) {
      for (const item of value) {
        if (sameAsAny(item, includes)) {
          return true;
        }
      }
      return false;
    }
    return sameAsAny(value, includes);
  }
  return false;
}

/** The entry that answers for a tool of a server: its name, else the first pattern it matches, else null. */
function entryOf(actions: ServerActions, name: string): string | null {
  const tools = actions.tools;
  if (has.call(tools, name)) {
    return name;
  }
  for (const pattern in tools) {
    if (has.call(tools, pattern) && isPattern(pattern) && matches(name, pattern)) {
      return pattern;
    }
  }
  return null;
}

/** A tool's own classes with what its conditions add: all of them without arguments, those that hold with. */
function withConditions(
  base: readonly string[],
  conditions: readonly Condition[] | undefined,
  args: ToolArguments | null | undefined
): readonly string[] {
  if (conditions === undefined) {
    return base;
  }
  let classes: string[] | null = null;
  for (let at = 0; at < conditions.length; at++) {
    const condition = conditions[at] as Condition;
    const adds = condition.classes;
    if (adds === undefined || (args != null && !conditionHolds(condition, args))) {
      continue;
    }
    for (let each = 0; each < adds.length; each++) {
      const item = adds[each] as string;
      if (!(classes ?? base).includes(item)) {
        (classes ??= base.slice()).push(item);
      }
    }
  }
  return classes ?? base;
}

/** The mail addresses of one argument's text, added to a list; false when the text cannot be read. */
function addressesIn(text: string, found: string[]): boolean {
  const end = text.length;
  let bare = '';
  let angled: string | null = null;
  const keep = (): void => {
    const address = stripped(angled ?? bare).toLowerCase();
    if (address.includes('@')) {
      found.push(address);
    }
    bare = '';
    angled = null;
  };
  // The closing quote of a quoted word, a backslash taking the character after it; -1 when it never closes.
  const closing = (from: number): number => {
    for (let at = from + 1; at < end; at++) {
      const character = text.charAt(at);
      if (character === '\\') {
        at++;
      } else if (character === '"') {
        return at;
      }
    }
    return -1;
  };
  let index = 0;
  while (index < end) {
    const character = text.charAt(index);
    if (character === '"') {
      const close = closing(index);
      if (close < 0) {
        return false;
      }
      bare += text.slice(index, close + 1);
      index = close + 1;
    } else if (character === '(') {
      // A comment, which may hold others.
      let depth = 1;
      index++;
      while (index < end && depth > 0) {
        const inside = text.charAt(index);
        if (inside === '\\') {
          index++;
        } else if (inside === '(') {
          depth++;
        } else if (inside === ')') {
          depth--;
        }
        index++;
      }
      if (depth > 0) {
        return false;
      }
    } else if (character === '<') {
      let close = index + 1;
      let inner = '';
      while (close < end && text.charAt(close) !== '>') {
        if (text.charAt(close) === '"') {
          const quote = closing(close);
          if (quote < 0) {
            return false;
          }
          inner += text.slice(close, quote + 1);
          close = quote + 1;
        } else {
          if (text.charAt(close) !== ' ' && text.charAt(close) !== '\t') {
            inner += text.charAt(close);
          }
          close++;
        }
      }
      if (close >= end) {
        return false;
      }
      // A route before the address (`@a,@b:ana@example.com`) is not the address.
      const route = inner.startsWith('@') ? inner.indexOf(':') : -1;
      angled = route < 0 ? inner : inner.slice(route + 1);
      index = close + 1;
    } else if (character === ',' || character === ';') {
      keep();
      index++;
    } else if (character === ':') {
      // The name of a group: its members follow.
      bare = '';
      index++;
    } else {
      if (character !== ' ' && character !== '\t' && character !== '\n' && character !== '\r') {
        bare += character;
      }
      index++;
    }
  }
  keep();
  return true;
}

/**
 * The mail addresses an argument holds — one, several separated by commas, or
 * a list — in lower case. A name before an address in angle brackets, quoted
 * words, comments in parentheses and groups are read. A text with a quote, a
 * comment or a bracket left open is kept whole as one address when it holds
 * an `@`: its domain is then nobody's, and a forward to it is one outside.
 */
export function addresses(value: unknown): string[] {
  const found: string[] = [];
  const items: readonly unknown[] = Array.isArray(value) ? value : [value];
  for (const item of items) {
    if (typeof item !== 'string' || stripped(item) === '') {
      continue;
    }
    const before = found.length;
    if (!addressesIn(item, found)) {
      found.length = before;
      if (item.includes('@')) {
        found.push(stripped(item).toLowerCase());
      }
    }
  }
  return found;
}

/** The domain of a mail address, in lower case. */
export function domainOf(address: string): string {
  return stripped(address.slice(address.lastIndexOf('@') + 1)).toLowerCase();
}

/** Whether an argument says something: Python's truth of it, then its text. */
function says(value: unknown): boolean {
  if (value === undefined || value === null || value === false || value === 0 || value === '') {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.keys(value).length > 0;
  }
  return stripped(String(value)) !== '';
}

const AN_ADDRESS = '[^\\s<>,;:"()\\[\\]\\\\@]+@[^\\s<>,;:"()\\[\\]\\\\@]+';
/** One recipient, up to the next: an address, or a name and its address in angle brackets. */
const RECIPIENT = new RegExp(
  `[ \\t\\r\\n]*(?:(?:(?:"[^"\\\\]*"[ \\t\\r\\n]*|[^"@<>,;()\\\\ \\t\\r\\n][^"@<>,;()\\\\]*)?<(${AN_ADDRESS})>|(${AN_ADDRESS}))[ \\t\\r\\n]*)?(?:[,;]|$)`,
  'y'
);

/**
 * Whether every recipient an argument holds is of a domain. False for
 * anything not read for sure: programs read a comment, a bracket left open or
 * two addresses side by side each their own way.
 */
function allInside(value: unknown, domain: string): boolean {
  if (!says(value)) {
    return true;
  }
  for (const item of Array.isArray(value) ? (value as unknown[]) : [value]) {
    if (typeof item !== 'string') {
      return false;
    }
    let at = 0;
    while (at < item.length) {
      RECIPIENT.lastIndex = at;
      const read = RECIPIENT.exec(item);
      if (read === null) {
        return false;
      }
      const address = read[1] ?? read[2];
      if (address !== undefined && domainOf(address) !== domain) {
        return false;
      }
      at = RECIPIENT.lastIndex;
    }
  }
  return true;
}

function forwardsOut(forwarding: Forwarding | undefined, args: ToolArguments): boolean {
  if (forwarding === undefined || !says(own(args, forwarding.message))) {
    return false;
  }
  const home = addresses(own(args, forwarding.mailbox))[0];
  if (home === undefined) {
    return true;
  }
  const domain = domainOf(home);
  for (const name of forwarding.recipients) {
    if (!allInside(own(args, name), domain)) {
      return true;
    }
  }
  return false;
}

/**
 * Whether a call forwards a message to somebody outside the organization.
 *
 * The organization is the domain of the mailbox the call sends from. Fails
 * closed: a forward that does not say its mailbox is outside, and so is one
 * to recipients that cannot be read for sure. A reply is not a forward.
 */
export function forwardsOutside(server: string, toolName: string, args: ToolArguments, tables: ActionTables): boolean {
  return forwardsOut(own(tables.forwarding, `${server}.${toolName}`), args);
}

/**
 * The classes of a tool, by reference; empty when nobody classed it.
 *
 * With the arguments of a call, the classes of that call. Without them,
 * everything the tool can do: nobody said what it is asked. A forward outside
 * the organization is told from the call (`forwardsOutside`): it publishes
 * besides sending.
 */
export function classesOf(ref: string, tables: ActionTables, args?: ToolArguments | null): string[] {
  const [server, name] = splitRef(ref);
  if (server === null) {
    return [...(own(tables.backend, name) ?? NONE)];
  }
  const actions = own(tables.servers, server);
  if (actions === undefined) {
    return [];
  }
  const entry = entryOf(actions, name);
  const classes =
    entry === null
      ? [...(actions.default ?? NONE)]
      : [...withConditions(actions.tools[entry] as readonly string[], own(actions.conditions, entry), args)];
  if (
    args != null &&
    classes.length > 0 &&
    !classes.includes('publish') &&
    forwardsOut(own(tables.forwarding, `${server}.${name}`), args)
  ) {
    classes.push('publish');
  }
  return classes;
}

/**
 * The argument of a server's tool that carries what it sends, which is signed
 * with the agent's byline; empty when the catalogue names none — a tool of
 * the host's own, or one that reads.
 *
 * Answered by the entry that answers for the tool's classes: its name, else
 * the first pattern it matches.
 */
export function signsOf(ref: string, tables: ActionTables): string {
  const [server, name] = splitRef(ref);
  const actions = server === null ? undefined : own(tables.servers, server);
  if (actions === undefined) {
    return '';
  }
  const entry = entryOf(actions, name);
  return entry === null ? '' : (own(actions.signs, entry) ?? '');
}

/** Whether a tool only reads. An unknown tool — no class — does not. */
export function isReadOnly(classes: readonly string[]): boolean {
  for (let at = 0; at < classes.length; at++) {
    if (classes[at] !== READ) {
      return false;
    }
  }
  return classes.length > 0;
}

/** A class that is not one of the Shield's: nothing is decided from it. */
const unknownClass = (tool: string, item: unknown): RuleError =>
  new RuleError(`\`${tool}\` is classed ${quoted(item)}, which is not one of ${ACTION_CLASSES.join(', ')}.`);

/** Where a behaviour stands among the four, or a `RuleError` for anything else. */
function rankOf(behaviour: string): number {
  const rank = RANK.get(behaviour);
  if (rank === undefined) {
    throw new RuleError(`${quoted(behaviour)} is not one of ${BEHAVIOURS.join(', ')}.`);
  }
  return rank;
}

/** The most restricted of several behaviours. */
export function strictest(behaviours: readonly string[]): Behaviour {
  if (behaviours.length === 0) {
    throw new RuleError('The most restricted of no behaviour is none.');
  }
  let worst = 0;
  for (let at = 0; at < behaviours.length; at++) {
    const rank = rankOf(behaviours[at] as string);
    if (rank > worst) {
      worst = rank;
    }
  }
  return BEHAVIOURS[worst] as Behaviour;
}

/** Whether a connection's server, `id` or `id:version`, is this one: `idOf` of it, compared where it is. */
function isServer(ref: string, server: string): boolean {
  if (ref.length === server.length) {
    return ref === server && idOf(ref) === ref;
  }
  const at = server.length;
  return (
    ref.length > at &&
    at > 0 &&
    ref.charCodeAt(at) === 58 &&
    ref.startsWith(server) &&
    ref.indexOf(':', at + 1) < 0 &&
    ref.indexOf('.', at + 1) >= 0
  );
}

/** The agent's connection to a server, or undefined. */
function connectionTo(spec: RulesSpec, server: string): Connection | undefined {
  const connections = spec.mcpServers;
  for (let at = 0; at < connections.length; at++) {
    const connection = connections[at] as Connection;
    if (isServer(connection.server, server)) {
      return connection;
    }
  }
  return undefined;
}

/** Whether a connection lets the agent use a tool of its server. */
function reaches(connection: Connection, toolName: string): boolean {
  const only = connection.only;
  if (only === undefined || only.length === 0) {
    return true;
  }
  for (let at = 0; at < only.length; at++) {
    if (matches(toolName, only[at] as string)) {
      return true;
    }
  }
  return false;
}

/**
 * Whether the agent is given a tool of a server: its connection's level.
 *
 * A connection gives the tools of its server it reaches (`only`); one that
 * only reads gives only the tools that only read — what a tool does is its
 * action class, and a tool nobody classed is taken to write, so a read
 * connection does not give it. A tool of a server the agent is not connected
 * to is not given.
 *
 * @throws When `tool` names no server: a catalogue tool is given by the
 *   spec's tools, not by a connection.
 */
export function gives(spec: RulesSpec, tool: string, tables: ActionTables): boolean {
  const [server, name] = splitRef(tool);
  if (server === null) {
    throw new Error(`\`${tool}\` is not a tool of a server (\`server.tool\`).`);
  }
  const connection = connectionTo(spec, server);
  if (connection === undefined || !reaches(connection, name)) {
    return false;
  }
  return connection.access !== READ || isReadOnly(classesOf(`${server}.${name}`, tables));
}

/** Whether what a rule applies to is this tool, versions aside. */
function names(target: string, wanted: string): boolean {
  if (target === wanted) {
    return true;
  }
  // Without a version, a target is already written as it is compared.
  if (!target.includes(':')) {
    return false;
  }
  return refOf(target)[2] === wanted;
}

/** How strict the rule at a place is, once read. */
const rankAt = (rules: readonly RuleSpec[], at: number): number => RANK.get((rules[at] as RuleSpec).behaviour) as number;

/**
 * Every rule read once: the rule read for each class is written in `ruling`
 * (by its place in `ACTION_CLASSES`), and the rule read for the tool, of
 * those that name it, is returned by its place, -1 when none does.
 *
 * Of several rules on one class, or on one tool, the **strictest** is the one
 * read, wherever it is written, here as in the policy the Rules are read
 * into; of two as strict, the first.
 */
function readRules(spec: RulesSpec, wanted: string | null, ruling: number[]): number {
  const rules = spec.rules;
  let named = -1;
  for (let at = 0; at < rules.length; at++) {
    const rule = rules[at] as RuleSpec;
    const rank = RANK.get(rule.behaviour);
    if (rank === undefined) {
      throw new RuleError(
        `The rule “${rule.action}” says ${quoted(rule.behaviour)}, which is not one of ${BEHAVIOURS.join(', ')}.`
      );
    }
    const targets = rule.appliesTo;
    for (let each = 0; each < targets.length; each++) {
      const target = targets[each] as string;
      const place = CLASS_AT.get(target);
      if (place !== undefined) {
        const before = ruling[place] as number;
        if (before < 0 || rank > rankAt(rules, before)) {
          ruling[place] = at;
        }
      } else if (wanted !== null && (named < 0 || rank > rankAt(rules, named)) && names(target, wanted)) {
        named = at;
      }
    }
  }
  return named;
}

/** No rule read yet, for each class. */
const NO_RULES: readonly number[] = ACTION_CLASSES.map(() => -1);
const noRules = (): number[] => NO_RULES.slice();

/**
 * Which of the classes from `from` on is the most restricted, among those more
 * restricted than `over`: its place in `classes`, or -1. Of two as restricted,
 * the one a rule said: the reason names it.
 */
function deciding(
  classes: readonly string[],
  from: number,
  over: number,
  ruling: readonly number[],
  rules: readonly RuleSpec[]
): number {
  let found = -1;
  let worst = over;
  let said = false;
  for (let at = from; at < classes.length; at++) {
    const place = CLASS_AT.get(classes[at] as string) as number;
    const ruled = ruling[place] as number;
    const rule = ruled >= 0 ? (rules[ruled] as RuleSpec) : undefined;
    const rank = rule !== undefined ? (RANK.get(rule.behaviour) as number) : (DEFAULT_RANK[place] as number);
    const itsRule = rule !== undefined && rule.action !== '';
    if (found < 0 ? rank > over : rank > worst || (rank === worst && itsRule && !said)) {
      found = at;
      worst = rank;
      said = itsRule;
    }
  }
  return found;
}

/** The decision as a sentence a person reads. */
export function decisionSentence(decision: {
  behaviour: Behaviour;
  tool: string;
  classes: readonly string[];
  because: string;
  rule?: string;
}): string {
  const { tool, classes, because, rule } = decision;
  if (because === NOT_CONNECTED) {
    return `The agent is not connected to what \`${tool}\` belongs to.`;
  }
  if (because === LEFT_OUT) {
    return `The agent's connection leaves \`${tool}\` out.`;
  }
  if (because === READ_ONLY && classes.length === 0) {
    return `Nobody has said what \`${tool}\` does, and the connection only reads.`;
  }
  if (because === UNCLASSED) {
    return `Nobody has said what \`${tool}\` does, so it is left to you.`;
  }
  if (because === MARKED) {
    return `\`${tool}\` is marked to ask first, and no rule names it: ask you first.`;
  }
  let does = '';
  for (let at = 0; at < classes.length; at++) {
    const item = classes[at] as string;
    does += (at > 0 ? ' and ' : '') + (own(VERBS, item) ?? item);
  }
  if (because === READ_ONLY) {
    return `\`${tool}\` can ${does}, and the connection only reads.`;
  }
  const said = SAYS[decision.behaviour];
  if (because === SESSION_RULE && rule) {
    return `Your rule for this session “${rule}”: ${said}.`;
  }
  if (rule) {
    return `Your rule “${rule}”: ${said}.`;
  }
  return `\`${tool}\` can ${does}, and no rule covers that: ${said}.`;
}

/** What an agent does about a tool call, and why. */
export class RuleDecision {
  constructor(
    /** `do_it`, `if_asked`, `ask_first` or `leave_to_me`. */
    readonly behaviour: Behaviour,
    /** The tool, as `server.tool` or a catalogue id. */
    readonly tool: string,
    /** What the call does: its classes of action. Read, never changed: it may be the catalogue's own list. */
    readonly classes: readonly ActionClass[],
    /** Which step decided: one of the reasons above. */
    readonly because: Because,
    /** The rule that decided, in its author's words; empty when none did. */
    readonly rule: string = ''
  ) {}

  /** The decision as a sentence a person reads; written when it is asked for. */
  get sentence(): string {
    return decisionSentence(this);
  }
}

/** What `decisionFor` may be told about the call. */
export interface DecisionOptions {
  /** The arguments of the call: the decision is then for that call. Without them it is for the worst the tool can do. */
  arguments?: ToolArguments | null;
  /** The tool's classes, when the catalogue does not know it; a tool met at run time is given none. */
  classes?: readonly string[] | null;
  /**
   * With `classes` given, what the arguments of this call make the tool do more than its own (a post that
   * notifies everyone publishes): decided by its class even under a rule that names the tool.
   */
  besides?: readonly string[] | null;
}

/**
 * What an agent does when it calls a tool, and why.
 *
 * `tool` is `server.tool` for a tool of an MCP server, the id of a tool of
 * the host's catalogue, or the name of one of the agent's own tools. Its
 * classes are the catalogue's — or, for its own, what it says it does —
 * unless given; a tool met at run time that the catalogue does not know is
 * given none, and is left to the person.
 *
 * @throws RuleError for a rule whose behaviour is not one of the four, or a
 *   class that is not one of the Shield's: nothing is decided from it.
 */
export function decisionFor(spec: RulesSpec, tool: string, tables: ActionTables, options?: DecisionOptions): RuleDecision {
  const [server, name, wanted] = refOf(tool);
  const args = options?.arguments;
  const ownTool = server === null ? own(spec.ownTools, name) : undefined;
  const given = options?.classes ?? ownTool;
  // What the tool does of its own is the start of `doing`, up to `ownCount`; what the call adds comes after.
  let doing: readonly string[];
  let ownCount: number;
  // Everything the tool can do. With the arguments of a call it is written only when it is read: the
  // tool's own classes with what every condition adds.
  let possible: readonly string[] | null;
  let conditions: readonly Condition[] | undefined;
  if (given != null) {
    const more = options?.besides?.filter(item => !given.includes(item));
    doing = possible = more?.length ? [...given, ...more] : given;
    ownCount = given.length;
  } else if (server === null) {
    doing = possible = own(tables.backend, name) ?? NONE;
    ownCount = doing.length;
  } else {
    const actions = own(tables.servers, server);
    const entry = actions === undefined ? null : entryOf(actions, name);
    const base = entry === null ? (actions?.default ?? NONE) : ((actions as ServerActions).tools[entry] as readonly string[]);
    conditions = entry === null ? undefined : own((actions as ServerActions).conditions, entry);
    ownCount = base.length;
    if (args == null) {
      doing = possible = withConditions(base, conditions, undefined);
    } else {
      doing = withConditions(base, conditions, args);
      possible = conditions === undefined ? base : null;
      if (doing.length > 0 && !doing.includes('publish') && forwardsOut(own(tables.forwarding, wanted), args)) {
        doing = [...doing, 'publish'];
      }
    }
  }
  for (let at = 0; at < doing.length; at++) {
    if (!CLASS_AT.has(doing[at] as string)) {
      throw unknownClass(wanted, doing[at]);
    }
  }
  if (possible === null && conditions !== undefined) {
    for (let at = 0; at < conditions.length; at++) {
      const adds = (conditions[at] as Condition).classes ?? NONE;
      for (let each = 0; each < adds.length; each++) {
        if (!CLASS_AT.has(adds[each] as string)) {
          throw unknownClass(wanted, adds[each]);
        }
      }
    }
  }
  const classes = doing as readonly ActionClass[];
  const ruling = noRules();
  const named = readRules(spec, wanted, ruling);
  if (server !== null) {
    const connection = connectionTo(spec, server);
    if (connection === undefined) {
      return new RuleDecision(LEAVE_TO_ME, wanted, classes, NOT_CONNECTED);
    }
    if (!reaches(connection, name)) {
      return new RuleDecision(LEAVE_TO_ME, wanted, classes, LEFT_OUT);
    }
    if (connection.access === READ) {
      possible ??= withConditions(doing.slice(0, ownCount), conditions, undefined);
      if (!isReadOnly(possible)) {
        // A tool nobody classed is taken to write, as `gives` takes it: no rule names it past the ceiling.
        const acting = (possible as readonly ActionClass[]).filter(item => item !== READ);
        return new RuleDecision(LEAVE_TO_ME, wanted, acting, READ_ONLY);
      }
    }
  } else if (ownTool === undefined && own(tables.backend, name) === undefined && ofNoServer(tool)) {
    // It names a server no connection can be looked for.
    return new RuleDecision(LEAVE_TO_ME, tool, classes, NOT_CONNECTED);
  }
  const rules = spec.rules;
  let found: number;
  if (named >= 0) {
    // The rule that names the tool decides what it does of its own; what the call adds is decided by its class.
    const rule = rules[named] as RuleSpec;
    found = deciding(classes, ownCount, RANK.get(rule.behaviour) as number, ruling, rules);
    if (found < 0) {
      return new RuleDecision(rule.behaviour as Behaviour, wanted, classes, RULE_ON_TOOL, rule.action);
    }
  } else if (classes.length === 0) {
    return new RuleDecision(LEAVE_TO_ME, wanted, classes, UNCLASSED);
  } else {
    found = deciding(classes, 0, -1, ruling, rules);
  }
  const place = CLASS_AT.get(classes[found] as string) as number;
  const ruled = ruling[place] as number;
  const behaviour =
    ruled < 0 ? DEFAULT_BEHAVIOURS[classes[found] as ActionClass] : ((rules[ruled] as RuleSpec).behaviour as Behaviour);
  if (named < 0 && behaviour === DO_IT && server === null && ownTool === undefined && tables.asksFirst?.includes(name)) {
    return new RuleDecision(ASK_FIRST, wanted, classes, MARKED);
  }
  if (ruled < 0) {
    return new RuleDecision(behaviour, wanted, classes, BY_DEFAULT);
  }
  const rule = rules[ruled] as RuleSpec;
  return new RuleDecision(behaviour, wanted, classes, rule.action ? RULE_ON_CLASS : BY_DEFAULT, rule.action);
}

/** What an agent does when it calls a tool: see `decisionFor`. */
export function behaviourFor(spec: RulesSpec, tool: string, tables: ActionTables, options?: DecisionOptions): Behaviour {
  return decisionFor(spec, tool, tables, options).behaviour;
}

const PLAIN_USE: DecisionOptions = { arguments: {} };

/**
 * What the agent does about every classed tool of the servers it connects to.
 *
 * For each tool in its plain use — no argument that makes it do more; see
 * `toolEscalations` for those. A server that classes its tools by a pattern
 * is reported by that pattern.
 */
export function toolBehaviours(spec: RulesSpec, tables: ActionTables): Record<string, Behaviour> {
  const behaviours: Record<string, Behaviour> = {};
  let ruling: number[] | null = null;
  for (const connection of spec.mcpServers) {
    const server = idOf(connection.server);
    const actions = own(tables.servers, server);
    if (actions === undefined) {
      continue;
    }
    for (const [name, found] of Object.entries(actions.tools)) {
      const ref = `${server}.${name}`;
      if (!isPattern(name)) {
        behaviours[ref] = decisionFor(spec, ref, tables, PLAIN_USE).behaviour;
      } else if ((connection.access === READ && !isReadOnly(found)) || found.length === 0) {
        behaviours[ref] = LEAVE_TO_ME;
      } else {
        if (ruling === null) {
          ruling = noRules();
          readRules(spec, null, ruling);
        }
        let worst = 0;
        for (const item of found) {
          const place = CLASS_AT.get(item);
          if (place === undefined) {
            throw unknownClass(ref, item);
          }
          const ruled = ruling[place] as number;
          const rank = ruled >= 0 ? (RANK.get((spec.rules[ruled] as RuleSpec).behaviour) as number) : (DEFAULT_RANK[place] as number);
          if (rank > worst) {
            worst = rank;
          }
        }
        behaviours[ref] = BEHAVIOURS[worst] as Behaviour;
      }
    }
  }
  return behaviours;
}

/** Where what a tool is asked changes what the agent does about it. */
export interface Escalation {
  argument: string;
  equals?: unknown[];
  includes?: unknown[];
  classes?: string[];
  behaviour: Behaviour;
}

/** Where what a tool is asked changes what the agent does about it, by tool. */
export function toolEscalations(spec: RulesSpec, tables: ActionTables): Record<string, Escalation[]> {
  const escalations: Record<string, Escalation[]> = {};
  for (const connection of spec.mcpServers) {
    const server = idOf(connection.server);
    const actions = own(tables.servers, server);
    if (actions === undefined || actions.conditions === undefined) {
      continue;
    }
    for (const [name, conditions] of Object.entries(actions.conditions)) {
      if (isPattern(name)) {
        continue;
      }
      const ref = `${server}.${name}`;
      const plain = decisionFor(spec, ref, tables, PLAIN_USE).behaviour;
      for (const condition of conditions) {
        const among = condition.includes !== undefined && condition.includes.length > 0;
        const values = among ? (condition.includes as readonly unknown[]) : (condition.equals ?? []);
        if (values.length === 0) {
          throw new RuleError(`A condition of \`${ref}\` on ${quoted(condition.argument)} names no value.`);
        }
        const value = among ? [values[0]] : values[0];
        const then = decisionFor(spec, ref, tables, { arguments: { [condition.argument]: value } }).behaviour;
        if (then !== plain) {
          (escalations[ref] ??= []).push({
            argument: condition.argument,
            ...(condition.equals !== undefined && condition.equals.length > 0 ? { equals: [...condition.equals] } : {}),
            ...(among ? { includes: [...values] } : {}),
            ...(condition.classes !== undefined && condition.classes.length > 0 ? { classes: [...condition.classes] } : {}),
            behaviour: then,
          });
        }
      }
    }
  }
  return escalations;
}

/** What one conversation switched, as much of it as `enabledTools` reads: the tools on, by server, for the servers it switched. */
export interface ConversationSwitches {
  mcp_tools: Readonly<Record<string, readonly string[] | ReadonlySet<string>>>;
}

/**
 * An agent's tools on by server, as a conversation switched them.
 *
 * A switch only takes away: what comes back is within `byServer` — the
 * agent's own tools, in their order. A tool or a server the agent was not
 * given is never added, whatever the conversation holds.
 */
export function enabledTools(
  switched: ConversationSwitches | null | undefined,
  byServer: Readonly<Record<string, readonly string[]>>
): Record<string, string[]> {
  const enabled: [string, string[]][] = [];
  for (const server of Object.keys(byServer)) {
    const tools = byServer[server] as readonly string[];
    const said = switched == null ? undefined : own(switched.mcp_tools, server);
    if (said === undefined) {
      enabled.push([server, [...tools]]);
      continue;
    }
    const on: ReadonlySet<string> = said instanceof Set ? said : new Set(said as readonly string[]);
    const kept = tools.filter(tool => on.has(tool));
    if (kept.length > 0) {
      enabled.push([server, kept]);
    }
  }
  return Object.fromEntries(enabled);
}
