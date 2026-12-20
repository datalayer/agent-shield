/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * A Shield document's `dogwood` section as a page edits it: the policy set
 * (Cedar, with `when temporal { … }` over the session's earlier events) and
 * its mode. The browser does not parse Dogwood: `dogwoodProblems` says what
 * can be told without a parser (the shape of each policy, balanced brackets
 * and quotes, AgentCore's quotas on temporal policies, operators and
 * windows); the Shield's parser, where the document is saved, says the rest.
 * Framework-free: `DogwoodPolicyForm` of `@datalayer/agent-shield/react`
 * draws it.
 */

/** AgentCore's quotas, as `agent_shield.policy.dogwood` holds them. */
export const MAX_TEMPORAL_POLICIES = 20;
export const MAX_TEMPORAL_OPERATORS = 3;
export const MAX_WINDOW_SECONDS = 24 * 3600;

/** The units a window is written in, and their seconds. */
export const WINDOW_UNITS: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600, d: 86400 };

/** `enforce`: what the set denies is refused; `log_only`: decided and recorded, then let through. */
export const DOGWOOD_MODES = ['enforce', 'log_only'] as const;
export type DogwoodMode = (typeof DOGWOOD_MODES)[number];

/** The section as a Shield document keeps it. */
export interface DogwoodSection {
  policies: string;
  mode?: DogwoodMode;
}

/** The form: the set as typed, and its mode. */
export interface DogwoodForm {
  policies: string;
  mode: DogwoodMode;
}

/** What a page reads of a set without parsing it. */
export interface DogwoodSummary {
  policies: number;
  temporal: number;
  /** Each policy's `@id`, else `policy <n>` as the Shield names it (from 0). */
  ids: string[];
}

export const DOGWOOD_WORDS = {
  set: 'Policy set',
  setLabel: 'Dogwood policy set',
  setCaption:
    'Cedar, with when temporal { … } over the session’s earlier events. Deny by default; a forbid overrides any permit.',
  mode: 'Mode',
  modes: { enforce: 'Enforce', log_only: 'Log only' } as Record<DogwoodMode, string>,
  logOnlySays: 'The set decides and its answer is recorded; the action then goes on to the rules.',
  loadExample: 'Load an example',
  none: 'No Dogwood set: nothing is decided over the session’s history.'
} as const;

/** A small valid set: an entry is posted only once the session drafted it within the hour. */
export const DOGWOOD_EXAMPLE = `@id("everything but posting an entry")
permit (principal, action, resource)
unless { action == Datalayer::Action::"odoo___odoo_accounting_post_journal_entry" };

@id("an entry is posted only once drafted within the hour")
permit (principal, action == Datalayer::Action::"odoo___odoo_accounting_post_journal_entry", resource)
when temporal {
    formerly within 1h Datalayer::Action::"odoo___odoo_accounting_create_draft_journal_entry"::response{
        eventResource: resource,
        output.entryId: context.input.entryId
    }
};
`;

// --- reading the set without a parser ----------------------------------------------------------

interface Token {
  kind: 'word' | 'number' | 'string' | 'op';
  value: string;
  line: number;
}

const OPENING: Readonly<Record<string, string>> = { '(': ')', '{': '}', '[': ']' };
const CLOSING = new Set(Object.values(OPENING));

/** The tokens of a set; a problem when a quote is never closed. */
function lex(text: string): { tokens: Token[]; problem?: string } {
  const tokens: Token[] = [];
  let line = 1;
  let at = 0;
  while (at < text.length) {
    const ch = text[at] as string;
    if (ch === '\n') {
      line += 1;
      at += 1;
    } else if (/\s/.test(ch)) {
      at += 1;
    } else if (text.startsWith('//', at)) {
      const end = text.indexOf('\n', at);
      at = end === -1 ? text.length : end;
    } else if (ch === '"') {
      let end = at + 1;
      while (end < text.length && text[end] !== '"' && text[end] !== '\n') {
        end += text[end] === '\\' ? 2 : 1;
      }
      if (end >= text.length || text[end] !== '"') {
        return { tokens, problem: `Line ${line}: a quote is never closed.` };
      }
      tokens.push({ kind: 'string', value: text.slice(at + 1, end), line });
      at = end + 1;
    } else if (/\d/.test(ch)) {
      const found = /^\d+[A-Za-z_]*/.exec(text.slice(at)) as RegExpExecArray;
      tokens.push({ kind: 'number', value: found[0], line });
      at += found[0].length;
    } else if (/[A-Za-z_]/.test(ch)) {
      const found = /^[A-Za-z_]\w*/.exec(text.slice(at)) as RegExpExecArray;
      tokens.push({ kind: 'word', value: found[0], line });
      at += found[0].length;
    } else {
      const two = text.slice(at, at + 2);
      const op = ['::', '&&', '||', '==', '!=', '<=', '>='].includes(two) ? two : ch;
      tokens.push({ kind: 'op', value: op, line });
      at += op.length;
    }
  }
  return { tokens };
}

/** Where the brackets do not balance, a sentence; none when they do. */
function bracketProblem(tokens: readonly Token[]): string | null {
  const open: Token[] = [];
  for (const token of tokens) {
    if (token.kind !== 'op') {
      continue;
    }
    if (token.value in OPENING) {
      open.push(token);
    } else if (CLOSING.has(token.value)) {
      const last = open.pop();
      if (!last || OPENING[last.value] !== token.value) {
        return last
          ? `Line ${token.line}: ‘${token.value}’ does not close the ‘${last.value}’ of line ${last.line}.`
          : `Line ${token.line}: ‘${token.value}’ closes nothing.`;
      }
    }
  }
  const last = open[open.length - 1];
  return last ? `Line ${last.line}: ‘${last.value}’ is never closed.` : null;
}

interface Statement {
  index: number;
  name: string;
  line: number;
  tokens: Token[];
  ended: boolean;
}

/** The statements of the set, split at each `;` outside brackets. */
function statements(tokens: readonly Token[]): Statement[] {
  const found: Statement[] = [];
  let current: Token[] = [];
  let depth = 0;
  const close = (ended: boolean) => {
    if (current.length === 0) {
      return;
    }
    const index = found.length;
    found.push({ index, name: idOf(current) ?? `policy ${index}`, line: (current[0] as Token).line, tokens: current, ended });
    current = [];
  };
  for (const token of tokens) {
    if (token.kind === 'op' && token.value in OPENING) {
      depth += 1;
    } else if (token.kind === 'op' && CLOSING.has(token.value)) {
      depth -= 1;
    }
    if (token.kind === 'op' && token.value === ';' && depth === 0) {
      close(true);
      continue;
    }
    current.push(token);
  }
  close(false);
  return found;
}

function idOf(tokens: readonly Token[]): string | undefined {
  for (let i = 0; i + 4 < tokens.length; i += 1) {
    const [at, name, open, value] = [tokens[i], tokens[i + 1], tokens[i + 2], tokens[i + 3]];
    if (at?.value !== '@') {
      return undefined;
    }
    if (name?.value === 'id' && open?.value === '(' && value?.kind === 'string') {
      return value.value;
    }
    i += open?.value === '(' ? 4 : 1;
  }
  return undefined;
}

/** Where the statement's policy starts: past its annotations. */
function effectOf(tokens: readonly Token[]): Token | undefined {
  let i = 0;
  while (tokens[i]?.value === '@') {
    i += tokens[i + 2]?.value === '(' ? 5 : 2;
  }
  return tokens[i];
}

/** The `temporal { … }` blocks of a statement, each its tokens between the braces. */
function temporalBlocks(tokens: readonly Token[]): Token[][] {
  const blocks: Token[][] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i]?.kind !== 'word' || tokens[i]?.value !== 'temporal' || tokens[i + 1]?.value !== '{') {
      continue;
    }
    let depth = 0;
    let j = i + 1;
    for (; j < tokens.length; j += 1) {
      const value = tokens[j]?.value;
      depth += value === '{' ? 1 : value === '}' ? -1 : 0;
      if (depth === 0) {
        break;
      }
    }
    blocks.push(tokens.slice(i + 2, j));
    i = j;
  }
  return blocks;
}

/** The temporal operators of a block: formerly, previous and since (with `within`), count and sum (with `for`). */
function operators(block: readonly Token[]): number {
  let found = 0;
  block.forEach((token, i) => {
    if (token.kind !== 'word') {
      return;
    }
    const next = block[i + 1]?.value;
    if (['formerly', 'previous', 'since'].includes(token.value) && next === 'within') {
      found += 1;
    } else if (token.value === 'count' && next === 'for') {
      found += 1;
    } else if (token.value === 'sum' && block[i + 2]?.value === 'for') {
      found += 1;
    }
  });
  return found;
}

/** The problems of each window in a block: its unit, and AgentCore's 24 hours. */
function windowProblems(name: string, block: readonly Token[]): string[] {
  const problems: string[] = [];
  block.forEach((token, i) => {
    if (token.kind !== 'word' || token.value !== 'within') {
      return;
    }
    const window = block[i + 1];
    const hit = window?.kind === 'number' ? /^(\d+)([A-Za-z_]*)$/.exec(window.value) : null;
    const unit = hit ? WINDOW_UNITS[hit[2] as string] : undefined;
    if (!hit || unit === undefined) {
      problems.push(
        `${capital(name)}: “within ${window?.value ?? ''}” is not a window; write a number and s, m, h or d, such as 1h.`
      );
    } else if (Number(hit[1]) * unit > MAX_WINDOW_SECONDS) {
      problems.push(`${capital(name)} looks back ${window?.value}, over the 24-hour window AgentCore allows.`);
    }
  });
  return problems;
}

const capital = (text: string): string => text.charAt(0).toUpperCase() + text.slice(1);

/** What is wrong with the set as a browser can tell it, a sentence each; empty when nothing is. */
export function dogwoodProblems(value: DogwoodForm): string[] {
  const { tokens, problem } = lex(value.policies);
  if (problem) {
    return [problem];
  }
  if (tokens.length === 0) {
    return ['The policy set is empty: deny by default would refuse everything.'];
  }
  const unbalanced = bracketProblem(tokens);
  if (unbalanced) {
    return [unbalanced];
  }
  const problems: string[] = [];
  let temporal = 0;
  for (const statement of statements(tokens)) {
    const effect = effectOf(statement.tokens);
    if (effect?.kind !== 'word' || (effect.value !== 'permit' && effect.value !== 'forbid')) {
      problems.push(
        `${capital(statement.name)} (line ${statement.line}): a policy starts with an annotation such as @id("…"), then permit or forbid.`
      );
      continue;
    }
    if (!statement.ended) {
      problems.push(`${capital(statement.name)} (line ${statement.line}): a policy ends with ‘;’.`);
    }
    const blocks = temporalBlocks(statement.tokens);
    if (blocks.length === 0) {
      continue;
    }
    temporal += 1;
    const count = blocks.reduce((sum, block) => sum + operators(block), 0);
    if (count > MAX_TEMPORAL_OPERATORS) {
      problems.push(
        `${capital(statement.name)} holds ${count} temporal operators, over AgentCore’s quota of ${MAX_TEMPORAL_OPERATORS} per policy.`
      );
    }
    for (const block of blocks) {
      if (block.some(token => token.kind === 'op' && token.value === '||')) {
        problems.push(`${capital(statement.name)}: Dogwood has no ‘||’ in a temporal block; write two policies.`);
      }
      problems.push(...windowProblems(statement.name, block));
    }
  }
  if (temporal > MAX_TEMPORAL_POLICIES) {
    problems.unshift(
      `The set holds ${temporal} temporal policies, over AgentCore’s quota of ${MAX_TEMPORAL_POLICIES} per policy engine.`
    );
  }
  return problems;
}

/** How many policies the set holds, how many are temporal, and their ids. */
export function dogwoodSummary(value: DogwoodForm): DogwoodSummary {
  const { tokens } = lex(value.policies);
  const found = statements(tokens).filter(statement => {
    const effect = effectOf(statement.tokens)?.value;
    return effect === 'permit' || effect === 'forbid';
  });
  return {
    policies: found.length,
    temporal: found.filter(statement => temporalBlocks(statement.tokens).length > 0).length,
    ids: found.map(statement => statement.name)
  };
}

/** The summary in a sentence: "3 policies, 2 of them temporal." */
export function dogwoodSummarySentence(summary: DogwoodSummary): string {
  const policies = `${summary.policies} ${summary.policies === 1 ? 'policy' : 'policies'}`;
  return summary.temporal ? `${policies}, ${summary.temporal} of them temporal.` : `${policies}, none temporal.`;
}

// --- in a Shield document ------------------------------------------------------------------------

/** The form from a section as stored; none gives an empty set, enforced. */
export function dogwoodFormOf(section: DogwoodSection | null | undefined): DogwoodForm {
  return { policies: section?.policies ?? '', mode: section?.mode === 'log_only' ? 'log_only' : 'enforce' };
}

/** The set a form holds, with the example added (after a blank line, when the set holds something). */
export function withDogwoodExample(value: DogwoodForm, example: string = DOGWOOD_EXAMPLE): DogwoodForm {
  const kept = value.policies.trimEnd();
  return { ...value, policies: kept ? `${kept}\n\n${example}` : example };
}

/**
 * A Shield document with its `dogwood` section replaced, or removed (`null`):
 * every other section is kept as it was read.
 */
export function withDogwood(
  shieldDocument: Readonly<Record<string, unknown>>,
  value: DogwoodForm | null
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...shieldDocument };
  delete next.dogwood;
  if (value) {
    next.dogwood = { policies: value.policies, mode: value.mode };
  }
  return next;
}

/** The `dogwood` section a Shield document holds, as a form; `null` when it holds none. */
export function dogwoodOf(shieldDocument: Readonly<Record<string, unknown>> | null | undefined): DogwoodForm | null {
  const section = shieldDocument?.dogwood as DogwoodSection | undefined;
  return section && typeof section.policies === 'string' ? dogwoodFormOf(section) : null;
}
