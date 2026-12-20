/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Per tool, per person: *allow*, *ask* or *deny* (shown as Off), said at
 * layers, as `agent_shield.policy.tools` decides it in Python.
 *
 * The layers are the organization's, its team's, the person's own, then the
 * agent's own when the call is an agent's (`toolLayers`). An agent runs for
 * one entity (a team, an organization or a person): only that entity's layers
 * apply, then the agent's. Each layer is a small document of tool rules:
 *
 *     {
 *       "toolDenylist": ["odoo_accounting_post_journal_entry"],
 *       "toolAllowlist": ["odoo_accounting_get_invoice"],
 *       "approvalPolicy": {"odoo_accounting_get_invoice": "allow", "destructiveHint": "ask"}
 *     }
 *
 * The strictest word of the layers wins (deny, then ask, then allow),
 * credited to the first layer that said it (`toolVerdict`). `editedRules`
 * changes one tool's word in a layer and nothing else; `layerTools` lists a
 * layer's words by tool. Framework-free.
 */

import type { Verdict } from './policy.js';

/** The layers, as `toolLayers` names them. */
export const LEVEL_ORGANIZATION = 'organization';
export const LEVEL_TEAM = 'team';
export const LEVEL_PERSONAL = 'personal';
export const LEVEL_AGENT = 'agent';
export const TOOL_LEVELS = [LEVEL_PERSONAL, LEVEL_ORGANIZATION, LEVEL_TEAM, LEVEL_AGENT] as const;
export type ToolLevel = (typeof TOOL_LEVELS)[number];
/** The levels in the order they narrow: what an organization says, a team, a person and an agent only tighten. */
export const LEVELS_STRICTEST_FIRST: readonly ToolLevel[] = [LEVEL_ORGANIZATION, LEVEL_TEAM, LEVEL_PERSONAL, LEVEL_AGENT];

/** What a layer says of one tool. */
export type ToolDecision = Verdict;
export const TOOL_DECISIONS: readonly ToolDecision[] = ['allow', 'ask', 'deny'];
/** Clears a layer's word on a tool (`editedRules`): the layers above decide again. */
export const INHERIT = 'inherit';
/** A layer's own word on a tool, or `inherit` when it says nothing. */
export type ToolDecisionChoice = ToolDecision | typeof INHERIT;
/** The strictest word wins. */
export const TOOL_STRICTNESS: Record<ToolDecision, number> = { allow: 0, ask: 1, deny: 2 };
export const TOOL_VERBS: Record<ToolDecision, string> = { allow: 'allows', ask: 'asks about', deny: 'denies' };

/** The layer and rule a tool no layer names is credited to. */
export const DEFAULT_LAYER = 'platform';
export const RULE_DEFAULT = 'default';
/** The `approvalPolicy` key that asks about every destructive tool. */
export const DESTRUCTIVE_SENTINEL = 'destructiveHint';
/** What an `approvalPolicy` entry may say. */
export const APPROVAL_MODES = ['ask', 'allow'] as const;

/** One layer's tool rules; any other key of the layer is kept as it is. */
export interface ToolRules {
  toolDenylist?: string[];
  toolAllowlist?: string[];
  approvalPolicy?: Record<string, string>;
  /** The company a connection works in (`connections.ts`): `{odoo: {company: name or id}}`; not a person's layer. */
  connectionSettings?: Record<string, Record<string, string | number>>;
  [key: string]: unknown;
}

/** One tool's decision, and the layer, subject and rule it came from. */
export interface ToolVerdict {
  decision: ToolDecision;
  layer: string;
  rule: string;
  detail: string;
  /** The layer's subject: the organization's, the team's, the person's or the agent's uid; empty for the default. */
  subject: string;
}

/** `<layer>: <rule>`, what an audit row says. */
export const verdictReason = (verdict: Pick<ToolVerdict, 'layer' | 'rule'>): string => `${verdict.layer}: ${verdict.rule}`;

/**
 * The layers a call's tool rules come from, in the order they narrow: a team only within an organization,
 * and the agent's own last, when the call is an agent's.
 */
export function toolLayers(
  personUid: string,
  scope: { organizationUid?: string; teamUid?: string; agentUid?: string } = {}
): Array<[ToolLevel, string]> {
  const layers: Array<[ToolLevel, string]> = [];
  if (scope.organizationUid) {
    layers.push([LEVEL_ORGANIZATION, scope.organizationUid]);
    if (scope.teamUid) {
      layers.push([LEVEL_TEAM, scope.teamUid]);
    }
  }
  layers.push([LEVEL_PERSONAL, String(personUid ?? '')]);
  if (scope.agentUid) {
    layers.push([LEVEL_AGENT, scope.agentUid]);
  }
  return layers;
}

const strings = (value: unknown): string[] => (Array.isArray(value) ? value.map(entry => String(entry)) : []);

const approvalsOf = (rules: Readonly<ToolRules>): Record<string, unknown> =>
  rules.approvalPolicy && typeof rules.approvalPolicy === 'object' ? rules.approvalPolicy : {};

const quoted = (value: unknown): string =>
  typeof value === 'string' ? `'${value}'` : value === null || value === undefined ? 'None' : String(value);

/**
 * What one layer decides of one tool, or `null` when it says nothing.
 * An `approvalPolicy` entry other than `ask` or `allow` throws: a word nobody wrote is never read as allow.
 */
export function layerSays(
  tool: string,
  rules: Readonly<ToolRules>,
  options: { layer: string; subject?: string; destructive?: boolean }
): ToolVerdict | null {
  const { layer, subject = '', destructive = false } = options;
  if (strings(rules.toolDenylist).includes(tool)) {
    return { decision: 'deny', layer, rule: 'toolDenylist', detail: `'${tool}' is on this ${layer}'s denylist`, subject };
  }
  const allowlist = strings(rules.toolAllowlist).filter(entry => entry.trim());
  if (allowlist.length > 0 && !allowlist.includes(tool)) {
    return {
      decision: 'deny',
      layer,
      rule: 'toolAllowlist',
      detail: `this ${layer} allows only ${[...new Set(allowlist)].sort().join(', ')}, and '${tool}' is not among them`,
      subject
    };
  }
  const approvals = approvalsOf(rules);
  for (const [name, mode] of Object.entries(approvals)) {
    if (!(APPROVAL_MODES as readonly unknown[]).includes(mode)) {
      throw new Error(
        `this ${layer}'s approvalPolicy says ${quoted(mode)} of '${name}'; expected one of ${APPROVAL_MODES.join(', ')}`
      );
    }
  }
  const mode = Object.prototype.hasOwnProperty.call(approvals, tool) ? approvals[tool] : undefined;
  if (mode === 'ask') {
    return { decision: 'ask', layer, rule: 'approvalPolicy', detail: `this ${layer} asks a person before '${tool}' runs`, subject };
  }
  if (mode === 'allow') {
    return { decision: 'allow', layer, rule: 'approvalPolicy', detail: `this ${layer} lets '${tool}' run without asking`, subject };
  }
  if (destructive && approvals[DESTRUCTIVE_SENTINEL] === 'ask') {
    return {
      decision: 'ask',
      layer,
      rule: `approvalPolicy.${DESTRUCTIVE_SENTINEL}`,
      detail: `this ${layer} asks a person before any destructive tool runs, and '${tool}' is one`,
      subject
    };
  }
  return null;
}

/** One layer of `toolVerdict`: its name, its subject and its rules. */
export interface ToolLayer {
  layer: string;
  subject: string;
  rules: Readonly<ToolRules> | null | undefined;
}

/**
 * The strictest decision of the layers, credited to the first that gave it.
 * No layer names the tool: `default`, credited to `DEFAULT_LAYER`.
 */
export function toolVerdict(
  tool: string,
  layers: readonly ToolLayer[],
  options: { destructive?: boolean; default?: ToolDecision } = {}
): ToolVerdict {
  const fallback = options.default ?? 'allow';
  let decided: ToolVerdict | null = null;
  for (const { layer, subject, rules } of layers) {
    const said = layerSays(tool, rules ?? {}, { layer, subject, destructive: options.destructive });
    if (said && (decided === null || TOOL_STRICTNESS[said.decision] > TOOL_STRICTNESS[decided.decision])) {
      decided = said;
    }
  }
  return (
    decided ?? {
      decision: fallback,
      layer: DEFAULT_LAYER,
      rule: RULE_DEFAULT,
      detail: `no layer names '${tool}': the default ${TOOL_VERBS[fallback]} it`,
      subject: ''
    }
  );
}

/** A tool the `destructiveHint` sentinel asks about: its own MCP hint, or a list the gateway keeps. */
export const isDestructive = (
  tool: string,
  annotations: Readonly<Record<string, unknown>>,
  destructiveTools: readonly string[] = []
): boolean => annotations.destructiveHint === true || destructiveTools.includes(tool);

/**
 * A layer's rules with one tool's word changed to `decision` (or cleared by `inherit`), and nothing else.
 * A tool the layer now allows or asks about is added to its allowlist when it has one.
 */
export function editedRules(rules: Readonly<ToolRules>, tool: string, decision: string): ToolRules {
  const choices: readonly string[] = [...TOOL_DECISIONS, INHERIT];
  if (!choices.includes(decision)) {
    throw new Error(`a decision is one of ${choices.join(', ')}, not '${decision}'`);
  }
  const out: ToolRules = { ...rules };
  const denied = strings(out.toolDenylist).filter(entry => entry !== tool);
  const approvals: Record<string, string> = {};
  for (const [name, mode] of Object.entries(approvalsOf(out))) {
    if (name !== tool) {
      approvals[name] = String(mode);
    }
  }
  const allowlist = strings(out.toolAllowlist);
  if (decision === 'deny') {
    denied.push(tool);
  } else if (decision === 'allow' || decision === 'ask') {
    approvals[tool] = decision;
    if (allowlist.length > 0 && !allowlist.includes(tool)) {
      out.toolAllowlist = [...new Set([...allowlist, tool])].sort();
    }
  }
  if (denied.length > 0) {
    out.toolDenylist = [...new Set(denied)].sort();
  } else {
    delete out.toolDenylist;
  }
  if (Object.keys(approvals).length > 0) {
    out.approvalPolicy = approvals;
  } else {
    delete out.approvalPolicy;
  }
  return out;
}

/** One layer's word on one tool, as its document holds it. */
export interface LayerTool {
  tool: string;
  decision: ToolDecision;
  rule: 'approvalPolicy' | 'toolDenylist';
}

/** One layer's per-tool words, as its document holds them, by tool (the sentinel left out). */
export function layerTools(rules: Readonly<ToolRules>): LayerTool[] {
  const tools = new Map<string, LayerTool>();
  for (const [name, mode] of Object.entries(approvalsOf(rules)).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (name !== DESTRUCTIVE_SENTINEL) {
      tools.set(name, { tool: name, decision: String(mode) as ToolDecision, rule: 'approvalPolicy' });
    }
  }
  for (const name of [...new Set(strings(rules.toolDenylist))].sort()) {
    tools.set(name, { tool: name, decision: 'deny', rule: 'toolDenylist' });
  }
  return [...tools.values()].sort((a, b) => (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0));
}

/** A layer's own word on a tool, or `inherit` when it says nothing. */
export const ownDecision = (rules: Readonly<ToolRules> | null | undefined, tool: string): ToolDecisionChoice =>
  layerTools(rules ?? {}).find(entry => entry.tool === tool)?.decision ?? INHERIT;

// --- words a page shows -------------------------------------------------------------------

/** The three words, as a page shows them: deny reads *Off*. */
export const TOOL_DECISION_WORDS: Record<ToolDecision, { label: string; says: string }> = {
  allow: { label: 'Allow', says: 'Runs without asking.' },
  ask: { label: 'Ask', says: 'Waits for a person each time.' },
  deny: { label: 'Off', says: 'Never runs.' }
};

/** Theme colour tokens, by decision. */
export const TOOL_DECISION_COLORS: Record<ToolDecision, string> = {
  allow: 'success.emphasis',
  ask: 'attention.emphasis',
  deny: 'danger.emphasis'
};

/** Who decided, in words: `decided by your organization`. */
export const layerWords = (layer: string): string =>
  layer === LEVEL_ORGANIZATION
    ? 'your organization'
    : layer === LEVEL_TEAM
      ? 'your team'
      : layer === LEVEL_PERSONAL
        ? 'you'
        : layer === LEVEL_AGENT
          ? 'the agent'
          : layer === DEFAULT_LAYER
            ? 'the default'
            : layer || 'a rule';

/**
 * Whether a stricter level already decided a tool, so that `level`'s word
 * cannot loosen it: an organization's ask or deny seen from a team or a person.
 */
export function decidedAbove(verdict: Pick<ToolVerdict, 'decision' | 'layer'>, level: ToolLevel): boolean {
  const decidedAt = LEVELS_STRICTEST_FIRST.indexOf(verdict.layer as ToolLevel);
  return decidedAt !== -1 && decidedAt < LEVELS_STRICTEST_FIRST.indexOf(level) && verdict.decision !== 'allow';
}

/** A tool's name as a person reads it: `jupyter___run_cell` is *run cell*; a title other than the name is kept. */
export function toolTitle(tool: { name: string; title?: string }): string {
  if (tool.title && tool.title !== tool.name) {
    return tool.title;
  }
  const short = tool.name.includes('___') ? tool.name.split('___').slice(1).join(' ') : tool.name;
  return short.replace(/[_-]+/g, ' ').trim();
}

/** A tool as an editor lists it. */
export interface ToolInfo {
  name: string;
  title?: string;
  description?: string;
  /** Its MCP `destructiveHint`, which a layer's `destructiveHint` sentinel asks about. */
  destructive?: boolean;
}

/** One tool of an editor at one level: what that level says of it, and what applies. */
export interface ToolEntry {
  tool: ToolInfo;
  /** The level's own word, or `inherit`. */
  own: ToolDecisionChoice;
  /** What applies across every layer, and who decided it. */
  verdict: ToolVerdict;
}

/**
 * The entries of an editor at `level`, from the layers' documents in the order
 * they narrow (`toolLayers`): each tool's own word at that level, and the
 * strictest word of all the layers, credited to whoever said it.
 */
export function toolEntries(
  tools: readonly ToolInfo[],
  layers: readonly ToolLayer[],
  level: ToolLevel,
  options: { default?: ToolDecision } = {}
): ToolEntry[] {
  const own = layers.find(entry => entry.layer === level)?.rules;
  return tools.map(tool => ({
    tool,
    own: ownDecision(own, tool.name),
    verdict: toolVerdict(tool.name, layers, { destructive: tool.destructive, default: options.default })
  }));
}
