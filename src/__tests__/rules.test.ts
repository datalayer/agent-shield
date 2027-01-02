/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// An agent's Rules in TypeScript, held to the cases the Python engine is held to
// (tests/fixtures/rules_cases.json, read in tests/test_rules_engine.py and tests/test_rules_switches.py):
// its `cases`, `tool_behaviours`, `switches` and `patterns`. The fixture's `bridge` and `command_verdicts`
// sections are not read here: they need the policy engine, which is Python's. Its `commands` are read in
// reading.test.ts.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { ACTION_CLASSES } from '../policy.js';
import {
  BEHAVIOURS,
  DEFAULT_BEHAVIOURS,
  RuleError,
  addresses,
  behaviourFor,
  classesOf,
  conditionHolds,
  decisionFor,
  decisionSentence,
  domainOf,
  enabledTools,
  forwardsOutside,
  gives,
  isComparable,
  isPattern,
  isReadOnly,
  matches,
  signsOf,
  splitRef,
  strictest,
  toolBehaviours,
  toolEscalations,
  type ActionTables,
  type Condition,
  type Connection,
  type Forwarding,
  type RuleSpec,
  type RulesSpec,
  type ServerActions,
} from '../rules.js';

interface RawSpec {
  mcp_servers?: Connection[];
  rules?: { action: string; applies_to: string[]; behaviour: string }[];
  tools?: Record<string, string[]>;
}

interface Case {
  spec: string;
  tool: string;
  arguments?: Record<string, unknown>;
  given_classes?: string[];
  besides?: string[];
  behaviour: string;
  because: string;
  rule: string;
  classes: string[];
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CASES = JSON.parse(readFileSync(join(root, 'tests', 'fixtures', 'rules_cases.json'), 'utf8')) as {
  tables: {
    servers: Record<string, ServerActions>;
    backend: Record<string, string[]>;
    asks_first: string[];
    forwarding: (Forwarding & { server: string; tool: string })[];
  };
  specs: Record<string, RawSpec>;
  cases: Case[];
  tool_behaviours: { spec: string; tool: string; behaviour: string }[];
  switches: { given: Record<string, string[]>; mcp_tools: Record<string, string[]>; enabled: Record<string, string[]> }[];
  patterns: [string, string, boolean][];
};

/** The fixture's tables as the engine reads them: the forwarding tools by `server.tool`. */
const TABLES: ActionTables = {
  servers: CASES.tables.servers,
  backend: CASES.tables.backend,
  asksFirst: CASES.tables.asks_first,
  forwarding: Object.fromEntries(
    CASES.tables.forwarding.map(row => [
      `${row.server}.${row.tool}`,
      { message: row.message, mailbox: row.mailbox, recipients: row.recipients },
    ])
  ),
};

/** An agent of the fixture, as much of it as the engine reads. */
const specOf = (raw: RawSpec): RulesSpec => ({
  mcpServers: raw.mcp_servers ?? [],
  rules: (raw.rules ?? []).map(rule => ({ action: rule.action, appliesTo: rule.applies_to, behaviour: rule.behaviour })),
  ownTools: raw.tools ?? {},
});

const SPECS: Record<string, RulesSpec> = Object.fromEntries(
  Object.entries(CASES.specs).map(([name, raw]) => [name, specOf(raw)])
);
const specNamed = (name: string): RulesSpec => {
  const found = SPECS[name];
  assert.ok(found, name);
  return found;
};

const rule = (appliesTo: string[], behaviour: string): RuleSpec => ({
  action: `The rule on ${appliesTo.join(', ')}`,
  appliesTo,
  behaviour,
});

/** A small agent connected to the mail server, with what a test changes. */
const spec = (changes: Partial<RulesSpec> = {}): RulesSpec => ({
  mcpServers: [{ server: 'mail:0.0.1', access: 'write' }],
  rules: [],
  ...changes,
});

test('the fixture holds the rows this file is held to', () => {
  assert.equal(CASES.cases.length, 72);
  assert.equal(CASES.tool_behaviours.length, 5);
  assert.equal(CASES.switches.length, 7);
  assert.equal(CASES.patterns.length, 19);
});

CASES.cases.forEach((row, at) => {
  const said = [
    row.arguments ? `asked ${JSON.stringify(row.arguments)}` : '',
    row.given_classes ? `given ${JSON.stringify(row.given_classes)}` : '',
    row.besides ? `besides ${JSON.stringify(row.besides)}` : '',
  ]
    .filter(Boolean)
    .join(', ');
  test(`the shared case ${at + 1}: ${row.spec}:${row.tool}${said ? ` (${said})` : ''}`, () => {
    const decision = decisionFor(specNamed(row.spec), row.tool, TABLES, {
      arguments: row.arguments,
      classes: row.given_classes,
      besides: row.besides,
    });
    assert.deepEqual(
      [decision.behaviour, decision.because, decision.rule, [...decision.classes]],
      [row.behaviour, row.because, row.rule, row.classes]
    );
    assert.ok(decision.sentence.endsWith('.'));
    assert.equal(decision.sentence, decisionSentence(decision));
    assert.equal(
      behaviourFor(specNamed(row.spec), row.tool, TABLES, {
        arguments: row.arguments,
        classes: row.given_classes,
        besides: row.besides,
      }),
      row.behaviour
    );
  });
});

for (const row of CASES.tool_behaviours) {
  test(`a tool classed by a pattern is reported by the strictest rule on its class: ${row.spec}:${row.tool}`, () => {
    assert.equal(toolBehaviours(specNamed(row.spec), TABLES)[row.tool], row.behaviour);
  });
}

CASES.switches.forEach((row, at) => {
  test(`switches never give a tool or a server the agent was not given: row ${at + 1}`, () => {
    assert.deepEqual(enabledTools({ mcp_tools: row.mcp_tools }, row.given), row.enabled);
    const sets = Object.fromEntries(Object.entries(row.mcp_tools).map(([server, tools]) => [server, new Set(tools)]));
    assert.deepEqual(enabledTools({ mcp_tools: sets }, row.given), row.enabled);
    // Whatever is switched, what comes back is within what the agent was given, in its order.
    for (const [server, tools] of Object.entries(row.enabled)) {
      const given = row.given[server];
      assert.ok(given, server);
      assert.deepEqual(
        tools,
        given.filter(tool => tools.includes(tool))
      );
    }
  });
});

test('a conversation that switched nothing leaves the agent its tools, in lists of its own', () => {
  const given = { mail: ['search', 'send'] };
  const enabled = enabledTools(null, given);
  assert.deepEqual(enabled, given);
  assert.notEqual(enabled.mail, given.mail);
  assert.deepEqual(enabledTools(undefined, given), given);
  assert.deepEqual(enabledTools({ mcp_tools: { mail: ['search'] } }, { mail: ['search', 'send'], files: ['read'] }), {
    mail: ['search'],
    files: ['read'],
  });
  assert.deepEqual(enabledTools({ mcp_tools: { toString: ['x'] } }, { mail: ['search'] }), { mail: ['search'] });
});

test('a pattern means the same in every language', () => {
  for (const [name, pattern, expected] of CASES.patterns) {
    assert.equal(matches(name, pattern), expected, `${JSON.stringify(name)} ~ ${JSON.stringify(pattern)}`);
  }
  assert.ok(isPattern('generate_*') && isPattern('get_?'));
  assert.ok(!isPattern('a[1]') && !isPattern('plain_name'));
  // One `?` is one character, also outside the basic plane; a `*` goes back as far as it has to.
  assert.ok(matches('a😀b', 'a?b') && !matches('a😀b', 'a??b') && matches('😀', '*?') && !matches('😀', '*??'));
  assert.ok(matches('aXbXc', '*X*c') && matches('abcabd', '*abd') && !matches('abcabd', '*abe') && matches('', '***'));
  assert.ok(!matches('', '?') && matches('a*b', 'a*b') && matches(`${'a'.repeat(200)}b`, `${'a*'.repeat(40)}b`));
  assert.ok(!matches(`${'a'.repeat(200)}`, `${'a*'.repeat(40)}b`));
});

test('the strictest rule on a class, or on a tool, is the one read, wherever it is written', () => {
  const first = spec({ rules: [rule(['send'], 'leave_to_me'), rule(['send'], 'do_it')] });
  assert.equal(behaviourFor(first, 'mail.send_message', TABLES), 'leave_to_me');
  const other = spec({ rules: [rule(['send'], 'do_it'), rule(['send'], 'leave_to_me')] });
  assert.equal(behaviourFor(other, 'mail.send_message', TABLES), 'leave_to_me');
  const named = spec({ rules: [rule(['mail.send_message'], 'do_it'), rule(['mail:0.0.1.send_message'], 'ask_first')] });
  assert.equal(behaviourFor(named, 'mail.send_message', TABLES), 'ask_first');
  // A rule that names the tool still speaks in place of the rule on its class, a stricter one too.
  const both = spec({ rules: [rule(['mail.send_message'], 'do_it'), rule(['send'], 'leave_to_me')] });
  assert.equal(behaviourFor(both, 'mail.send_message', TABLES), 'do_it');
  // Of two as strict, the first written is the one said.
  const same = { ...rule(['send'], 'ask_first'), action: 'Written first' };
  assert.equal(decisionFor(spec({ rules: [same, rule(['send'], 'ask_first')] }), 'mail.send_message', TABLES).rule, 'Written first');
});

test('a tool nobody classed is not given nor called on a connection that only reads', () => {
  const reader = spec({
    mcpServers: [{ server: 'mail', access: 'read' }],
    rules: [rule(['mail.a_tool_added_tomorrow'], 'do_it')],
  });
  assert.ok(!gives(reader, 'mail.a_tool_added_tomorrow', TABLES));
  const decision = decisionFor(reader, 'mail.a_tool_added_tomorrow', TABLES, { arguments: {} });
  assert.deepEqual([decision.behaviour, decision.because, [...decision.classes]], ['leave_to_me', 'read_only', []]);
  assert.equal(
    decision.sentence,
    'Nobody has said what `mail.a_tool_added_tomorrow` does, and the connection only reads.'
  );
  // The same rule on a connection that writes is the person's own say.
  const writer = spec({ rules: [rule(['mail.a_tool_added_tomorrow'], 'do_it')] });
  assert.equal(behaviourFor(writer, 'mail.a_tool_added_tomorrow', TABLES), 'do_it');
});

test('the vocabulary is one list of seven: reading needs no rule and what acts waits for a person', () => {
  assert.deepEqual([...ACTION_CLASSES], ['read', 'write', 'send', 'buy', 'delete', 'publish', 'execute']);
  assert.deepEqual(Object.keys(DEFAULT_BEHAVIOURS), [...ACTION_CLASSES]);
  assert.deepEqual([...BEHAVIOURS], ['do_it', 'if_asked', 'ask_first', 'leave_to_me']);
  for (const item of ACTION_CLASSES) {
    assert.equal(DEFAULT_BEHAVIOURS[item], item === 'read' ? 'do_it' : 'ask_first');
  }
});

test('a rule on a class decides every tool of that class', () => {
  for (const action of ACTION_CLASSES) {
    for (const behaviour of BEHAVIOURS) {
      const ruled = spec({ rules: [rule([action], behaviour)] });
      assert.equal(behaviourFor(ruled, 'mail.some_tool', TABLES, { classes: [action] }), behaviour);
    }
  }
});

test('a tool of several classes takes the most restricted', () => {
  assert.equal(strictest(['do_it', 'ask_first', 'if_asked']), 'ask_first');
  assert.throws(() => strictest(['do_it', 'do_whatever']), RuleError);
  assert.throws(() => strictest([]), RuleError);
  const ruled = spec({ rules: [rule(['write'], 'do_it'), rule(['send'], 'leave_to_me')] });
  assert.equal(behaviourFor(ruled, 'mail.manage_filter', TABLES), 'leave_to_me');
  assert.equal(behaviourFor(ruled, 'mail.draft_message', TABLES), 'do_it');
});

test('a rule that names a tool wins over the rule on its class', () => {
  const ruled = spec({ rules: [rule(['write'], 'ask_first'), rule(['mail:0.0.1.label_message'], 'do_it')] });
  assert.equal(behaviourFor(ruled, 'mail.label_message', TABLES, { arguments: { remove: ['INBOX'] } }), 'do_it');
  assert.equal(behaviourFor(ruled, 'mail:2.1.label_message', TABLES, { arguments: {} }), 'do_it');
  assert.equal(behaviourFor(ruled, 'mail.draft_message', TABLES), 'ask_first');
});

test('what a tool does can depend on what it is asked', () => {
  const label = 'mail.label_message';
  assert.deepEqual(classesOf(label, TABLES, { remove_label_ids: ['INBOX'] }), ['write']);
  assert.deepEqual(classesOf(label, TABLES, { add_label_ids: ['STARRED', 'trash'] }), ['write', 'delete']);
  assert.deepEqual(classesOf(label, TABLES), ['write', 'delete']);
  const ruled = spec({ rules: [rule([label], 'do_it')] });
  // Labelling is done; trashing is a deletion no rule lets through.
  assert.equal(behaviourFor(ruled, label, TABLES, { arguments: { add_label_ids: ['STARRED'] } }), 'do_it');
  assert.equal(behaviourFor(ruled, label, TABLES, { arguments: { add_label_ids: ['TRASH'] } }), 'ask_first');
  // Nobody said what it is asked: the worst it can do.
  assert.equal(behaviourFor(ruled, label, TABLES), 'ask_first');
  const forbidden = spec({ rules: [rule([label], 'do_it'), rule(['delete'], 'leave_to_me')] });
  assert.equal(behaviourFor(forbidden, label, TABLES, { arguments: { add_label_ids: ['TRASH'] } }), 'leave_to_me');
  // The catalogue's own lists are read, never changed.
  assert.deepEqual(CASES.tables.servers.mail?.tools.label_message, ['write']);
});

test('a tool nobody classed is left to the person unless a rule names it', () => {
  const tool = 'mail.a_tool_added_tomorrow';
  assert.equal(behaviourFor(spec(), tool, TABLES), 'leave_to_me');
  assert.equal(behaviourFor(spec({ rules: [rule([tool], 'ask_first')] }), tool, TABLES), 'ask_first');
  assert.deepEqual(classesOf('unchecked.anything', TABLES), []);
  assert.deepEqual(classesOf('no-such-server.anything', TABLES), []);
  assert.ok(!isReadOnly([]) && isReadOnly(['read']) && !isReadOnly(['read', 'write']));
});

test('with no tables nothing is classed and everything is left to the person', () => {
  assert.equal(behaviourFor(spec(), 'mail.search_messages', {}), 'leave_to_me');
  assert.equal(behaviourFor(spec(), 'current-time', {}), 'leave_to_me');
  // A name every object inherits is no tool, no server and no class.
  assert.equal(behaviourFor(spec(), 'constructor', TABLES), 'leave_to_me');
  assert.equal(decisionFor(spec(), 'mail.constructor', TABLES).because, 'unclassed');
  assert.equal(decisionFor(spec(), 'constructor.toString', TABLES).because, 'not_connected');
  assert.throws(() => decisionFor(spec(), 'mail.some_tool', TABLES, { classes: ['constructor'] }), RuleError);
});

test('classes are read by reference', () => {
  assert.deepEqual(classesOf('search.web_search', TABLES), ['read']);
  assert.deepEqual(classesOf('search.anything_else', TABLES), ['read']);
  assert.deepEqual(classesOf('mail:0.0.1.send_message', TABLES), ['send']);
  assert.deepEqual(classesOf('send-mail:0.0.1', TABLES), ['send']);
  assert.deepEqual(splitRef('send-mail'), [null, 'send-mail']);
  assert.deepEqual(splitRef('mail:1.2.send_message'), ['mail', 'send_message']);
  assert.deepEqual(splitRef('mail.send_message'), ['mail', 'send_message']);
  assert.deepEqual(splitRef('mail:1.2'), [null, 'mail']);
  assert.deepEqual(splitRef('mail:12'), [null, 'mail:12']);
  assert.deepEqual(splitRef('mail:1.2.3.get_a'), ['mail', 'get_a']);
  assert.deepEqual(splitRef('mail:1..get_a'), ['mail', '.get_a']);
  assert.deepEqual(splitRef('mail:.get_a'), [null, 'mail']);
  assert.deepEqual(splitRef('mail:٣.get_a'), ['mail', 'get_a']);
  assert.deepEqual(splitRef('mail.9lives'), ['mail', '9lives']);
  assert.deepEqual(splitRef('mail.-x'), ['mail', '-x']);
  assert.deepEqual(splitRef('mail.get_a.b'), ['mail', 'get_a.b']);
  assert.deepEqual(splitRef('.get_a'), [null, '.get_a']);
  assert.deepEqual(splitRef('mail.'), [null, 'mail.']);
  assert.deepEqual(splitRef('mail.get_a\n'), ['mail', 'get_a\n']);
  assert.deepEqual(splitRef('mail files/read'), [null, 'mail files/read']);
  assert.deepEqual(splitRef(''), [null, '']);
  assert.deepEqual(splitRef('mail:1.2.3x'), ['mail', '3x']);
  assert.deepEqual(splitRef('mail:1x.y'), [null, 'mail']);
  // What a host or an agent writes is read in one pass.
  const started = Date.now();
  assert.deepEqual(splitRef(`mail:${'1.'.repeat(100_000)}1`), [null, 'mail']);
  assert.deepEqual(splitRef(`mail:${'1.'.repeat(100_000)}x`), ['mail', 'x']);
  const said = { forward_message_id: 'm', from: 'ana@example.com' };
  for (const to of [`${' '.repeat(200_000)})`, 'a'.repeat(200_000), 'a <'.repeat(60_000)]) {
    assert.ok(forwardsOutside('mail', 'send_message', { ...said, to }, TABLES));
  }
  assert.ok(Date.now() - started < 3000);
  assert.equal(signsOf('mail.send_message', TABLES), 'body');
  assert.equal(signsOf('mail.search_messages', TABLES), '');
  assert.equal(signsOf('current-time', TABLES), '');
});

test('an argument is compared as what it is', () => {
  const condition: Condition = { argument: 'mode', equals: ['Delete', 3, true] };
  assert.ok(conditionHolds(condition, { mode: 'delete' }));
  assert.ok(conditionHolds(condition, { mode: ' DELETE ' }));
  assert.ok(conditionHolds(condition, { mode: 3 }));
  assert.ok(conditionHolds(condition, { mode: true }));
  // True is not 1, and a list is not a word.
  assert.ok(!conditionHolds(condition, { mode: 1 }));
  assert.ok(!conditionHolds(condition, { mode: '3' }));
  assert.ok(!conditionHolds(condition, { mode: ['delete'] }));
  assert.ok(!conditionHolds(condition, { other: 'delete' }));
  // A number no reader holds exactly equals nothing: not even itself.
  const safe = Number.MAX_SAFE_INTEGER;
  const exact: Condition = { argument: 'amount', equals: [safe] };
  assert.ok(conditionHolds(exact, { amount: safe }));
  assert.ok(!conditionHolds({ argument: 'amount', equals: [safe + 1] }, { amount: safe + 1 }));
  assert.ok(!isComparable(safe + 2) && !isComparable(1e20));
  assert.ok(!isComparable(Infinity) && !isComparable(NaN));
  assert.ok(isComparable(2.5) && isComparable(-3) && isComparable('word'));
  assert.ok(!isComparable(null) && !isComparable(['x']) && !isComparable(undefined));
  const among: Condition = { argument: 'ids', includes: ['TRASH'] };
  assert.ok(conditionHolds(among, { ids: ['INBOX', 'trash'] }));
  assert.ok(conditionHolds(among, { ids: 'TRASH' }));
  assert.ok(conditionHolds(among, { ids: new Set(['trash']) }));
  assert.ok(!conditionHolds(among, { ids: ['INBOX'] }));
});

test('a forward outside the organization publishes', () => {
  const inside = { forward_message_id: 'm', from: 'ana@example.com', to: 'bo@example.com' };
  const outside = { ...inside, cc: ['Cy <cy@elsewhere.org>'] };
  assert.ok(!forwardsOutside('mail', 'send_message', inside, TABLES));
  assert.ok(forwardsOutside('mail', 'send_message', outside, TABLES));
  // A forward that does not say its mailbox is outside; a reply is not a forward.
  assert.ok(forwardsOutside('mail', 'send_message', { forward_message_id: 'm', to: 'bo@example.com' }, TABLES));
  assert.ok(!forwardsOutside('mail', 'send_message', { to: 'cy@elsewhere.org' }, TABLES));
  assert.ok(!forwardsOutside('mail', 'send_message', { ...outside, forward_message_id: '  ' }, TABLES));
  assert.ok(!forwardsOutside('mail', 'draft_message', outside, TABLES));
  assert.deepEqual(classesOf('mail.send_message', TABLES, outside), ['send', 'publish']);
  assert.deepEqual(classesOf('mail.send_message', TABLES, inside), ['send']);
});

test('the addresses of an argument are read one by one, in lower case', () => {
  assert.deepEqual(addresses('Ana@Example.com'), ['ana@example.com']);
  assert.deepEqual(addresses('Bo <bo@elsewhere.org>, cy@example.com'), ['bo@elsewhere.org', 'cy@example.com']);
  assert.deepEqual(addresses(['"Bo, B." <bo@elsewhere.org>', ' ', 3, 'cy@example.com (Cy)']), [
    'bo@elsewhere.org',
    'cy@example.com',
  ]);
  assert.deepEqual(addresses('team: ana@example.com, bo@elsewhere.org;'), ['ana@example.com', 'bo@elsewhere.org']);
  assert.deepEqual(addresses('nobody'), []);
  assert.deepEqual(addresses(null), []);
  // A text that cannot be read is kept whole: its domain is nobody's, so a forward to it is one outside.
  assert.deepEqual(addresses('"Bo <bo@example.com>'), ['"bo <bo@example.com>']);
  assert.ok(
    forwardsOutside(
      'mail',
      'send_message',
      { forward_message_id: 'm', from: 'ana@example.com', to: '"Bo <bo@example.com>' },
      TABLES
    )
  );
  assert.equal(domainOf('Bo@Elsewhere.ORG '), 'elsewhere.org');
});

test('a connection gives what its level carries', () => {
  const reader = spec({ mcpServers: [{ server: 'mail', access: 'read' }] });
  assert.ok(gives(reader, 'mail.search_messages', TABLES));
  assert.ok(!gives(reader, 'mail.send_message', TABLES));
  // A tool nobody classed is taken to write.
  assert.ok(!gives(reader, 'mail.a_tool_added_tomorrow', TABLES));
  assert.ok(gives(spec(), 'mail.a_tool_added_tomorrow', TABLES));
  assert.ok(!gives(spec(), 'search.web_search', TABLES));
  const scoped = spec({ mcpServers: [{ server: 'mail', access: 'write', only: ['*message*'] }] });
  assert.ok(gives(scoped, 'mail.send_message', TABLES) && !gives(scoped, 'mail.search_files', TABLES));
  assert.throws(() => gives(spec(), 'current-time', TABLES), /not a tool of a server/);
});

test('every tool of a connection is reported with its escalations', () => {
  const triage = specNamed('triage');
  const decided = toolBehaviours(triage, TABLES);
  assert.equal(decided['mail.send_message'], 'ask_first');
  assert.equal(decided['mail.label_message'], 'do_it');
  assert.equal(decided['mail.get_*'], 'do_it');
  assert.equal(decided['mail.run_script'], 'leave_to_me');
  assert.equal(Object.keys(decided).length, Object.keys(CASES.tables.servers.mail?.tools ?? {}).length);
  for (const [tool, behaviour] of Object.entries(decided)) {
    if (!isPattern(tool)) {
      assert.equal(decisionFor(triage, tool, TABLES, { arguments: {} }).behaviour, behaviour);
    }
  }
  assert.deepEqual(toolEscalations(triage, TABLES), {
    'mail.label_message': [
      { argument: 'add_label_ids', includes: ['TRASH', 'SPAM'], classes: ['delete'], behaviour: 'leave_to_me' },
    ],
    'mail.manage_filter': [{ argument: 'action', equals: ['delete'], classes: ['delete'], behaviour: 'leave_to_me' }],
  });
  const reader = spec({ mcpServers: [{ server: 'mail', access: 'read' }] });
  assert.equal(toolBehaviours(reader, TABLES)['mail.get_*'], 'do_it');
  assert.equal(toolBehaviours(reader, TABLES)['mail.send_message'], 'leave_to_me');
});

test('a decision says why in a sentence', () => {
  const said = (name: string, tool: string, options?: Parameters<typeof decisionFor>[3]): string =>
    decisionFor(specNamed(name), tool, TABLES, options).sentence;
  assert.equal(said('reader', 'mail.send_message'), '`mail.send_message` can send, and the connection only reads.');
  assert.equal(said('plain', 'search.web_search'), 'The agent is not connected to what `search.web_search` belongs to.');
  assert.equal(said('scoped', 'mail.search_files'), "The agent's connection leaves `mail.search_files` out.");
  assert.equal(said('triage', 'mail.send_message', { arguments: {} }), 'Your rule “Send a message”: ask you first.');
  assert.equal(said('triage', 'anything', { classes: ['publish'] }), 'Your rule “Share a file”: do it if you asked.');
  assert.equal(said('triage', 'mail.run_script'), 'Your rule “Run a script”: leave it to you.');
  assert.equal(
    said('triage', 'mail.label_message', { arguments: { remove_label_ids: ['INBOX'] } }),
    'Your rule “Label and archive a message”: do it.'
  );
  assert.equal(
    said('plain', 'mail.a_tool_added_tomorrow'),
    'Nobody has said what `mail.a_tool_added_tomorrow` does, so it is left to you.'
  );
  assert.equal(
    said('plain', 'mail.share_file'),
    '`mail.share_file` can share or publish and create or change things, and no rule covers that: ask you first.'
  );
  assert.equal(said('plain', 'mail.run_script'), '`mail.run_script` can run a command or code, and no rule covers that: ask you first.');
  assert.equal(said('plain', 'current-time'), '`current-time` can read, and no rule covers that: do it.');
  assert.equal(
    decisionSentence({ behaviour: 'ask_first', tool: 'mail.send_message', classes: ['send'], because: 'session_rule', rule: 'Ask me' }),
    'Your rule for this session “Ask me”: ask you first.'
  );
});

test('a rule that cannot be read decides nothing', () => {
  const broken = spec({ rules: [rule(['send'], 'do_whatever')] });
  assert.throws(
    () => decisionFor(broken, 'mail.search_messages', TABLES),
    (error: unknown) =>
      error instanceof RuleError &&
      error.message ===
        "The rule “The rule on send” says 'do_whatever', which is not one of do_it, if_asked, ask_first, leave_to_me."
  );
  assert.throws(
    () => decisionFor(spec(), 'mail.some_tool', TABLES, { classes: ['teleport'] }),
    (error: unknown) =>
      error instanceof RuleError &&
      error.message ===
        "`mail.some_tool` is classed 'teleport', which is not one of read, write, send, buy, delete, publish, execute."
  );
  assert.throws(() => toolBehaviours(broken, TABLES), RuleError);
});
