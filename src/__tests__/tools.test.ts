/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// Per tool, per person in TypeScript, held to the cases of the Python tests (tests/test_tool_layers.py).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  DEFAULT_LAYER,
  decidedAbove,
  editedRules,
  isDestructive,
  layerSays,
  layerTools,
  layerWords,
  ownDecision,
  toolEntries,
  toolLayers,
  toolTitle,
  toolVerdict,
  verdictReason,
  type ToolLayer
} from '../index.js';

test('an organization call reads the organization, its team, then the person', () => {
  assert.deepEqual(toolLayers('leo', { organizationUid: 'org', teamUid: 'team' }), [
    ['organization', 'org'],
    ['team', 'team'],
    ['personal', 'leo']
  ]);
  assert.deepEqual(toolLayers('leo'), [['personal', 'leo']]);
  assert.deepEqual(toolLayers('leo', { teamUid: 'team' }), [['personal', 'leo']]);
});

test("an agent's own layer comes last, after the entity it runs for, and only narrows", () => {
  assert.deepEqual(toolLayers('sarah', { organizationUid: 'org', teamUid: 'team', agentUid: 'agent-1' }), [
    ['organization', 'org'],
    ['team', 'team'],
    ['personal', 'sarah'],
    ['agent', 'agent-1']
  ]);
  assert.deepEqual(toolLayers('sarah', { agentUid: 'agent-1' }), [
    ['personal', 'sarah'],
    ['agent', 'agent-1']
  ]);
  assert.equal(layerWords('agent'), 'the agent');
  assert.equal(decidedAbove({ decision: 'deny', layer: 'team' }, 'agent'), true);
  assert.equal(decidedAbove({ decision: 'deny', layer: 'agent' }, 'personal'), false);
});

test('what one layer says', () => {
  const denied = layerSays('x', { toolDenylist: ['x'] }, { layer: 'team', subject: 't' });
  assert.deepEqual([denied?.decision, denied?.rule, denied?.subject], ['deny', 'toolDenylist', 't']);
  const outside = layerSays('y', { toolAllowlist: ['x'] }, { layer: 'team' });
  assert.deepEqual([outside?.decision, outside?.rule], ['deny', 'toolAllowlist']);
  assert.equal(layerSays('x', { toolAllowlist: ['x'] }, { layer: 'team' }), null);
  // An empty (or blank) allowlist is no allowlist.
  assert.equal(layerSays('y', { toolAllowlist: [' '] }, { layer: 'team' }), null);
  assert.equal(layerSays('x', { approvalPolicy: { x: 'ask' } }, { layer: 'team' })?.decision, 'ask');
  assert.equal(layerSays('x', { approvalPolicy: { x: 'allow' } }, { layer: 'team' })?.decision, 'allow');
  // The denylist wins over the layer's own allow.
  assert.equal(layerSays('x', { toolDenylist: ['x'], approvalPolicy: { x: 'allow' } }, { layer: 'team' })?.decision, 'deny');
});

test('the destructive sentinel asks of destructive tools, and a tool of the same layer lifts it', () => {
  const rules = { approvalPolicy: { destructiveHint: 'ask' } };
  assert.equal(layerSays('x', rules, { layer: 'organization', destructive: true })?.rule, 'approvalPolicy.destructiveHint');
  assert.equal(layerSays('x', rules, { layer: 'organization' }), null);
  const lifted = { approvalPolicy: { destructiveHint: 'ask', x: 'allow' } };
  assert.equal(layerSays('x', lifted, { layer: 'organization', destructive: true })?.decision, 'allow');
});

test('an approval mode nobody wrote is refused, not read as allow', () => {
  for (const mode of ['deny', 'never', null, '']) {
    assert.throws(
      () => layerSays('x', { approvalPolicy: { x: mode as unknown as string } }, { layer: 'team' }),
      /expected one of ask, allow/
    );
  }
});

test('destructive by its hint or by a list', () => {
  assert.ok(isDestructive('x', { destructiveHint: true }));
  assert.ok(isDestructive('x', {}, ['x']));
  assert.ok(!isDestructive('x', { destructiveHint: false }, ['y']));
});

test('the strictest word wins, credited to the first that said it', () => {
  const said = toolVerdict('x', [
    { layer: 'organization', subject: 'org', rules: { approvalPolicy: { x: 'ask' } } },
    { layer: 'team', subject: 'team', rules: { approvalPolicy: { x: 'ask' } } },
    { layer: 'personal', subject: 'leo', rules: { approvalPolicy: { x: 'allow' } } }
  ]);
  assert.deepEqual([said.decision, said.layer, said.subject], ['ask', 'organization', 'org']);
  assert.equal(verdictReason(said), 'organization: approvalPolicy');
});

test('a lower allow does not lift a sentinel above', () => {
  const layers: ToolLayer[] = [
    { layer: 'organization', subject: 'org', rules: { approvalPolicy: { destructiveHint: 'ask' } } },
    { layer: 'personal', subject: 'leo', rules: { approvalPolicy: { x: 'allow' } } }
  ];
  assert.equal(toolVerdict('x', layers, { destructive: true }).decision, 'ask');
});

test('no layer naming the tool falls to the default', () => {
  const said = toolVerdict('x', [
    { layer: 'organization', subject: 'org', rules: {} },
    { layer: 'personal', subject: 'leo', rules: {} }
  ]);
  assert.deepEqual(said, {
    decision: 'allow',
    layer: DEFAULT_LAYER,
    rule: 'default',
    subject: '',
    detail: "no layer names 'x': the default allows it"
  });
  assert.equal(toolVerdict('x', [], { default: 'ask' }).decision, 'ask');
});

test('each decision moves the tool and keeps the rest', () => {
  const rules = { toolDenylist: ['x', 'y'], approvalPolicy: { z: 'ask' }, maxCallsPerMinute: 10 };
  const asked = editedRules(rules, 'x', 'ask');
  assert.deepEqual(asked, { toolDenylist: ['y'], approvalPolicy: { z: 'ask', x: 'ask' }, maxCallsPerMinute: 10 });
  const denied = editedRules(asked, 'z', 'deny');
  assert.deepEqual(denied, { toolDenylist: ['y', 'z'], approvalPolicy: { x: 'ask' }, maxCallsPerMinute: 10 });
  const cleared = editedRules(editedRules(denied, 'y', 'inherit'), 'z', 'inherit');
  assert.deepEqual(cleared, { approvalPolicy: { x: 'ask' }, maxCallsPerMinute: 10 });
  assert.deepEqual(editedRules(cleared, 'x', 'inherit'), { maxCallsPerMinute: 10 });
  assert.deepEqual(rules, { toolDenylist: ['x', 'y'], approvalPolicy: { z: 'ask' }, maxCallsPerMinute: 10 });
});

test('a tool allowed or asked about joins the allowlist; an unknown decision is refused', () => {
  assert.deepEqual(editedRules({ toolAllowlist: ['a'] }, 'b', 'ask').toolAllowlist, ['a', 'b']);
  assert.deepEqual(editedRules({ toolAllowlist: ['a'] }, 'b', 'deny').toolAllowlist, ['a']);
  assert.throws(() => editedRules({}, 'x', 'maybe'), /a decision is one of/);
});

test('a layer’s words by tool, without the sentinel', () => {
  const rules = { approvalPolicy: { destructiveHint: 'ask', b: 'allow', a: 'ask' }, toolDenylist: ['c'] };
  assert.deepEqual(layerTools(rules), [
    { tool: 'a', decision: 'ask', rule: 'approvalPolicy' },
    { tool: 'b', decision: 'allow', rule: 'approvalPolicy' },
    { tool: 'c', decision: 'deny', rule: 'toolDenylist' }
  ]);
  assert.equal(ownDecision(rules, 'a'), 'ask');
  assert.equal(ownDecision(rules, 'd'), 'inherit');
  assert.equal(ownDecision(undefined, 'a'), 'inherit');
});

test('an editor’s entries: the level’s own word, and what applies, by whom', () => {
  const layers: ToolLayer[] = [
    { layer: 'organization', subject: 'org', rules: { toolDenylist: ['post'] } },
    { layer: 'team', subject: 'collaborators', rules: { approvalPolicy: { draft: 'ask' } } },
    { layer: 'personal', subject: 'leo', rules: { approvalPolicy: { post: 'allow', read: 'allow' } } }
  ];
  const entries = toolEntries([{ name: 'read' }, { name: 'draft' }, { name: 'post' }, { name: 'other' }], layers, 'personal');
  assert.deepEqual(
    entries.map(entry => [entry.tool.name, entry.own, entry.verdict.decision, entry.verdict.layer]),
    [
      ['read', 'allow', 'allow', 'personal'],
      ['draft', 'inherit', 'ask', 'team'],
      ['post', 'allow', 'deny', 'organization'],
      ['other', 'inherit', 'allow', 'platform']
    ]
  );
});

test('what a stricter level decided is locked, never what it allowed', () => {
  const denied = { decision: 'deny' as const, layer: 'organization' };
  assert.equal(decidedAbove(denied, 'personal'), true);
  assert.equal(decidedAbove(denied, 'team'), true);
  assert.equal(decidedAbove(denied, 'organization'), false);
  assert.equal(decidedAbove({ decision: 'allow', layer: 'organization' }, 'personal'), false);
  assert.equal(decidedAbove({ decision: 'ask', layer: 'platform' }, 'personal'), false);
});

test('who decided, and a tool’s name, as a person reads them', () => {
  assert.equal(layerWords('organization'), 'your organization');
  assert.equal(layerWords('team'), 'your team');
  assert.equal(layerWords('personal'), 'you');
  assert.equal(layerWords('platform'), 'the default');
  assert.equal(toolTitle({ name: 'jupyter___run_cell' }), 'run cell');
  assert.equal(toolTitle({ name: 'x___y', title: 'Do the thing' }), 'Do the thing');
});
