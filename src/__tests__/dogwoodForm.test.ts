/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// A Shield document's `dogwood` section as a page edits it: the problems a browser can tell, the summary, the document.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import {
  DOGWOOD_EXAMPLE,
  MAX_TEMPORAL_OPERATORS,
  MAX_TEMPORAL_POLICIES,
  MAX_WINDOW_SECONDS,
  dogwoodFormOf,
  dogwoodOf,
  dogwoodProblems,
  dogwoodSummary,
  dogwoodSummarySentence,
  withDogwood,
  withDogwoodExample,
  type DogwoodForm
} from '../index.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');

const form = (policies: string): DogwoodForm => ({ policies, mode: 'enforce' });
const temporal = (name: string, body: string): string =>
  `@id("${name}")\nforbid (principal, action, resource)\nwhen temporal { ${body} };\n`;
const PRED = 'Datalayer::Action::"bank___transfer"::request{ eventResource: resource }';

test('the quotas are the Python parser’s', () => {
  const python = readFileSync(join(root, 'agent_shield', 'policy', 'dogwood.py'), 'utf8');
  const constant = (name: string): string => (new RegExp(`^${name} = (.+)$`, 'm').exec(python)?.[1] ?? '').trim();
  assert.equal(constant('MAX_TEMPORAL_POLICIES'), String(MAX_TEMPORAL_POLICIES));
  assert.equal(constant('MAX_TEMPORAL_OPERATORS'), String(MAX_TEMPORAL_OPERATORS));
  assert.equal(constant('MAX_WINDOW_SECONDS'), '24 * 3600');
  assert.deepEqual([MAX_TEMPORAL_POLICIES, MAX_TEMPORAL_OPERATORS, MAX_WINDOW_SECONDS], [20, 3, 86400]);
});

test('the example holds, and its summary names its policies', () => {
  assert.deepEqual(dogwoodProblems(form(DOGWOOD_EXAMPLE)), []);
  const summary = dogwoodSummary(form(DOGWOOD_EXAMPLE));
  assert.deepEqual(summary, {
    policies: 2,
    temporal: 1,
    ids: ['everything but posting an entry', 'an entry is posted only once drafted within the hour']
  });
  assert.equal(dogwoodSummarySentence(summary), '2 policies, 1 of them temporal.');
  assert.equal(dogwoodSummarySentence({ policies: 1, temporal: 0, ids: [] }), '1 policy, none temporal.');
});

test('an empty set is refused, as deny by default would refuse everything', () => {
  const empty = ['The policy set is empty: deny by default would refuse everything.'];
  assert.deepEqual(dogwoodProblems(form('  \n')), empty);
  assert.deepEqual(dogwoodProblems(form('// only a comment\n')), empty);
});

test('unbalanced brackets and an unclosed quote are said with their line', () => {
  assert.deepEqual(dogwoodProblems(form('permit (principal, action, resource\n;')), ['Line 1: ‘(’ is never closed.']);
  assert.deepEqual(dogwoodProblems(form('permit (principal, action, resource) when { true ];')), [
    'Line 1: ‘]’ does not close the ‘{’ of line 1.'
  ]);
  assert.deepEqual(dogwoodProblems(form('permit (principal, action, resource));')), ['Line 1: ‘)’ closes nothing.']);
  assert.deepEqual(dogwoodProblems(form('@id("open)\npermit (principal, action, resource);')), [
    'Line 1: a quote is never closed.'
  ]);
  // A bracket in a string or a comment is not one.
  assert.deepEqual(dogwoodProblems(form('// a ( comment\n@id("a { b")\npermit (principal, action, resource);')), []);
});

test('each statement starts with an annotation or permit or forbid, and ends with a semicolon', () => {
  assert.deepEqual(dogwoodProblems(form('allow (principal, action, resource);')), [
    'Policy 0 (line 1): a policy starts with an annotation such as @id("…"), then permit or forbid.'
  ]);
  assert.deepEqual(dogwoodProblems(form('permit (principal, action, resource);\n@id("last")\nforbid (principal, action, resource)')), [
    'Last (line 2): a policy ends with ‘;’.'
  ]);
});

test('AgentCore’s quotas: operators per policy, windows, temporal policies', () => {
  const four = `formerly within 1h ${PRED} && previous within 1m ${PRED} && formerly within 2m ${PRED} && formerly within 3m ${PRED}`;
  assert.deepEqual(dogwoodProblems(form(temporal('busy', four))), [
    'Busy holds 4 temporal operators, over AgentCore’s quota of 3 per policy.'
  ]);
  const counted = `exists (n: Long). (count for (t: Timepoint). where (formerly within 1h (${PRED} && tp(t)))) == n && n > 5`;
  assert.deepEqual(dogwoodProblems(form(temporal('counted', counted))), []);
  assert.deepEqual(dogwoodProblems(form(temporal('long', `formerly within 25h ${PRED}`))), [
    'Long looks back 25h, over the 24-hour window AgentCore allows.'
  ]);
  assert.deepEqual(dogwoodProblems(form(temporal('weeks', `formerly within 2w ${PRED}`))), [
    'Weeks: “within 2w” is not a window; write a number and s, m, h or d, such as 1h.'
  ]);
  assert.deepEqual(dogwoodProblems(form(temporal('a day', `formerly within 1d ${PRED}`))), []);
  const many = Array.from({ length: MAX_TEMPORAL_POLICIES + 1 }, (_, n) => temporal(`p${n}`, `formerly within 1h ${PRED}`));
  assert.deepEqual(dogwoodProblems(form(many.join('\n'))), [
    'The set holds 21 temporal policies, over AgentCore’s quota of 20 per policy engine.'
  ]);
  assert.deepEqual(dogwoodProblems(form(many.slice(1).join('\n'))), []);
});

test('a temporal block holds no ||, which plain Cedar clauses may', () => {
  assert.deepEqual(dogwoodProblems(form(temporal('either', `formerly within 1h ${PRED} || formerly within 2h ${PRED}`))), [
    'Either: Dogwood has no ‘||’ in a temporal block; write two policies.'
  ]);
  assert.deepEqual(dogwoodProblems(form('permit (principal, action, resource) when { true || false };')), []);
});

test('the section is put into a Shield document and read from it, every other section kept', () => {
  const shield = { scope: 'organization', network: { fetch: ['a.example'] } };
  const value: DogwoodForm = { policies: DOGWOOD_EXAMPLE, mode: 'log_only' };
  const written = withDogwood(shield, value);
  assert.deepEqual(written, { ...shield, dogwood: { policies: DOGWOOD_EXAMPLE, mode: 'log_only' } });
  assert.deepEqual(dogwoodOf(written), value);
  assert.deepEqual(withDogwood(written, null), shield);
  assert.equal(dogwoodOf(shield), null);
  assert.deepEqual(dogwoodFormOf(null), { policies: '', mode: 'enforce' });
  assert.deepEqual(dogwoodFormOf({ policies: 'x' }), { policies: 'x', mode: 'enforce' });
});

test('loading the example fills an empty set and adds to one that holds something', () => {
  assert.equal(withDogwoodExample(form('')).policies, DOGWOOD_EXAMPLE);
  const kept = withDogwoodExample(form('permit (principal, action, resource);\n\n'), 'forbid (principal, action, resource);');
  assert.equal(kept.policies, 'permit (principal, action, resource);\n\nforbid (principal, action, resource);');
});
