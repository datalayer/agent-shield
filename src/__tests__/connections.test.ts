/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// One company per team in TypeScript, held to the cases of the Python tests (tests/test_accounting_shared_case.py).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  ConnectionSettingsRefused,
  SettingsDisagree,
  connectionSettingsRule,
  pinnedCompany,
  pinnedSetting,
  sameSetting,
  settingsWidening,
  toolLayers,
  toolVerdict,
  type ToolLayer
} from '../index.js';

const A = 'Sample Company A';
const B = 'Sample Company B';
const pin = (company: string | number) => ({ connectionSettings: { odoo: { company } } });
const TOOLS = [
  'odoo_list_companies',
  'odoo_get_context',
  'odoo_accounting_list_invoices',
  'odoo_accounting_get_invoice',
  'odoo_accounting_post_invoice'
];
const team = (company: string) => ({
  ...pin(company),
  toolAllowlist: TOOLS,
  approvalPolicy: { odoo_accounting_post_invoice: 'ask' }
});

test('a pin is kept trimmed, as a name of 1 to 128 characters or a positive id, never on a person', () => {
  assert.deepEqual(connectionSettingsRule({ odoo: { company: `  ${A}\t` } }, 'team'), { odoo: { company: A } });
  assert.deepEqual(connectionSettingsRule({ odoo: { company: 42 } }, 'organization'), { odoo: { company: 42 } });
  assert.deepEqual(connectionSettingsRule({ odoo: { company: 'x'.repeat(128) } }, 'agent'), {
    odoo: { company: 'x'.repeat(128) }
  });
  const refused: Array<[unknown, string, string | undefined]> = [
    [pin(A), "a person's own layer does not choose", 'personal'],
    [{}, 'must be an object naming a connection', undefined],
    [[], 'must be an object naming a connection', undefined],
    [{ github: { company: A } }, 'the connections it pins are odoo', undefined],
    [{ odoo: {} }, 'must be an object of its settings: company', undefined],
    [{ odoo: { database: 'books' } }, "has no setting 'database'", undefined],
    [{ odoo: { company: 0 } }, 'as an id is a positive number', undefined],
    [{ odoo: { company: 1.5 } }, "is a company's name or its id", undefined],
    [{ odoo: { company: true } }, "is a company's name or its id", undefined],
    [{ odoo: { company: '   ' } }, 'as a name is 1 to 128 characters', undefined],
    [{ odoo: { company: 'x'.repeat(129) } }, 'as a name is 1 to 128 characters', undefined]
  ];
  for (const [value, sentence, scope] of refused) {
    const rule = (value as { connectionSettings?: unknown }).connectionSettings ?? value;
    assert.throws(
      () => connectionSettingsRule(rule, scope),
      (error: unknown) => error instanceof ConnectionSettingsRefused && error.message.includes(sentence),
      sentence
    );
  }
});

test('two pins are the same as one id or one name with case aside; a name is never an id', () => {
  assert.equal(sameSetting(A, A.toUpperCase()), true);
  assert.equal(sameSetting(7, '007'), true);
  assert.equal(sameSetting('90071992547409931', '90071992547409930'), false);
  assert.equal(sameSetting(A, 1), false);
  assert.equal(sameSetting(A, B), false);
});

test('two names are the same as Python says, letter for letter', () => {
  // The cases of `tests/test_accounting_shared_case.py`.
  const cases: Array<[string | number, string, boolean]> = [
    ['Straße', 'STRASSE', true],
    ['ΟΔΟΣ', 'οδος', true],
    ['ΟΔΟΣ', 'οδοσ', true],
    ['ﬁnance', 'FINANCE', true],
    ['İ', 'i̇', true],
    ['KıTA', 'KITA', false],
    ['ᏣᎳᎩ', 'ꮳꮃꭹ', true],
    ['\u001fBooks\u0085', 'books', true],
    ['\ufeffBooks', 'books', false],
    [7, '007', true],
    [7, '٧', false],
    ['٧', '7', false],
    ['٧', '٧', true]
  ];
  for (const [left, right, same] of cases) {
    assert.equal(sameSetting(left, right), same, `${left} ${right}`);
    assert.equal(sameSetting(right, left), same, `${right} ${left}`);
  }
});

test("each session resolves to its team's company, the owner's to none, and a disagreement is refused", () => {
  const rules: Record<string, Record<string, unknown>> = {
    'organization:o': {},
    'team:ta': team(A),
    'team:tb': team(B),
    'agent:a': { toolDenylist: ['execute_code'] }
  };
  const session = (person: string, teamUid = ''): ToolLayer[] =>
    toolLayers(person, { organizationUid: 'o', teamUid, agentUid: 'a' }).map(([layer, subject]) => ({
      layer,
      subject,
      rules: rules[`${layer}:${subject}`] ?? {}
    }));
  const company = (layers: ToolLayer[]) => pinnedCompany(layers.map(entry => entry.rules as Record<string, unknown>));
  assert.equal(company(session('owner')), null);
  assert.equal(company(session('alice', 'ta')), A);
  assert.equal(company(session('bob', 'tb')), B);

  assert.deepEqual(
    [toolVerdict('odoo_accounting_post_invoice', session('alice', 'ta'))].map(v => [v.decision, v.layer]),
    [['ask', 'team']]
  );
  for (const hostile of ['Odoo_list_companies', ' odoo_list_companies', '\u043edoo_list_companies', 'odoo_list_compan', '']) {
    const said = toolVerdict(hostile, session('alice', 'ta'));
    assert.deepEqual([said.decision, said.layer, said.rule], ['deny', 'team', 'toolAllowlist'], hostile);
  }

  assert.throws(() => pinnedCompany([{}, team(A), team(B)]), SettingsDisagree);
  assert.throws(() => pinnedCompany([pin(A), pin(1)]), SettingsDisagree);
  assert.equal(pinnedCompany([pin(A), pin(A.toLowerCase())]), A);
  assert.equal(pinnedSetting([pin(7), null, {}], 'odoo', 'company'), 7);
});

test('an inner layer naming another company than the one above is said in a sentence', () => {
  const [said] = settingsWidening(team(B), pin(A), { lower: 'team', level: 'organization' });
  assert.ok(said?.includes("names another company than the organization's ('Sample Company A')"));
  assert.deepEqual(settingsWidening(team(A), pin(A), { lower: 'team', level: 'organization' }), []);
  assert.deepEqual(settingsWidening(team(A), {}, { lower: 'agent', level: 'team' }), []);
});
