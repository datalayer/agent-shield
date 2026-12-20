/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// The `purchasing` rule as a page edits and shows it: the form, its problems, the sentences, money and the period.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  PurchasingRefused,
  amountText,
  decidedByWords,
  formDomains,
  formOf,
  formProblems,
  formatMoney,
  parseAmount,
  periodLabel,
  purchasingRule,
  purchasingRuleOf,
  ruleOf,
  ruleSentences,
  spentRatio,
  spentRows,
  statusWords,
  whenWords,
  withPurchasingRule,
  withSupplier,
  withSuppliersChoice,
  type PurchasingForm,
  type PurchasingRule
} from '../index.js';

const RULE: PurchasingRule = {
  budget: { amount: 30000, currency: 'EUR', period: 'month', counted: 'person' },
  suppliers: { allowed: 'listed', domains: ['supplies.example'] },
  within_budget: 'ask',
  over_budget: 'ask_owner'
};

test('money in minor units, typed and said', () => {
  // The cases of `tests/test_purchasing.py`.
  const amounts: Array<[string, string, number | null]> = [
    ['300', 'EUR', 30000],
    ['12,50', 'EUR', 1250],
    [' 1 200.5 ', 'EUR', 120050],
    ['12.505', 'EUR', null],
    ['0', 'EUR', null],
    ['-1', 'EUR', null],
    ['1e3', 'EUR', null],
    ['abc', 'EUR', null],
    ['٣', 'EUR', null],
    ['90071992547409.92', 'EUR', null],
    ['300', 'JPY', 300],
    ['15.5', 'JPY', null],
    ['1.234', 'KWD', 1234],
    ['1.2345', 'KWD', null],
    ['7', 'ISK', 7],
    ['0.1234', 'CLF', 1234],
    ['12.5', 'HUF', 1250],
    ['3', 'XYZ', 300]
  ];
  for (const [typed, currency, minor] of amounts) {
    assert.equal(parseAmount(typed, currency), minor, `${typed} ${currency}`);
  }
  assert.equal(amountText(30000, 'EUR'), '300');
  assert.equal(amountText(1250, 'EUR'), '12.50');
  assert.equal(formatMoney(30000, 'EUR'), '€300.00');
});

test('a stored rule becomes the form and back, unchanged', () => {
  const form = formOf(RULE);
  assert.equal(form.suppliers, 'one');
  assert.equal(form.oneSupplier, 'supplies.example');
  assert.equal(form.amount, '300');
  assert.deepEqual(formProblems(form), []);
  assert.deepEqual(ruleOf(form), RULE);
  // What the form saves, the rule's own check takes as it is.
  assert.deepEqual(purchasingRule(ruleOf(form)), RULE);
});

test('a new form starts with a budget, any supplier, asked of the person, refused over it', () => {
  const form = formOf(null);
  assert.deepEqual(
    [form.budgetOn, form.currency, form.period, form.counted, form.suppliers, form.withinBudget, form.overBudget],
    [true, 'EUR', 'month', 'person', 'any', 'ask', 'refuse']
  );
  assert.deepEqual(formProblems(form), ['Budget: “nothing” is not an amount such as 300 or 12.50.']);
});

test('the form’s problems, and a form with none is a rule the check takes', () => {
  const base = formOf(null);
  // The third field: the form is stricter than the check, which takes `{suppliers: {allowed: 'any'}}` (it names
  // suppliers) though it narrows nothing: the form asks for a budget or a supplier, or the policy removed.
  const cases: Array<[Partial<PurchasingForm>, RegExp | null, 'form only'?]> = [
    [{ amount: '300' }, null],
    [{ amount: '300', suppliers: 'one', oneSupplier: '' }, /name the one supplier/],
    [{ amount: '300', suppliers: 'one', oneSupplier: 'not a domain' }, /not a domain/],
    [{ amount: '300', suppliers: 'list', supplierList: [] }, /at least one supplier/],
    [{ amount: '300', suppliers: 'list', supplierList: ['a.example', 'B.example'] }, null],
    [{ budgetOn: false, suppliers: 'any' }, /a budget, a supplier, or both/, 'form only'],
    [{ budgetOn: false, suppliers: 'one', oneSupplier: 'a.example' }, null],
    [{ amount: '300', currency: 'eur' }, /not a currency/]
  ];
  for (const [patch, problem, formOnly] of cases) {
    const form = { ...base, ...patch };
    const problems = formProblems(form);
    if (problem === null) {
      assert.deepEqual(problems, [], JSON.stringify(patch));
      assert.doesNotThrow(() => purchasingRule(ruleOf(form)), JSON.stringify(patch));
    } else {
      assert.ok(problems.some(said => problem.test(said)), `${JSON.stringify(patch)}: ${problems.join(' ')}`);
      if (!formOnly) {
        assert.throws(() => purchasingRule(ruleOf(form)), PurchasingRefused, JSON.stringify(patch));
      }
    }
  }
});

test('suppliers: added once, cleaned; moving between one and a list keeps what was typed', () => {
  assert.deepEqual(withSupplier(['a.example'], ' A.example '), ['a.example']);
  assert.deepEqual(withSupplier(['a.example'], 'b.example'), ['a.example', 'b.example']);
  assert.deepEqual(withSupplier(['a.example'], '  '), ['a.example']);
  const one = { ...formOf(null), suppliers: 'one' as const, oneSupplier: 'a.example' };
  assert.deepEqual(withSuppliersChoice(one, 'list').supplierList, ['a.example']);
  const list = { ...formOf(null), suppliers: 'list' as const, supplierList: ['b.example', 'c.example'] };
  assert.equal(withSuppliersChoice(list, 'one').oneSupplier, 'b.example');
  assert.deepEqual(formDomains(withSuppliersChoice(list, 'any')), []);
});

test('a layer written back whole, its purchasing rule replaced or removed', () => {
  const rules = { version: 4, agentProtocols: { protocols: ['pap'] }, purchasing: RULE };
  assert.deepEqual(purchasingRuleOf(rules), RULE);
  assert.equal(purchasingRuleOf({}), null);
  assert.deepEqual(withPurchasingRule(rules, null), { agentProtocols: { protocols: ['pap'] } });
  assert.deepEqual(withPurchasingRule(rules, { suppliers: { allowed: 'any' } }), {
    agentProtocols: { protocols: ['pap'] },
    purchasing: { suppliers: { allowed: 'any' } }
  });
});

test('the rule in sentences', () => {
  assert.deepEqual(ruleSentences(RULE), [
    '€300.00 a month, for each person.',
    'Within it, the person approves each purchase.',
    'Over it, an owner is asked.',
    'Only from supplies.example.'
  ]);
  assert.deepEqual(ruleSentences({ suppliers: { allowed: 'listed', domains: ['a.example', 'b.example'] } }), [
    'No budget: the person approves each purchase.',
    'Only from these suppliers: a.example, b.example.'
  ]);
  assert.equal(ruleSentences(null).length, 1);
});

test('the period, the bar and the orders’ words', () => {
  assert.equal(periodLabel({ start: '2026-12-01T00:00:00Z', end: '2027-01-01T00:00:00Z' }), '1 December 2026 to 31 December 2026');
  assert.equal(periodLabel({ start: '2026-12-19T00:00:00Z', end: '2026-12-20T00:00:00Z' }), '19 December 2026');
  assert.equal(periodLabel({ start: 'no', end: 'date' }), '');
  assert.deepEqual(spentRatio(15000, 30000), { fill: 0.5, ratio: 0.5, state: 'within' });
  assert.equal(spentRatio(24000, 30000).state, 'near');
  assert.equal(spentRatio(36000, 30000).state, 'over');
  assert.equal(spentRatio(36000, 30000).fill, 1);
  const rows = spentRows(
    { spent: [{ subject: 'u1', name: 'Leo', amount: 100, currency: 'EUR' }, { subject: 'u2', amount: 900, currency: 'USD' }] },
    RULE.budget
  );
  assert.deepEqual(rows.map(row => [row.label, row.comparable]), [['u2', false], ['Leo', true]]);
  assert.equal(statusWords('bought'), 'Bought');
  assert.equal(statusWords('something_new'), 'something_new');
  assert.equal(decidedByWords('owner'), 'An owner');
  assert.equal(decidedByWords(undefined), '—');
  assert.equal(whenWords('2026-12-18T10:42:00Z'), '18 Dec, 10:42 UTC');
});
