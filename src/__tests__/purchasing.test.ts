/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// The `purchasing` rule in TypeScript, held to the cases of the Python tests (tests/test_purchasing.py).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  BOUGHT,
  HELD,
  HOLD_SECONDS,
  PurchasingRefused,
  decidePurchase,
  ledgerReserved,
  ledgerSettled,
  ledgerTotals,
  periodBounds,
  purchaseRefusal,
  purchasingRule,
  subjectOf,
  supplierRefusal,
  type PurchasingPolicy
} from '../index.js';

const BUDGET = { amount: 30000, currency: 'EUR', period: 'month', counted: 'person' } as const;

test('a budget and suppliers, with the defaults', () => {
  const rule = purchasingRule({ budget: BUDGET, suppliers: { allowed: 'listed', domains: ['Supplies.Example'] } });
  assert.deepEqual(rule, {
    budget: BUDGET,
    suppliers: { allowed: 'listed', domains: ['supplies.example'] },
    within_budget: 'ask',
    over_budget: 'refuse'
  });
});

test('a budget-only rule', () => {
  const rule = purchasingRule({ budget: BUDGET, within_budget: 'allow', over_budget: 'ask_owner' });
  assert.deepEqual(rule, { budget: BUDGET, within_budget: 'allow', over_budget: 'ask_owner' });
  assert.equal(supplierRefusal(rule, 'anything.example'), '');
});

test('a suppliers-only rule says nothing of a budget', () => {
  assert.deepEqual(purchasingRule({ suppliers: { allowed: 'listed', domains: ['a.example'] } }), {
    suppliers: { allowed: 'listed', domains: ['a.example'] }
  });
  assert.throws(() => purchasingRule({ suppliers: { allowed: 'any' }, within_budget: 'allow' }), /set 'budget' too/);
  assert.throws(() => purchasingRule({ suppliers: { allowed: 'any' }, over_budget: 'refuse' }), /set 'budget' too/);
});

test('any, one or several suppliers; a subdomain is another supplier', () => {
  const anyone = purchasingRule({ suppliers: { allowed: 'any' } });
  assert.equal(supplierRefusal(anyone, 'whoever.example'), '');
  assert.equal(supplierRefusal(null, 'whoever.example'), '');
  const one = purchasingRule({ suppliers: { allowed: 'listed', domains: ['a.example'] } });
  assert.equal(supplierRefusal(one, 'a.example'), '');
  assert.match(supplierRefusal(one, 'https://b.example/x'), /b\.example is not one of the suppliers/);
  assert.ok(supplierRefusal(one, 'shop.a.example'));
  const several = purchasingRule({ suppliers: { allowed: 'listed', domains: ['a.example', 'b.example', 'a.example'] } });
  assert.deepEqual(several.suppliers, { allowed: 'listed', domains: ['a.example', 'b.example'] });
  assert.equal(supplierRefusal(several, 'B.example'), '');
  assert.ok(supplierRefusal(several, 'c.example'));
});

const WRONG: Array<[unknown, RegExp]> = [
  [{}, /a budget, suppliers, or both/],
  [[], /must be an object/],
  [{ budget: BUDGET, limit: 3 }, /has no limit/],
  [{ budget: { ...BUDGET, amount: 0 } }, /at least 1/],
  [{ budget: { ...BUDGET, amount: 12.5 } }, /whole number/],
  [{ budget: { ...BUDGET, amount: true } }, /whole number/],
  [{ budget: { ...BUDGET, currency: 'eur' } }, /three capital letters/],
  [{ budget: { ...BUDGET, period: 'year' } }, /day, week, month/],
  [{ budget: { ...BUDGET, counted: 'team' } }, /person, organization/],
  [{ budget: { amount: 1, currency: 'EUR' } }, /needs period, counted/],
  [{ budget: { ...BUDGET, extra: 1 } }, /has no extra/],
  [{ budget: BUDGET, within_budget: 'maybe' }, /ask, allow/],
  [{ budget: BUDGET, over_budget: 'allow' }, /refuse, ask_owner/],
  [{ suppliers: { allowed: 'listed' } }, /list of domains/],
  [{ suppliers: { allowed: 'listed', domains: [] } }, /at least one domain/],
  [{ suppliers: { allowed: 'listed', domains: ['not a domain'] } }, /not a domain/],
  [{ suppliers: { allowed: 'any', domains: ['a.example'] } }, /leave out 'domains'/],
  [{ suppliers: { allowed: 'some' } }, /any, listed/],
  [{ suppliers: ['a.example'] }, /must be an object/]
];

test('a wrong rule is refused in a sentence', () => {
  for (const [value, said] of WRONG) {
    assert.throws(() => purchasingRule(value), (error: unknown) => error instanceof PurchasingRefused && said.test(error.message), JSON.stringify(value));
  }
});

test('UTC calendar periods, the week from Monday', () => {
  const at = new Date(Date.UTC(2026, 11, 19, 15, 30)); // a Saturday
  const day = (y: number, m: number, d: number) => new Date(Date.UTC(y, m - 1, d)).toISOString();
  const iso = ([start, end]: [Date, Date]) => [start.toISOString(), end.toISOString()];
  assert.deepEqual(iso(periodBounds('day', at)), [day(2026, 12, 19), day(2026, 12, 20)]);
  assert.deepEqual(iso(periodBounds('week', at)), [day(2026, 12, 14), day(2026, 12, 21)]);
  assert.deepEqual(iso(periodBounds('month', at)), [day(2026, 12, 1), day(2027, 1, 1)]);
  // A Sunday belongs to the week that started the Monday before.
  assert.deepEqual(iso(periodBounds('week', new Date(Date.UTC(2026, 11, 20, 23)))), [day(2026, 12, 14), day(2026, 12, 21)]);
  assert.throws(() => periodBounds('year', at));
});

test('whose spending is summed', () => {
  assert.equal(subjectOf({ budget: BUDGET }, 'org-1', 'u-1'), 'u-1');
  assert.equal(subjectOf({ budget: { ...BUDGET, counted: 'organization' } }, 'org-1', 'u-1'), 'org-1');
});

test('a hold is taken once and refused over the budget', () => {
  let [ok, entries] = ledgerReserved({}, 'p1', 2000, { budget: 3000, now: 100 });
  assert.ok(ok);
  assert.equal(entries.p1?.state, HELD);
  [ok, entries] = ledgerReserved(entries, 'p1', 2000, { budget: 3000, now: 101 });
  assert.ok(ok);
  assert.deepEqual(ledgerTotals(entries, 101), [0, 2000]);
  [ok, entries] = ledgerReserved(entries, 'p2', 1500, { budget: 3000, now: 102 });
  assert.ok(!ok);
  assert.ok(!('p2' in entries));
  [ok, entries] = ledgerReserved(entries, 'p2', 1500, { budget: 3000, now: 103, overBudgetAllowed: true });
  assert.ok(ok);
  assert.deepEqual(ledgerTotals(entries, 103), [0, 3500]);
});

test('a decline releases, a purchase counts once, a lapsed hold drops', () => {
  let [, entries] = ledgerReserved({}, 'p1', 1000, { budget: 3000, now: 0 });
  [, entries] = ledgerReserved(entries, 'p2', 1000, { budget: 3000, now: 0 });
  entries = ledgerSettled(entries, 'p1', 1000, { bought: false, now: 1 });
  assert.ok(!('p1' in entries));
  entries = ledgerSettled(entries, 'p2', 1000, { bought: true, now: 2 });
  assert.equal(entries.p2?.state, BOUGHT);
  assert.deepEqual(ledgerTotals(entries, 2), [1000, 0]);
  assert.deepEqual(ledgerTotals(ledgerSettled(entries, 'p2', 1000, { bought: true, now: 2.5 }), 2.5), [1000, 0]);
  assert.equal(ledgerSettled(entries, 'p2', 1000, { bought: false, now: 3 }).p2?.state, BOUGHT);
  [, entries] = ledgerReserved(entries, 'p3', 2000, { budget: 3000, now: 10 });
  assert.deepEqual(ledgerTotals(entries, 10 + HOLD_SECONDS), [1000, 0]);
  const [fits] = ledgerReserved(entries, 'p4', 2000, { budget: 3000, now: 10 + HOLD_SECONDS });
  assert.ok(fits);
});

test('an amount that is not a whole, non-negative number of minor units is refused', () => {
  const [, entries] = ledgerReserved({}, 'p1', 3000, { budget: 3000, now: 0 });
  for (const amount of [-500, 12.5, true, '100']) {
    assert.throws(() => ledgerReserved(entries, 'p2', amount as number, { budget: 3000, now: 0 }), /whole number of minor units/);
    assert.throws(() => ledgerSettled(entries, 'p2', amount as number, { bought: true, now: 0 }), /whole number of minor units/);
  }
});

const policy = (organization: string, owners: string[], rule: Record<string, unknown>): PurchasingPolicy => ({
  organization,
  owners,
  rule: purchasingRule(rule)
});
const buy = (fits: Record<string, boolean>, fields: { currency?: string; merchant?: string; ownerApproved?: boolean } = {}) => ({
  amount: 1,
  currency: fields.currency ?? 'EUR',
  merchant: fields.merchant ?? 'a.example',
  fits,
  ownerApproved: fields.ownerApproved
});

test('no rule asks the person', () => {
  const decision = decidePurchase([], { amount: 1000, currency: 'EUR', merchant: 'a.example', fits: {} });
  assert.equal(decision.outcome, 'ask_person');
  assert.equal(decision.refused, false);
});

test('a supplier not listed is refused before any budget', () => {
  const listed = policy('org-1', ['sarah'], { budget: BUDGET, suppliers: { allowed: 'listed', domains: ['a.example'] } });
  assert.equal(purchaseRefusal([listed], { currency: 'EUR', merchant: 'b.example' })?.outcome, 'supplier_not_approved');
  const decision = decidePurchase([listed], buy({ 'org-1': true }, { merchant: 'b.example' }));
  assert.equal(decision.outcome, 'supplier_not_approved');
  assert.ok(decision.refused);
  assert.equal(decision.organization, 'org-1');
});

test('a purchase in another currency than the budget is refused', () => {
  const decision = decidePurchase([policy('org-1', ['sarah'], { budget: BUDGET })], buy({ 'org-1': true }, { currency: 'USD' }));
  assert.equal(decision.outcome, 'not_the_budget_currency');
  assert.equal(decision.sentence, "Your organization's purchasing budget is in EUR; this purchase is in USD.");
});

test('a budget not counted throws', () => {
  assert.throws(() => decidePurchase([policy('org-1', ['sarah'], { budget: BUDGET })], buy({})), /org-1 was not counted/);
});

test('within the budget, asked or allowed; two organizations ask unless both allow', () => {
  const asking = policy('org-1', ['sarah'], { budget: BUDGET });
  const allowing = policy('org-2', ['sarah'], { budget: BUDGET, within_budget: 'allow' });
  const fits = { 'org-1': true, 'org-2': true };
  assert.equal(decidePurchase([asking], buy(fits)).outcome, 'ask_person');
  const allowed = decidePurchase([allowing], buy(fits));
  assert.equal(allowed.outcome, 'allow');
  assert.deepEqual(allowed.allowedBy, ['org-2']);
  assert.equal(decidePurchase([asking, allowing], buy(fits)).outcome, 'ask_person');
});

test('a suppliers-only rule does not buy without asking', () => {
  const listed = policy('org-1', ['sarah'], { suppliers: { allowed: 'listed', domains: ['a.example'] } });
  assert.equal(decidePurchase([listed], buy({})).outcome, 'ask_person');
});

test('over the budget, refused or asked of the owners; one refusing is a refusal', () => {
  const refusing = policy('org-1', ['sarah'], { budget: BUDGET });
  const askingOwner = policy('org-2', ['sarah', 'omar'], { budget: BUDGET, over_budget: 'ask_owner' });
  const refused = decidePurchase([refusing], buy({ 'org-1': false }));
  assert.equal(refused.outcome, 'over_the_budget');
  assert.deepEqual(refused.over, ['org-1']);
  const owner = decidePurchase([askingOwner], buy({ 'org-2': false }));
  assert.equal(owner.outcome, 'ask_owner');
  assert.deepEqual(owner.owners, ['omar', 'sarah']);
  const both = decidePurchase([askingOwner, refusing], buy({ 'org-1': false, 'org-2': false }));
  assert.equal(both.outcome, 'over_the_budget');
  assert.equal(both.organization, 'org-1');
});

test('over a budget with no owner to ask is refused', () => {
  const orphan = policy('org-1', [], { budget: BUDGET, over_budget: 'ask_owner' });
  const decision = decidePurchase([orphan], buy({ 'org-1': false }));
  assert.equal(decision.outcome, 'over_the_budget');
  assert.match(decision.sentence, /no owner to ask/);
});

test('an ownerless budget is refused whatever owners another one has', () => {
  const orphan = policy('org-1', [], { budget: BUDGET, over_budget: 'ask_owner' });
  const owned = policy('org-2', ['sarah'], { budget: BUDGET, over_budget: 'ask_owner' });
  for (const policies of [[orphan, owned], [owned, orphan]]) {
    const decision = decidePurchase(policies, buy({ 'org-1': false, 'org-2': false }));
    assert.equal(decision.outcome, 'over_the_budget');
    assert.match(decision.sentence, /no owner to ask/);
    assert.equal(decision.organization, 'org-1');
    assert.deepEqual(decision.owners, []);
  }
  // Within its budget, an organization with no owner has nothing to ask one.
  const asked = decidePurchase([orphan, owned], buy({ 'org-1': true, 'org-2': false }));
  assert.equal(asked.outcome, 'ask_owner');
  assert.deepEqual(asked.owners, ['sarah']);
});

test('any key is held and counted as another, the names an object inherits included', () => {
  for (const key of ['toString', 'constructor', '__proto__', 'hasOwnProperty']) {
    const [refused, none] = ledgerReserved({}, key, 100, { budget: 1, now: 0 });
    assert.equal(refused, false, key);
    assert.deepEqual(Object.keys(none), [], key);
    const [held, entries] = ledgerReserved({}, key, 100, { budget: 100, now: 0 });
    assert.equal(held, true, key);
    assert.deepEqual(ledgerTotals(entries, 0), [0, 100], key);
    assert.deepEqual(Object.keys(ledgerSettled(entries, key, 100, { bought: false, now: 1 })), [], key);
    const bought = ledgerSettled(entries, key, 100, { bought: true, now: 1 });
    assert.deepEqual(Object.keys(bought), [key], key);
    assert.deepEqual(ledgerTotals(bought, 1), [100, 0], key);
    // Kept as JSON and read back, it still counts.
    const kept = JSON.parse(JSON.stringify(bought)) as typeof bought;
    assert.equal(ledgerReserved(kept, 'p2', 1, { budget: 100, now: 2 })[0], false, key);
  }
  assert.throws(() => decidePurchase([policy('toString', ['sarah'], { budget: BUDGET })], buy({})), /toString was not counted/);
});

test('once an owner approved going over, the person is asked or it is allowed', () => {
  const asking = policy('org-1', ['sarah'], { budget: BUDGET, over_budget: 'ask_owner' });
  const allowing = policy('org-1', ['sarah'], { budget: BUDGET, over_budget: 'ask_owner', within_budget: 'allow' });
  assert.equal(decidePurchase([asking], buy({ 'org-1': false }, { ownerApproved: true })).outcome, 'ask_person');
  assert.equal(decidePurchase([allowing], buy({ 'org-1': false }, { ownerApproved: true })).outcome, 'allow');
});

test('a negative amount is refused', () => {
  assert.throws(() => decidePurchase([], { amount: -1, currency: 'EUR', merchant: 'a.example', fits: {} }));
});
