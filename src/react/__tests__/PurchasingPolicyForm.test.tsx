/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { formOf, formProblems, type PurchasingForm, type PurchasingReading, type PurchasingRule } from '../../index.js';
import { PurchasingOrders, PurchasingPolicyForm, PurchasingThisPeriod } from '../index.js';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const RULE: PurchasingRule = {
  budget: { amount: 30000, currency: 'EUR', period: 'month', counted: 'person' },
  suppliers: { allowed: 'listed', domains: ['supplies.example'] },
  within_budget: 'ask',
  over_budget: 'ask_owner'
};

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});

const draw = async (element: JSX.Element) => act(async () => root.render(element));
const radio = (label: string): HTMLInputElement => {
  const found = [...container.querySelectorAll('label')].find(item => item.textContent === label);
  const input = found?.htmlFor ? ((document.getElementById(found.htmlFor) as HTMLInputElement | null)) : null;
  if (!input) {
    throw new Error(`no control labelled ${label}`);
  }
  return input;
};

describe('the purchasing form', () => {
  it('draws the stored rule, and says each change through onChange', async () => {
    const onChange = vi.fn<(next: PurchasingForm) => void>();
    await draw(<PurchasingPolicyForm value={formOf(RULE)} onChange={onChange} />);
    expect(radio('A budget').checked).toBe(true);
    expect(radio('One supplier').checked).toBe(true);
    expect(radio('Ask an owner').checked).toBe(true);
    expect((container.querySelector('input[value="supplies.example"]') as HTMLInputElement).value).toBe('supplies.example');
    await act(async () => radio('Buy without asking').click());
    expect(onChange).toHaveBeenLastCalledWith({ ...formOf(RULE), withinBudget: 'allow' });
    await act(async () => radio('A list of suppliers').click());
    expect(onChange.mock.lastCall?.[0]).toMatchObject({ suppliers: 'list', supplierList: ['supplies.example'] });
  });

  it('hides within and over the budget with no budget, and shows the problems it is given', async () => {
    const form = { ...formOf(null), budgetOn: false };
    await draw(<PurchasingPolicyForm value={form} onChange={() => undefined} errors={formProblems(form)} />);
    expect(container.textContent).not.toContain('Within the budget');
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('a budget, a supplier, or both');
  });

  it('read only, says the rule in sentences and offers no control', async () => {
    await draw(<PurchasingPolicyForm value={formOf(RULE)} onChange={() => undefined} readOnly />);
    expect(container.querySelector('input')).toBeNull();
    expect(container.textContent).toContain('€300.00 a month, for each person.');
    expect(container.textContent).toContain('Only from supplies.example.');
  });

  it('disabled, draws the controls disabled', async () => {
    await draw(<PurchasingPolicyForm value={formOf(RULE)} onChange={() => undefined} disabled />);
    expect(radio('A budget').disabled).toBe(true);
  });
});

describe('the period and the orders', () => {
  const reading: PurchasingReading = {
    policy: RULE,
    period: { start: '2026-12-01T00:00:00Z', end: '2027-01-01T00:00:00Z' },
    spent: [{ subject: 'u1', name: 'Leo', amount: 27000, currency: 'EUR' }],
    purchases: [
      { at: '2026-12-18T10:20:00Z', who: 'u1', who_name: 'Leo', merchant: 'supplies.example', amount: 8400, currency: 'EUR', status: 'bought', decided_by: 'purchasing_policy' }
    ]
  };

  it('draws each person’s spending against the budget, near it', async () => {
    await draw(<PurchasingThisPeriod reading={reading} rule={RULE} />);
    expect(container.textContent).toContain('1 December 2026 to 31 December 2026');
    expect(container.querySelector('[role="meter"]')?.getAttribute('aria-label')).toBe('Leo: 90% of the budget');
    expect(container.textContent).toContain('Near the budget');
  });

  it('draws who ordered what, and says when nothing was', async () => {
    await draw(<PurchasingOrders reading={reading} />);
    const cells = [...container.querySelectorAll('tbody td')].map(cell => cell.textContent);
    expect(cells).toEqual(['18 Dec, 10:20 UTC', 'Leo', 'supplies.example', '€84.00', 'Bought', 'The policy']);
    await draw(<PurchasingOrders reading={{ purchases: [] }} />);
    expect(container.textContent).toContain('No purchase asked this period.');
  });
});
