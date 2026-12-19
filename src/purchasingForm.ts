/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * The `purchasing` rule as a page shows and edits it: a form with every
 * field always there and the amount as typed, the problems that keep it from
 * being saved (the same ones `purchasingRule` refuses), the rule in plain
 * sentences, money in minor units, and the owner's reading of a period (what
 * each person spent, who ordered what). Framework-free: the React components
 * of `@datalayer/agent-shield/react` draw these.
 */

import {
  OVER_BUDGET,
  PURCHASING_RULE,
  isDomain,
  type BudgetCounted,
  type BudgetPeriod,
  type OverBudget,
  type PurchasingBudget,
  type PurchasingRule,
  type WithinBudget
} from './purchasing.js';

/** The currencies a form offers, the first the default. */
export const CURRENCIES = ['EUR', 'USD', 'GBP', 'CHF'] as const;

/** Any supplier, exactly one, or a list: the last two are stored alike (`listed`). */
export const SUPPLIERS_CHOICES = ['any', 'one', 'list'] as const;
export type SuppliersChoice = (typeof SUPPLIERS_CHOICES)[number];

/** The form: every field always there. */
export interface PurchasingForm {
  budgetOn: boolean;
  /** As typed, in major units ("300", "12.50"). */
  amount: string;
  currency: string;
  period: BudgetPeriod;
  counted: BudgetCounted;
  suppliers: SuppliersChoice;
  /** The supplier when `suppliers` is `one`. */
  oneSupplier: string;
  /** The suppliers when `suppliers` is `list`. */
  supplierList: string[];
  withinBudget: WithinBudget;
  overBudget: OverBudget;
}

/** What a purchase became, as the owner's reading says it: each step of a purchase is a row of its own. */
export type PurchaseStatus =
  | 'supplier_not_approved'
  | 'over_the_budget'
  | 'waiting_for_the_person'
  | 'bought'
  | 'declined'
  | 'asked'
  | 'approved'
  | 'waiting_for_the_owner'
  | 'declined_by_the_owner'
  | 'not_the_budget_currency';

export type PurchaseDecidedBy = 'purchasing_policy' | 'person' | 'owner';

/** What one person (or the organization) spent this period. */
export interface PurchasingSpent {
  subject: string;
  name?: string;
  amount: number;
  currency: string;
}

/** One purchase asked this period. */
export interface PurchasingOrder {
  /** ISO 8601. */
  at: string;
  who: string;
  who_name?: string;
  merchant: string;
  amount: number;
  currency: string;
  status: PurchaseStatus | string;
  summary?: string;
  decided_by?: PurchaseDecidedBy | string;
}

/** What an organization's owner reads of a period: the rule, the period, the spending and the purchases. */
export interface PurchasingReading {
  policy: PurchasingRule | null;
  period: { start: string; end: string };
  spent: PurchasingSpent[];
  purchases: PurchasingOrder[];
}

export const PURCHASING_WORDS = {
  none: 'No purchasing policy: agents buy as each person approves.',
  budget: 'Budget',
  budgetOn: 'A budget',
  budgetOff: 'No budget',
  amount: 'Amount',
  currency: 'Currency',
  period: 'Per',
  counted: 'Counted',
  periods: { day: 'Day', week: 'Week', month: 'Month' } as Record<BudgetPeriod, string>,
  countedWords: {
    person: 'For each person',
    organization: 'For the whole organization'
  } as Record<BudgetCounted, string>,
  suppliers: 'Suppliers',
  suppliersChoices: {
    any: 'Any supplier',
    one: 'One supplier',
    list: 'A list of suppliers'
  } as Record<SuppliersChoice, string>,
  supplierDomain: 'Supplier domain, such as supplies.example',
  addSupplier: 'Add',
  removeSupplier: 'Remove',
  withinBudget: 'Within the budget',
  withinWords: {
    ask: 'Ask the person each time',
    allow: 'Buy without asking'
  } as Record<WithinBudget, string>,
  overBudget: 'Over the budget',
  overWords: {
    refuse: 'Refuse',
    ask_owner: 'Ask an owner'
  } as Record<OverBudget, string>,
  thisPeriod: 'This period',
  noSpending: 'Nothing bought this period.',
  orders: 'Who ordered what',
  noOrders: 'No purchase asked this period.',
  columns: {
    at: 'When',
    who: 'Who',
    merchant: 'Supplier',
    amount: 'Amount',
    status: 'Answer',
    decidedBy: 'Decided by'
  },
  statuses: {
    supplier_not_approved: 'Supplier not approved',
    over_the_budget: 'Over the budget',
    waiting_for_the_person: 'Waiting for the person',
    bought: 'Bought',
    declined: 'Declined',
    asked: 'Asked',
    approved: 'Approved',
    waiting_for_the_owner: 'Waiting for an owner',
    declined_by_the_owner: 'Declined by an owner',
    not_the_budget_currency: 'Not the budget’s currency'
  } as Record<PurchaseStatus, string>,
  decidedBy: {
    purchasing_policy: 'The policy',
    person: 'The person',
    owner: 'An owner'
  } as Record<PurchaseDecidedBy, string>,
  near: 'Near the budget',
  over: 'Over the budget',
  wholeOrganization: 'The whole organization'
} as const;

/** What the agent answers the person, per purchase answer. */
export const STATUS_SAYS: Record<PurchaseStatus, string> = {
  supplier_not_approved: 'This supplier is not one your organization approved: nothing was bought.',
  over_the_budget: 'This purchase would go over your organization’s budget: nothing was bought.',
  waiting_for_the_person: 'The purchase waits for you to approve it.',
  bought: 'Bought.',
  declined: 'You declined it: nothing was bought.',
  asked: 'The purchase was proposed.',
  approved: 'The purchase was approved.',
  waiting_for_the_owner: 'The purchase waits for an owner of your organization to approve it.',
  declined_by_the_owner: 'An owner declined it: nothing was bought.',
  not_the_budget_currency: 'The purchase is not in the budget’s currency: nothing was bought.'
};

/** The share of the budget at which a bar says "Near the budget". */
export const NEAR_RATIO = 0.8;

// --- money ----------------------------------------------------------------------------------

/** How many minor units a currency's major unit has (EUR 2, JPY 0). */
export function minorDigits(currency: string): number {
  try {
    return new Intl.NumberFormat('en', { style: 'currency', currency }).resolvedOptions().maximumFractionDigits ?? 2;
  } catch {
    return 2;
  }
}

/** An amount typed in major units, in minor units; `null` when it is not a positive amount. */
export function parseAmount(text: string, currency: string): number | null {
  const typed = text.trim().replace(/\s/g, '').replace(',', '.');
  const digits = minorDigits(currency);
  const pattern = digits > 0 ? new RegExp(`^\\d+(\\.\\d{1,${digits}})?$`) : /^\d+$/;
  if (!pattern.test(typed)) {
    return null;
  }
  const [whole = '0', fraction = ''] = typed.split('.');
  const minor = Number(whole) * 10 ** digits + Number(fraction.padEnd(digits, '0') || '0');
  return Number.isSafeInteger(minor) && minor > 0 ? minor : null;
}

/** Minor units as typed in the form: 30000 EUR is "300", 1250 is "12.50". */
export function amountText(minor: number, currency: string): string {
  const digits = minorDigits(currency);
  const major = minor / 10 ** digits;
  return Number.isInteger(major) ? String(major) : major.toFixed(digits);
}

/** Minor units said as money: 30000 EUR is "€300.00". */
export function formatMoney(minor: number, currency: string, locale = 'en'): string {
  const digits = minorDigits(currency);
  try {
    return new Intl.NumberFormat(locale, { style: 'currency', currency }).format(minor / 10 ** digits);
  } catch {
    return `${currency} ${(minor / 10 ** digits).toFixed(digits)}`;
  }
}

// --- the form -------------------------------------------------------------------------------

const domainOf = (text: string): string => text.trim().toLowerCase();

/** The form from the rule as stored; none gives the form a new rule starts from. */
export function formOf(rule: PurchasingRule | null | undefined): PurchasingForm {
  const budget = rule?.budget;
  const currency = budget?.currency ?? CURRENCIES[0];
  const domains = rule?.suppliers?.allowed === 'listed' ? rule.suppliers.domains : [];
  const over = rule?.over_budget;
  return {
    budgetOn: rule ? budget !== undefined : true,
    amount: budget ? amountText(budget.amount, currency) : '',
    currency,
    period: budget?.period ?? 'month',
    counted: budget?.counted ?? 'person',
    suppliers: rule?.suppliers?.allowed !== 'listed' ? 'any' : domains.length === 1 ? 'one' : 'list',
    oneSupplier: domains.length === 1 ? (domains[0] ?? '') : '',
    supplierList: domains.length === 1 ? [] : [...domains],
    withinBudget: rule?.within_budget ?? 'ask',
    overBudget: over && OVER_BUDGET.includes(over) ? over : 'refuse'
  };
}

/** The listed domains the form would save, cleaned and once each. */
export function formDomains(form: PurchasingForm): string[] {
  if (form.suppliers === 'any') {
    return [];
  }
  const typed = form.suppliers === 'one' ? [form.oneSupplier] : form.supplierList;
  return Array.from(new Set(typed.map(domainOf).filter(Boolean)));
}

/** What is wrong with the form, a sentence each; empty when it can be saved. */
export function formProblems(form: PurchasingForm): string[] {
  const problems: string[] = [];
  if (form.budgetOn && parseAmount(form.amount, form.currency) === null) {
    problems.push(`Budget: “${form.amount.trim() || 'nothing'}” is not an amount such as 300 or 12.50.`);
  }
  if (form.budgetOn && !/^[A-Z]{3}$/.test(form.currency)) {
    problems.push(`Budget: “${form.currency}” is not a currency such as EUR.`);
  }
  const domains = formDomains(form);
  for (const domain of domains) {
    if (!isDomain(domain)) {
      problems.push(`Suppliers: “${domain}” is not a domain such as supplies.example.`);
    }
  }
  if (form.suppliers === 'one' && domains.length === 0) {
    problems.push('Suppliers: name the one supplier.');
  }
  if (form.suppliers === 'list' && domains.length === 0) {
    problems.push('Suppliers: add at least one supplier to the list.');
  }
  if (!form.budgetOn && form.suppliers === 'any') {
    problems.push('A purchasing policy needs a budget, a supplier, or both: set one, or remove the policy.');
  }
  return problems;
}

/** The rule to store from a form with no problems. */
export function ruleOf(form: PurchasingForm): PurchasingRule {
  const rule: PurchasingRule = {};
  if (form.budgetOn) {
    rule.budget = {
      amount: parseAmount(form.amount, form.currency) ?? 0,
      currency: form.currency,
      period: form.period,
      counted: form.counted
    };
  }
  rule.suppliers = form.suppliers === 'any' ? { allowed: 'any' } : { allowed: 'listed', domains: formDomains(form) };
  if (form.budgetOn) {
    rule.within_budget = form.withinBudget;
    rule.over_budget = form.overBudget;
  }
  return rule;
}

/** Add a supplier to the list: cleaned, once; the list unchanged when it is empty or already there. */
export function withSupplier(list: readonly string[], typed: string): string[] {
  const domain = domainOf(typed);
  return domain && !list.includes(domain) ? [...list, domain] : [...list];
}

/** The form moved to another supplier choice, keeping what was typed between one and a list. */
export function withSuppliersChoice(form: PurchasingForm, choice: SuppliersChoice): PurchasingForm {
  const domains = formDomains(form);
  return {
    ...form,
    suppliers: choice,
    oneSupplier: choice === 'one' ? (domains[0] ?? form.oneSupplier) : form.oneSupplier,
    supplierList: choice === 'list' && form.supplierList.length === 0 ? domains : form.supplierList
  };
}

/**
 * A layer's whole rules with its `purchasing` rule replaced, or removed (`null`):
 * a layer is written whole, so every other rule is written back as it was read
 * (its `version` left out).
 */
export function withPurchasingRule(
  rules: Readonly<Record<string, unknown>>,
  rule: PurchasingRule | null
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...rules };
  delete next.version;
  delete next[PURCHASING_RULE];
  if (rule) {
    next[PURCHASING_RULE] = rule;
  }
  return next;
}

/** The `purchasing` rule a layer's rules hold, as stored; `null` when there is none. */
export const purchasingRuleOf = (rules: Readonly<Record<string, unknown>>): PurchasingRule | null =>
  (rules[PURCHASING_RULE] as PurchasingRule | undefined) ?? null;

/** The rule in sentences, for whoever reads it. */
export function ruleSentences(rule: PurchasingRule | null | undefined): string[] {
  if (!rule) {
    return [PURCHASING_WORDS.none];
  }
  const said: string[] = [];
  const budget = rule.budget;
  if (budget) {
    said.push(
      `${formatMoney(budget.amount, budget.currency)} a ${budget.period}, ${
        budget.counted === 'person' ? 'for each person' : 'for the whole organization'
      }.`
    );
    said.push(
      rule.within_budget === 'allow'
        ? 'Within it, agents buy without asking.'
        : 'Within it, the person approves each purchase.'
    );
    said.push(rule.over_budget === 'ask_owner' ? 'Over it, an owner is asked.' : 'Over it, the purchase is refused.');
  } else {
    said.push('No budget: the person approves each purchase.');
  }
  const suppliers = rule.suppliers;
  if (suppliers?.allowed === 'listed') {
    said.push(
      suppliers.domains.length === 1
        ? `Only from ${suppliers.domains[0]}.`
        : `Only from these suppliers: ${suppliers.domains.join(', ')}.`
    );
  } else {
    said.push('From any supplier.');
  }
  return said;
}

// --- the period -----------------------------------------------------------------------------

const DAY_MS = 24 * 60 * 60 * 1000;

const dayOf = (date: Date): string =>
  date.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/** The period as read: "1 December 2026 to 31 December 2026", its end exclusive. */
export function periodLabel(period: { start: string; end: string }): string {
  const start = new Date(period.start);
  const end = new Date(new Date(period.end).getTime() - 1);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    return '';
  }
  if (end.getTime() - start.getTime() < DAY_MS) {
    return dayOf(start);
  }
  return `${dayOf(start)} to ${dayOf(end)}`;
}

/** How a share of the budget stands: `near` from `NEAR_RATIO`, `over` past it. */
export type SpentState = 'within' | 'near' | 'over';

/** What was spent against the budget: the bar's fill (0..1), the ratio itself, and its state. */
export function spentRatio(spent: number, budget: number): { fill: number; ratio: number; state: SpentState } {
  const ratio = budget > 0 ? spent / budget : spent > 0 ? Infinity : 0;
  return {
    fill: Math.min(1, Math.max(0, Number.isFinite(ratio) ? ratio : 1)),
    ratio,
    state: ratio > 1 ? 'over' : ratio >= NEAR_RATIO ? 'near' : 'within'
  };
}

/** The bar's rows: each person (or the organization) spending, most spent first; comparable when in the budget's currency. */
export function spentRows(
  reading: Pick<PurchasingReading, 'spent'>,
  budget: PurchasingBudget | undefined
): Array<PurchasingSpent & { label: string; comparable: boolean }> {
  return [...reading.spent]
    .sort((a, b) => b.amount - a.amount)
    .map(row => ({
      ...row,
      label: budget?.counted === 'organization' ? PURCHASING_WORDS.wholeOrganization : row.name || row.subject,
      comparable: budget !== undefined && row.currency === budget.currency
    }));
}

/** A purchase's answer in words; one not known here is said as it came. */
export const statusWords = (status: string): string =>
  (PURCHASING_WORDS.statuses as Record<string, string>)[status] ?? status;

/** Who decided a purchase, in words; none said is a dash. */
export const decidedByWords = (decidedBy: string | undefined): string =>
  decidedBy ? ((PURCHASING_WORDS.decidedBy as Record<string, string>)[decidedBy] ?? decidedBy) : '—';

/** When a purchase was asked, as a date and a time (UTC). */
export function whenWords(at: string): string {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) {
    return at;
  }
  return `${date.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })}, ${date.toLocaleTimeString(
    'en-GB',
    { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }
  )} UTC`;
}
