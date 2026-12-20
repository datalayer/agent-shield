/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * What an organization lets its members' agents buy: the `purchasing` rule,
 * as `agent_shield.policy.purchasing` holds it in Python, with the same
 * refusals in the same sentences.
 *
 *     {
 *       "budget": {"amount": 30000, "currency": "EUR", "period": "month", "counted": "person"},
 *       "suppliers": {"allowed": "listed", "domains": ["supplies.example"]},
 *       "within_budget": "ask",
 *       "over_budget": "ask_owner"
 *     }
 *
 * `purchasingRule` validates a rule as it is stored; `supplierRefusal`,
 * `periodBounds` and `subjectOf` read it; `ledgerReserved`, `ledgerSettled`
 * and `ledgerTotals` count a budget's ledger; `decidePurchase` decides one
 * purchase. Framework-free.
 */

/** The rule's name, as its messages say it and as an MCP policy layer keys it. */
export const PURCHASING_RULE = 'purchasing';

export const PERIODS = ['day', 'week', 'month'] as const;
export type BudgetPeriod = (typeof PERIODS)[number];
/** Whose spending a budget sums. */
export const COUNTED = ['person', 'organization'] as const;
export type BudgetCounted = (typeof COUNTED)[number];
export const WITHIN_BUDGET = ['ask', 'allow'] as const;
export type WithinBudget = (typeof WITHIN_BUDGET)[number];
export const OVER_BUDGET = ['refuse', 'ask_owner'] as const;
export type OverBudget = (typeof OVER_BUDGET)[number];
export const ALLOWED_SUPPLIERS = ['any', 'listed'] as const;
export const DEFAULT_WITHIN_BUDGET: WithinBudget = 'ask';
export const DEFAULT_OVER_BUDGET: OverBudget = 'refuse';
/** How long a purchase waiting for its approval holds its amount in a budget, in seconds. */
export const HOLD_SECONDS = 24 * 3600;
/** The states of a ledger entry. */
export const HELD = 'held';
export const BOUGHT = 'bought';

export interface PurchasingBudget {
  /** In the currency's minor units (30000 is 300.00). */
  amount: number;
  currency: string;
  period: BudgetPeriod;
  counted: BudgetCounted;
}

export type PurchasingSuppliers = { allowed: 'any' } | { allowed: 'listed'; domains: string[] };

/** The `purchasing` rule as it is stored. */
export interface PurchasingRule {
  budget?: PurchasingBudget;
  suppliers?: PurchasingSuppliers;
  within_budget?: WithinBudget;
  over_budget?: OverBudget;
}

/** What `decidePurchase` comes to. */
export type PurchaseOutcome =
  | 'supplier_not_approved'
  | 'not_the_budget_currency'
  | 'over_the_budget'
  | 'ask_owner'
  | 'ask_person'
  | 'allow';

/** The outcomes that refuse the purchase: nothing is asked or bought. */
export const PURCHASE_REFUSALS: readonly PurchaseOutcome[] = [
  'supplier_not_approved',
  'not_the_budget_currency',
  'over_the_budget'
];

const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CURRENCY = /^[A-Z]{3}$/;
const KEYS = ['budget', 'suppliers', 'within_budget', 'over_budget'] as const;
const BUDGET_KEYS = ['amount', 'currency', 'period', 'counted'] as const;

/** The currencies whose minor unit is not two digits (ISO 4217). `agent_shield/policy/purchasing.py` holds the same. */
const MINOR_DIGITS = new Map<string, number>([
  ...'BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF'.split(' ').map((code): [string, number] => [code, 0]),
  ...'BHD IQD JOD KWD LYD OMR TND'.split(' ').map((code): [string, number] => [code, 3]),
  ...'CLF UYW'.split(' ').map((code): [string, number] => [code, 4])
]);

/** How many digits the currency's minor unit has: 2 for EUR, 0 for JPY, 3 for KWD. */
export const minorDigits = (currency: string): number => MINOR_DIGITS.get(currency) ?? 2;

/** A `purchasing` rule that cannot be stored, said in a sentence. */
export class PurchasingRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PurchasingRefused';
  }
}

/** A bare domain such as example.com: lower case, no scheme, no path. */
export const isDomain = (domain: string): boolean => DOMAIN.test(domain);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A value as Python's `repr` says it in the messages: `'year'`, `None`, `3`. */
const said = (value: unknown): string =>
  typeof value === 'string'
    ? `'${value}'`
    : value === null || value === undefined
      ? 'None'
      : typeof value === 'boolean'
        ? value
          ? 'True'
          : 'False'
        : String(value);

function known(value: unknown, where: string, keys: readonly string[]): Record<string, unknown> {
  if (!isObject(value)) {
    throw new PurchasingRefused(`'${where}' must be an object`);
  }
  const unknown = Object.keys(value)
    .filter(key => !keys.includes(key))
    .sort();
  if (unknown.length > 0) {
    throw new PurchasingRefused(`'${where}' has no ${unknown.join(', ')}; expected some of ${keys.join(', ')}`);
  }
  return value;
}

function oneOf<T extends string>(value: unknown, where: string, allowed: readonly T[]): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new PurchasingRefused(`'${where}' must be one of ${allowed.join(', ')}, not ${said(value)}`);
  }
  return value as T;
}

const isWhole = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value);

function budgetOf(value: unknown): PurchasingBudget {
  const budget = known(value, `${PURCHASING_RULE}.budget`, BUDGET_KEYS);
  const missing = BUDGET_KEYS.filter(key => !(key in budget));
  if (missing.length > 0) {
    throw new PurchasingRefused(`'${PURCHASING_RULE}.budget' needs ${missing.join(', ')}`);
  }
  const amount = budget.amount;
  if (!isWhole(amount) || amount < 1) {
    throw new PurchasingRefused(
      `'${PURCHASING_RULE}.budget.amount' must be a whole number of minor units, at least 1 (30000 is 300.00)`
    );
  }
  const currency = budget.currency;
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) {
    throw new PurchasingRefused(`'${PURCHASING_RULE}.budget.currency' must be three capital letters such as EUR`);
  }
  return {
    amount,
    currency,
    period: oneOf(budget.period, `${PURCHASING_RULE}.budget.period`, PERIODS),
    counted: oneOf(budget.counted, `${PURCHASING_RULE}.budget.counted`, COUNTED)
  };
}

function suppliersOf(value: unknown): PurchasingSuppliers {
  const suppliers = known(value, `${PURCHASING_RULE}.suppliers`, ['allowed', 'domains']);
  const allowed = oneOf(suppliers.allowed, `${PURCHASING_RULE}.suppliers.allowed`, ALLOWED_SUPPLIERS);
  if (allowed === 'any') {
    if ('domains' in suppliers) {
      throw new PurchasingRefused(`'${PURCHASING_RULE}.suppliers' allows any supplier and names none: leave out 'domains'`);
    }
    return { allowed: 'any' };
  }
  const domains = suppliers.domains;
  if (!Array.isArray(domains) || !domains.every(item => typeof item === 'string')) {
    throw new PurchasingRefused(`'${PURCHASING_RULE}.suppliers.domains' must be a list of domains`);
  }
  const cleaned = Array.from(new Set((domains as string[]).map(item => item.trim().toLowerCase())));
  if (cleaned.length === 0) {
    throw new PurchasingRefused(`'${PURCHASING_RULE}.suppliers' lists its suppliers: name at least one domain`);
  }
  const wrong = cleaned.find(item => !isDomain(item));
  if (wrong !== undefined) {
    throw new PurchasingRefused(
      `'${PURCHASING_RULE}.suppliers.domains' names '${wrong}', which is not a domain such as example.com`
    );
  }
  return { allowed: 'listed', domains: cleaned };
}

/** The rule as it is stored, its defaults filled in, or `PurchasingRefused` naming what is wrong. */
export function purchasingRule(value: unknown): PurchasingRule {
  const given = known(value, PURCHASING_RULE, KEYS);
  if (!('budget' in given) && !('suppliers' in given)) {
    throw new PurchasingRefused(`'${PURCHASING_RULE}' names a budget, suppliers, or both`);
  }
  const rule: PurchasingRule = {};
  if ('budget' in given) {
    rule.budget = budgetOf(given.budget);
  }
  if ('suppliers' in given) {
    rule.suppliers = suppliersOf(given.suppliers);
  }
  if ('within_budget' in given || 'over_budget' in given) {
    if (!rule.budget) {
      const key = 'within_budget' in given ? 'within_budget' : 'over_budget';
      throw new PurchasingRefused(`'${PURCHASING_RULE}.${key}' says what happens against a budget: set 'budget' too`);
    }
  }
  if (rule.budget) {
    rule.within_budget =
      'within_budget' in given
        ? oneOf(given.within_budget, `${PURCHASING_RULE}.within_budget`, WITHIN_BUDGET)
        : DEFAULT_WITHIN_BUDGET;
    rule.over_budget =
      'over_budget' in given
        ? oneOf(given.over_budget, `${PURCHASING_RULE}.over_budget`, OVER_BUDGET)
        : DEFAULT_OVER_BUDGET;
  }
  return rule;
}

const hostOf = (domain: string): string => {
  let host = String(domain ?? '').trim().toLowerCase();
  if (host.startsWith('https://')) {
    host = host.slice('https://'.length);
  }
  return host.split('/', 1)[0] ?? '';
};

/**
 * Why this rule does not let an agent buy from `domain`, in one sentence; `''` when it may.
 * A listed supplier is its exact domain: a subdomain of it is another supplier.
 */
export function supplierRefusal(rule: PurchasingRule | null | undefined, domain: string): string {
  const suppliers = rule?.suppliers ?? { allowed: 'any' as const };
  if (suppliers.allowed === 'any') {
    return '';
  }
  const host = hostOf(domain);
  if (suppliers.domains.includes(host)) {
    return '';
  }
  return `${host} is not one of the suppliers your organization lets its agents buy from.`;
}

/** The UTC calendar period `now` falls in: its first instant, and the first of the next. */
export function periodBounds(period: string, now: Date): [Date, Date] {
  if (!(PERIODS as readonly string[]).includes(period)) {
    throw new Error(`unknown period: '${period}'`);
  }
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth();
  const date = now.getUTCDate();
  if (period === 'day') {
    return [new Date(Date.UTC(year, month, date)), new Date(Date.UTC(year, month, date + 1))];
  }
  if (period === 'week') {
    // From Monday: getUTCDay() is 0 on Sunday.
    const fromMonday = (now.getUTCDay() + 6) % 7;
    return [new Date(Date.UTC(year, month, date - fromMonday)), new Date(Date.UTC(year, month, date - fromMonday + 7))];
  }
  return [new Date(Date.UTC(year, month, 1)), new Date(Date.UTC(year, month + 1, 1))];
}

/** Whose spending this purchase is summed with: the person's, or the organization's. */
export function subjectOf(rule: PurchasingRule, organizationUid: string, personUid: string): string {
  if (!rule.budget) {
    throw new Error('this purchasing rule has no budget');
  }
  return rule.budget.counted === 'person' ? personUid : organizationUid;
}

// --- the ledger of one budget over one period -------------------------------

/** One purchase in a ledger: `held` while it waits for its approval, `bought` once made. */
export interface LedgerEntry {
  amount: number;
  state: typeof HELD | typeof BOUGHT;
  /** Seconds since the epoch. */
  at: number;
}

export type Ledger = Record<string, LedgerEntry>;

function amountOf(amount: unknown): number {
  if (!isWhole(amount) || amount < 0) {
    throw new Error(`a purchase's amount is a whole number of minor units, at least 0, not ${said(amount)}`);
  }
  return amount;
}

/** A purchase's key may be any text, the names an object inherits (`toString`, `__proto__`) included. */
const has = (record: Readonly<Record<string, unknown>>, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(record, key);

const put = (entries: Ledger, key: string, entry: LedgerEntry): void => {
  // Assigned, `__proto__` would change the object instead of adding an entry.
  Object.defineProperty(entries, key, { value: entry, enumerable: true, writable: true, configurable: true });
};

const live = (entry: LedgerEntry, now: number): boolean =>
  entry.state === BOUGHT || Number(entry.at || 0) + HOLD_SECONDS > now;

const liveEntries = (entries: Ledger, now: number): Ledger =>
  Object.fromEntries(
    Object.entries(entries)
      .filter(([, entry]) => live(entry, now))
      .map(([key, entry]) => [key, { ...entry }])
  );

/** What was bought, and what waiting purchases hold, in minor units. */
export function ledgerTotals(entries: Ledger, now: number): [number, number] {
  let spent = 0;
  let held = 0;
  for (const entry of Object.values(entries)) {
    if (entry.state === BOUGHT) {
      spent += entry.amount;
    } else if (entry.state === HELD && live(entry, now)) {
      held += entry.amount;
    }
  }
  return [spent, held];
}

/**
 * Hold `amount` for the purchase `key`: whether it fits, and the entries after.
 *
 * Idempotent: a purchase already held or bought is not held again. A held
 * entry past `HOLD_SECONDS` is dropped. `overBudgetAllowed` holds it whatever
 * the budget says (an owner approved going over).
 */
export function ledgerReserved(
  entries: Ledger,
  key: string,
  amount: number,
  options: { budget: number; now: number; overBudgetAllowed?: boolean }
): [boolean, Ledger] {
  const held = amountOf(amount);
  const after = liveEntries(entries, options.now);
  if (has(after, key)) {
    return [true, after];
  }
  const [spent, holding] = ledgerTotals(after, options.now);
  if (!options.overBudgetAllowed && spent + holding + held > options.budget) {
    return [false, after];
  }
  put(after, key, { amount: held, state: HELD, at: options.now });
  return [true, after];
}

/**
 * The entries once the purchase `key` was made (counted as bought) or not (its hold released).
 * A purchase made after its hold lapsed is counted all the same. Counted twice, it is still one purchase.
 */
export function ledgerSettled(
  entries: Ledger,
  key: string,
  amount: number,
  options: { bought: boolean; now: number }
): Ledger {
  const settled = amountOf(amount);
  const after = liveEntries(entries, options.now);
  if (options.bought) {
    put(after, key, { amount: settled, state: BOUGHT, at: options.now });
  } else if (has(after, key) && after[key]?.state === HELD) {
    delete after[key];
  }
  return after;
}

// --- one purchase, decided ----------------------------------------------------

/** One organization's `purchasing` rule, as a purchase is held to it. */
export interface PurchasingPolicy {
  organization: string;
  /** Who is asked when a purchase goes over a budget that says `ask_owner`. */
  owners: readonly string[];
  /** The rule as `purchasingRule` gives it. */
  rule: PurchasingRule;
}

/** What one purchase comes to, and whose rule said so. */
export interface PurchaseDecision {
  outcome: PurchaseOutcome;
  sentence: string;
  /** The organization whose rule refused it, or the first one over its budget. */
  organization: string;
  /** The organizations over their budget. */
  over: string[];
  /** Who decides going over (`ask_owner`). */
  owners: string[];
  /** The organizations whose rule let it be bought without asking (`allow`). */
  allowedBy: string[];
  refused: boolean;
}

const decision = (
  outcome: PurchaseOutcome,
  sentence: string,
  fields: Partial<Pick<PurchaseDecision, 'organization' | 'over' | 'owners' | 'allowedBy'>> = {}
): PurchaseDecision => ({
  outcome,
  sentence,
  organization: fields.organization ?? '',
  over: fields.over ?? [],
  owners: fields.owners ?? [],
  allowedBy: fields.allowedBy ?? [],
  refused: PURCHASE_REFUSALS.includes(outcome)
});

/**
 * The refusal that needs no budget counted: a supplier not listed, a currency not the budget's.
 * `null` when every rule lets the purchase be counted against its budget.
 */
export function purchaseRefusal(
  policies: readonly PurchasingPolicy[],
  purchase: { currency: string; merchant: string }
): PurchaseDecision | null {
  for (const policy of policies) {
    const refusal = supplierRefusal(policy.rule, purchase.merchant);
    if (refusal) {
      return decision('supplier_not_approved', refusal, { organization: policy.organization });
    }
  }
  for (const policy of policies) {
    const budget = policy.rule.budget;
    if (budget && budget.currency !== purchase.currency) {
      return decision(
        'not_the_budget_currency',
        `Your organization's purchasing budget is in ${budget.currency}; this purchase is in ${purchase.currency}.`,
        { organization: policy.organization }
      );
    }
  }
  return null;
}

/**
 * Decide one purchase against the rules of the buyer's organizations.
 *
 * `fits` says, for each organization with a budget, whether the purchase's
 * hold fit its ledger (`ledgerReserved`); an organization with a budget
 * missing from it throws. `ownerApproved`: an owner already approved going over.
 */
export function decidePurchase(
  policies: readonly PurchasingPolicy[],
  purchase: {
    amount: number;
    currency: string;
    merchant: string;
    fits: Readonly<Record<string, boolean>>;
    ownerApproved?: boolean;
  }
): PurchaseDecision {
  amountOf(purchase.amount);
  const refused = purchaseRefusal(policies, purchase);
  if (refused) {
    return refused;
  }
  const budgeted = policies.filter(policy => policy.rule.budget);
  const missing = budgeted.filter(policy => !has(purchase.fits, policy.organization)).map(policy => policy.organization);
  if (missing.length > 0) {
    throw new Error(`the budget of ${missing.join(', ')} was not counted for this purchase`);
  }
  const over = budgeted.filter(policy => !purchase.fits[policy.organization]);
  if (over.length > 0 && !purchase.ownerApproved) {
    const refusing = over.filter(policy => policy.rule.over_budget === 'refuse');
    // Each budget is its own organization's: another one's owners cannot answer for it.
    const ownerless = over.filter(policy => policy.owners.length === 0);
    const owners = Array.from(new Set(over.flatMap(policy => [...policy.owners]))).sort();
    const organizations = over.map(policy => policy.organization);
    if (refusing.length > 0 || ownerless.length > 0) {
      return decision(
        'over_the_budget',
        "This purchase is over your organization's purchasing budget for the period" +
          (refusing.length > 0 ? '' : ', and it has no owner to ask') +
          '.',
        { organization: (refusing[0] ?? ownerless[0])!.organization, over: organizations }
      );
    }
    return decision(
      'ask_owner',
      "This purchase is over the organization's purchasing budget for the period: an owner decides whether the agent buys it.",
      { organization: over[0]!.organization, over: organizations, owners }
    );
  }
  if (policies.length > 0 && policies.every(policy => policy.rule.within_budget === 'allow')) {
    return decision(
      'allow',
      'Within the purchasing budget, and the organization lets its agents buy without asking.',
      { allowedBy: policies.map(policy => policy.organization) }
    );
  }
  return decision('ask_person', 'The person approves this exact purchase.');
}
