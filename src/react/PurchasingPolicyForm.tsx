/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * The `purchasing` rule as a form: a budget that can be turned off, the
 * suppliers (any, one or a list), and what happens within and over the
 * budget. Controlled: the page holds the form (`formOf`), passes the problems
 * to show (`formProblems`), and saves `ruleOf(value)` itself.
 */

import type { FormEvent, JSX } from 'react';
import { useId, useState } from 'react';
import { Button, FormControl, IconButton, Radio, RadioGroup, SegmentedControl, Select, Text, TextInput } from '@primer/react';
import { PlusIcon, XIcon } from '@primer/octicons-react';
import { Box, Card } from '@datalayer/primer-addons';
import { COUNTED, OVER_BUDGET, PERIODS, WITHIN_BUDGET, type BudgetCounted } from '../purchasing.js';
import {
  CURRENCIES,
  PURCHASING_WORDS as WORDS,
  SUPPLIERS_CHOICES,
  ruleOf,
  ruleSentences,
  withSupplier,
  withSuppliersChoice,
  type PurchasingForm
} from '../purchasingForm.js';
import type { PurchasingRule } from '../purchasing.js';
import { SectionTitle } from './parts.js';

export interface PurchasingRuleSummaryProps {
  /** The rule as stored; none says there is no policy. */
  rule: PurchasingRule | null | undefined;
}

/** The rule in plain sentences, for whoever reads it. */
export function PurchasingRuleSummary({ rule }: PurchasingRuleSummaryProps): JSX.Element {
  return (
    <Box as="ul" data-purchasing-summary="" sx={{ pl: 3, m: 0 }}>
      {ruleSentences(rule).map(sentence => (
        <li key={sentence}>
          <Text>{sentence}</Text>
        </li>
      ))}
    </Box>
  );
}

export interface PurchasingProblemsProps {
  problems: readonly string[];
}

/** What keeps the form from being saved, a sentence each; nothing when there is none. */
export function PurchasingProblems({ problems }: PurchasingProblemsProps): JSX.Element | null {
  if (problems.length === 0) {
    return null;
  }
  return (
    <Card shadow="none" variant="attention" display="block" p={2} role="alert">
      <Box as="ul" sx={{ pl: 3, m: 0, fontSize: 1 }}>
        {problems.map(problem => (
          <li key={problem}>{problem}</li>
        ))}
      </Box>
    </Card>
  );
}

export interface PurchasingPolicyFormProps {
  /** The form, as `formOf(rule)` gives it. */
  value: PurchasingForm;
  onChange: (next: PurchasingForm) => void;
  /** The problems to show under the form, such as `formProblems(value)`; none shows nothing. */
  errors?: readonly string[];
  /** Shows the rule in sentences instead of the controls (a member who may not change it). */
  readOnly?: boolean;
  /** Shows the controls but takes no change (while saving). */
  disabled?: boolean;
  /** The currencies offered, the first the default; the form's own is always offered. */
  currencies?: readonly string[];
}

/** The `purchasing` rule as a form. */
export function PurchasingPolicyForm({
  value: form,
  onChange,
  errors = [],
  readOnly = false,
  disabled = false,
  currencies = CURRENCIES
}: PurchasingPolicyFormProps): JSX.Element {
  const id = useId();
  const [typed, setTyped] = useState('');
  if (readOnly) {
    return <PurchasingRuleSummary rule={ruleOf(form)} />;
  }
  const set = (patch: Partial<PurchasingForm>) => onChange({ ...form, ...patch });
  const add = () => {
    set({ supplierList: withSupplier(form.supplierList, typed) });
    setTyped('');
  };
  const offered = currencies.includes(form.currency) ? [...currencies] : [form.currency, ...currencies];
  return (
    <Box data-purchasing-form="" sx={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {/* The budget: on or off. */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <SectionTitle>{WORDS.budget}</SectionTitle>
        <RadioGroup name={`${id}-budget`} disabled={disabled}>
          <RadioGroup.Label visuallyHidden>{WORDS.budget}</RadioGroup.Label>
          <FormControl>
            <Radio value="on" checked={form.budgetOn} onChange={() => set({ budgetOn: true })} />
            <FormControl.Label>{WORDS.budgetOn}</FormControl.Label>
          </FormControl>
          <FormControl>
            <Radio value="off" checked={!form.budgetOn} onChange={() => set({ budgetOn: false })} />
            <FormControl.Label>{WORDS.budgetOff}</FormControl.Label>
          </FormControl>
        </RadioGroup>
        {form.budgetOn ? (
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 3, alignItems: 'flex-end', pl: 4 }}>
            <FormControl id={`${id}-amount`} disabled={disabled}>
              <FormControl.Label>{WORDS.amount}</FormControl.Label>
              <TextInput
                value={form.amount}
                onChange={event => set({ amount: event.target.value })}
                inputMode="decimal"
                placeholder="300"
                sx={{ width: '9rem' }}
              />
            </FormControl>
            <FormControl id={`${id}-currency`} disabled={disabled}>
              <FormControl.Label>{WORDS.currency}</FormControl.Label>
              <Select value={form.currency} onChange={event => set({ currency: event.target.value })}>
                {offered.map(currency => (
                  <Select.Option key={currency} value={currency}>
                    {currency}
                  </Select.Option>
                ))}
              </Select>
            </FormControl>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Text id={`${id}-period`} sx={{ fontSize: 1, fontWeight: 'bold' }}>
                {WORDS.period}
              </Text>
              <SegmentedControl
                aria-labelledby={`${id}-period`}
                size="small"
                onChange={index => {
                  const period = PERIODS[index];
                  if (!disabled && period) {
                    set({ period });
                  }
                }}
              >
                {PERIODS.map(period => (
                  <SegmentedControl.Button key={period} selected={form.period === period}>
                    {WORDS.periods[period]}
                  </SegmentedControl.Button>
                ))}
              </SegmentedControl>
            </Box>
            <FormControl id={`${id}-counted`} disabled={disabled}>
              <FormControl.Label>{WORDS.counted}</FormControl.Label>
              <Select value={form.counted} onChange={event => set({ counted: event.target.value as BudgetCounted })}>
                {COUNTED.map(counted => (
                  <Select.Option key={counted} value={counted}>
                    {WORDS.countedWords[counted]}
                  </Select.Option>
                ))}
              </Select>
            </FormControl>
          </Box>
        ) : null}
      </Box>

      {/* The suppliers: any, one, or a list. */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <SectionTitle>{WORDS.suppliers}</SectionTitle>
        <RadioGroup name={`${id}-suppliers`} disabled={disabled}>
          <RadioGroup.Label visuallyHidden>{WORDS.suppliers}</RadioGroup.Label>
          {SUPPLIERS_CHOICES.map(choice => (
            <FormControl key={choice}>
              <Radio
                value={choice}
                checked={form.suppliers === choice}
                onChange={() => onChange(withSuppliersChoice(form, choice))}
              />
              <FormControl.Label>{WORDS.suppliersChoices[choice]}</FormControl.Label>
            </FormControl>
          ))}
        </RadioGroup>
        {form.suppliers === 'one' ? (
          <FormControl id={`${id}-one`} disabled={disabled} sx={{ pl: 4 }}>
            <FormControl.Label visuallyHidden>{WORDS.supplierDomain}</FormControl.Label>
            <TextInput
              value={form.oneSupplier}
              onChange={event => set({ oneSupplier: event.target.value })}
              placeholder="supplies.example"
              sx={{ width: '20rem', maxWidth: '100%' }}
            />
          </FormControl>
        ) : null}
        {form.suppliers === 'list' ? (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, pl: 4 }}>
            {form.supplierList.length > 0 ? (
              <Box as="ul" sx={{ listStyle: 'none', m: 0, p: 0, display: 'flex', flexDirection: 'column', gap: 1 }}>
                {form.supplierList.map(domain => (
                  <Box
                    as="li"
                    key={domain}
                    sx={{ display: 'flex', alignItems: 'center', gap: 2, fontFamily: 'mono', fontSize: 1 }}
                  >
                    <Text>{domain}</Text>
                    <IconButton
                      icon={XIcon}
                      size="small"
                      variant="invisible"
                      aria-label={`${WORDS.removeSupplier} ${domain}`}
                      disabled={disabled}
                      onClick={() => set({ supplierList: form.supplierList.filter(item => item !== domain) })}
                    />
                  </Box>
                ))}
              </Box>
            ) : null}
            <Box
              as="form"
              sx={{ display: 'flex', gap: 2 }}
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                add();
              }}
            >
              <TextInput
                aria-label={WORDS.supplierDomain}
                value={typed}
                onChange={event => setTyped(event.target.value)}
                placeholder="supplies.example"
                disabled={disabled}
                sx={{ width: '20rem', maxWidth: '100%' }}
              />
              <Button type="submit" leadingVisual={PlusIcon} disabled={disabled || !typed.trim()}>
                {WORDS.addSupplier}
              </Button>
            </Box>
          </Box>
        ) : null}
      </Box>

      {/* Within and over the budget: only with a budget. */}
      {form.budgetOn ? (
        <Box sx={{ display: 'grid', gridTemplateColumns: ['1fr', '1fr 1fr'], gap: 3 }}>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <SectionTitle>{WORDS.withinBudget}</SectionTitle>
            <RadioGroup name={`${id}-within`} disabled={disabled}>
              <RadioGroup.Label visuallyHidden>{WORDS.withinBudget}</RadioGroup.Label>
              {WITHIN_BUDGET.map(choice => (
                <FormControl key={choice}>
                  <Radio value={choice} checked={form.withinBudget === choice} onChange={() => set({ withinBudget: choice })} />
                  <FormControl.Label>{WORDS.withinWords[choice]}</FormControl.Label>
                </FormControl>
              ))}
            </RadioGroup>
          </Box>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <SectionTitle>{WORDS.overBudget}</SectionTitle>
            <RadioGroup name={`${id}-over`} disabled={disabled}>
              <RadioGroup.Label visuallyHidden>{WORDS.overBudget}</RadioGroup.Label>
              {OVER_BUDGET.map(choice => (
                <FormControl key={choice}>
                  <Radio value={choice} checked={form.overBudget === choice} onChange={() => set({ overBudget: choice })} />
                  <FormControl.Label>{WORDS.overWords[choice]}</FormControl.Label>
                </FormControl>
              ))}
            </RadioGroup>
          </Box>
        </Box>
      ) : null}

      <PurchasingProblems problems={errors} />
    </Box>
  );
}
