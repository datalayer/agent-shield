/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * The owner's reading of a period: what each person (or the organization)
 * spent against the budget, and who ordered what. The page reads the period
 * and passes it; nothing is fetched here.
 */

import type { JSX } from 'react';
import { Label, Text } from '@primer/react';
import { Box, Card } from '@datalayer/primer-addons';
import type { PurchasingRule } from '../purchasing.js';
import {
  PURCHASING_WORDS as WORDS,
  decidedByWords,
  formatMoney,
  periodLabel,
  spentRatio,
  spentRows,
  statusWords,
  whenWords,
  type PurchasingReading,
  type SpentState
} from '../purchasingForm.js';
import { SectionTitle } from './parts.js';

const STATE_TONE: Record<SpentState, { bar: string; label?: 'attention' | 'danger' }> = {
  within: { bar: 'accent.emphasis' },
  near: { bar: 'attention.emphasis', label: 'attention' },
  over: { bar: 'danger.emphasis', label: 'danger' }
};

const STATUS_TONE: Record<string, 'success' | 'attention' | 'danger' | 'secondary'> = {
  bought: 'success',
  approved: 'success',
  waiting_for_the_person: 'attention',
  waiting_for_the_owner: 'attention',
  over_the_budget: 'danger',
  supplier_not_approved: 'danger',
  not_the_budget_currency: 'danger',
  declined_by_the_owner: 'secondary',
  declined: 'secondary'
};

export interface PurchasingThisPeriodProps {
  reading: Pick<PurchasingReading, 'period' | 'spent'>;
  /** The rule the spending is compared with; none shows the amounts alone. */
  rule: PurchasingRule | null | undefined;
}

/** This period: each person's (or the organization's) spending against the budget, the numbers beside the bar. */
export function PurchasingThisPeriod({ reading, rule }: PurchasingThisPeriodProps): JSX.Element {
  const budget = rule?.budget;
  const rows = spentRows(reading, budget);
  return (
    <Card border shadow="none" display="block" p={3} data-purchasing-period="">
      <Box sx={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 2, mb: 3, flexWrap: 'wrap' }}>
        <SectionTitle>{WORDS.thisPeriod}</SectionTitle>
        <Text sx={{ color: 'fg.muted', fontSize: 1 }}>{periodLabel(reading.period)}</Text>
      </Box>
      {rows.length === 0 ? (
        <Card shadow="none" variant="subtle" display="block" p={2}>
          <Text sx={{ color: 'fg.muted' }}>{WORDS.noSpending}</Text>
        </Card>
      ) : (
        <Box as="ul" sx={{ listStyle: 'none', m: 0, p: 0, display: 'flex', flexDirection: 'column', gap: 2 }}>
          {rows.map(row => {
            const share = budget && row.comparable ? spentRatio(row.amount, budget.amount) : null;
            const tone = share ? STATE_TONE[share.state] : null;
            return (
              <Box
                as="li"
                key={row.subject}
                sx={{
                  display: 'grid',
                  gridTemplateColumns: ['1fr', 'minmax(8rem, 14rem) 1fr auto'],
                  alignItems: 'center',
                  gap: [1, 3]
                }}
              >
                <Text sx={{ fontWeight: 'semibold', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {row.label}
                </Text>
                {budget && share && tone ? (
                  <Box
                    role="meter"
                    aria-label={`${row.label}: ${Math.round(share.ratio * 100)}% of the budget`}
                    aria-valuemin={0}
                    aria-valuemax={budget.amount}
                    aria-valuenow={Math.min(row.amount, budget.amount)}
                    sx={{ height: 8, borderRadius: 2, bg: 'neutral.muted', overflow: 'hidden' }}
                  >
                    <Box sx={{ height: '100%', width: `${share.fill * 100}%`, bg: tone.bar }} />
                  </Box>
                ) : (
                  <Box />
                )}
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, justifyContent: ['flex-start', 'flex-end'] }}>
                  <Text sx={{ color: 'fg.default', fontVariantNumeric: 'tabular-nums', fontSize: 1 }}>
                    {formatMoney(row.amount, row.currency)}
                    {budget && share ? (
                      <Text sx={{ color: 'fg.muted' }}> of {formatMoney(budget.amount, budget.currency)}</Text>
                    ) : null}
                  </Text>
                  {share && tone?.label ? (
                    <Label variant={tone.label}>{share.state === 'over' ? WORDS.over : WORDS.near}</Label>
                  ) : null}
                </Box>
              </Box>
            );
          })}
        </Box>
      )}
    </Card>
  );
}

export interface PurchasingOrdersProps {
  reading: Pick<PurchasingReading, 'purchases'>;
}

const COLUMNS = ['at', 'who', 'merchant', 'amount', 'status', 'decidedBy'] as const;

/** Who ordered what, in the order given (newest first, as a reading is answered). */
export function PurchasingOrders({ reading }: PurchasingOrdersProps): JSX.Element {
  const cell = { py: 2, px: 2, borderBottom: '1px solid', borderColor: 'border.muted', textAlign: 'left' as const };
  return (
    <Card border shadow="none" display="block" p={3} data-purchasing-orders="">
      <Box sx={{ mb: 3 }}>
        <SectionTitle>{WORDS.orders}</SectionTitle>
      </Box>
      {reading.purchases.length === 0 ? (
        <Card shadow="none" variant="subtle" display="block" p={2}>
          <Text sx={{ color: 'fg.muted' }}>{WORDS.noOrders}</Text>
        </Card>
      ) : (
        <Box sx={{ overflowX: 'auto' }}>
          <Box as="table" sx={{ width: '100%', borderCollapse: 'collapse', fontSize: 1 }}>
            <thead>
              <tr>
                {COLUMNS.map(column => (
                  <Box
                    as="th"
                    key={column}
                    sx={{ ...cell, color: 'fg.muted', fontWeight: 'semibold', textAlign: column === 'amount' ? 'right' : 'left' }}
                  >
                    {WORDS.columns[column]}
                  </Box>
                ))}
              </tr>
            </thead>
            <tbody>
              {reading.purchases.map((order, index) => (
                <tr key={`${order.at}-${order.who}-${index}`}>
                  <Box as="td" sx={{ ...cell, whiteSpace: 'nowrap', color: 'fg.muted' }}>
                    {whenWords(order.at)}
                  </Box>
                  <Box as="td" sx={cell}>
                    {order.who_name || order.who}
                  </Box>
                  <Box as="td" sx={cell}>
                    <Text sx={{ fontFamily: 'mono' }}>{order.merchant}</Text>
                    {order.summary ? (
                      <Text as="div" sx={{ color: 'fg.muted', fontSize: 0 }}>
                        {order.summary}
                      </Text>
                    ) : null}
                  </Box>
                  <Box as="td" sx={{ ...cell, textAlign: 'right', fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' }}>
                    {formatMoney(order.amount, order.currency)}
                  </Box>
                  <Box as="td" sx={cell}>
                    <Label variant={STATUS_TONE[order.status] ?? 'secondary'}>{statusWords(order.status)}</Label>
                  </Box>
                  <Box as="td" sx={{ ...cell, color: 'fg.muted' }}>
                    {decidedByWords(order.decided_by)}
                  </Box>
                </tr>
              ))}
            </tbody>
          </Box>
        </Box>
      )}
    </Card>
  );
}
