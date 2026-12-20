/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * A Shield document's `dogwood` section as a form: the policy set in a
 * monospace editor, its mode (enforce, or log only), what the set holds, and
 * the problems a browser can tell (`dogwoodProblems`) beside the ones the
 * page was given (`errors`, the Shield's own sentences once it parsed the
 * set). Controlled: the page holds the form (`dogwoodFormOf`) and saves
 * `withDogwood(shieldDocument, value)` itself.
 */

import type { JSX } from 'react';
import { useId } from 'react';
import { Button, FormControl, Radio, RadioGroup, Text, Textarea } from '@primer/react';
import { PasteIcon } from '@primer/octicons-react';
import { Box } from '@datalayer/primer-addons';
import {
  DOGWOOD_EXAMPLE,
  DOGWOOD_MODES,
  DOGWOOD_WORDS as WORDS,
  dogwoodProblems,
  dogwoodSummary,
  dogwoodSummarySentence,
  withDogwoodExample,
  type DogwoodForm
} from '../dogwoodForm.js';
import { Chip, SectionTitle } from './parts.js';
import { PurchasingProblems } from './PurchasingPolicyForm.js';

export interface DogwoodSetSummaryProps {
  value: DogwoodForm;
}

/** What the set holds: how many policies, how many temporal, and their ids. */
export function DogwoodSetSummary({ value }: DogwoodSetSummaryProps): JSX.Element {
  const summary = dogwoodSummary(value);
  return (
    <Box data-dogwood-summary="" sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
      <Text sx={{ fontSize: 1, color: 'fg.muted' }}>{dogwoodSummarySentence(summary)}</Text>
      {summary.ids.length > 0 ? (
        <Box as="ul" sx={{ listStyle: 'none', m: 0, p: 0, display: 'flex', flexWrap: 'wrap', gap: 1 }}>
          {summary.ids.map((name, index) => (
            <li key={`${index}-${name}`}>
              <Chip mono>{name}</Chip>
            </li>
          ))}
        </Box>
      ) : null}
    </Box>
  );
}

export interface DogwoodPolicyFormProps {
  /** The form, as `dogwoodFormOf(section)` gives it. */
  value: DogwoodForm;
  onChange: (next: DogwoodForm) => void;
  /** The Shield's own sentences about the set (from a save it refused), shown after the browser's. */
  errors?: readonly string[];
  /** Shows the set and its mode, and offers no control (a member who may not change it). */
  readOnly?: boolean;
  /** Shows the controls but takes no change (while saving). */
  disabled?: boolean;
  /** What "Load an example" inserts; the package's own example by default. */
  example?: string;
}

/** The `dogwood` section as a form. */
export function DogwoodPolicyForm({
  value,
  onChange,
  errors = [],
  readOnly = false,
  disabled = false,
  example = DOGWOOD_EXAMPLE
}: DogwoodPolicyFormProps): JSX.Element {
  const id = useId();
  const problems = [...dogwoodProblems(value), ...errors];
  if (readOnly) {
    return (
      <Box data-dogwood-form="" sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
        <Text sx={{ fontSize: 1 }}>
          {WORDS.mode}: <Text sx={{ fontWeight: 'bold' }}>{WORDS.modes[value.mode]}</Text>
        </Text>
        {value.policies.trim() ? (
          <Box
            as="pre"
            aria-label={WORDS.setLabel}
            sx={{
              m: 0,
              p: 3,
              fontFamily: 'mono',
              fontSize: 1,
              lineHeight: 1.5,
              overflowX: 'auto',
              bg: 'canvas.subtle',
              border: '1px solid',
              borderColor: 'border.default',
              borderRadius: 2
            }}
          >
            {value.policies}
          </Box>
        ) : (
          <Text sx={{ color: 'fg.muted' }}>{WORDS.none}</Text>
        )}
        <DogwoodSetSummary value={value} />
      </Box>
    );
  }
  return (
    <Box data-dogwood-form="" sx={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {/* The mode: enforce, or log only. */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <SectionTitle>{WORDS.mode}</SectionTitle>
        <RadioGroup name={`${id}-mode`} disabled={disabled}>
          <RadioGroup.Label visuallyHidden>{WORDS.mode}</RadioGroup.Label>
          {DOGWOOD_MODES.map(mode => (
            <FormControl key={mode}>
              <Radio value={mode} checked={value.mode === mode} onChange={() => onChange({ ...value, mode })} />
              <FormControl.Label>{WORDS.modes[mode]}</FormControl.Label>
              {mode === 'log_only' ? <FormControl.Caption>{WORDS.logOnlySays}</FormControl.Caption> : null}
            </FormControl>
          ))}
        </RadioGroup>
      </Box>

      {/* The set: Cedar and Dogwood, as typed. */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
          <SectionTitle>{WORDS.set}</SectionTitle>
          <Button
            size="small"
            variant="invisible"
            leadingVisual={PasteIcon}
            disabled={disabled}
            onClick={() => onChange(withDogwoodExample(value, example))}
          >
            {WORDS.loadExample}
          </Button>
        </Box>
        <FormControl id={`${id}-policies`} disabled={disabled}>
          <FormControl.Label visuallyHidden>{WORDS.setLabel}</FormControl.Label>
          <Textarea
            value={value.policies}
            onChange={event => onChange({ ...value, policies: event.target.value })}
            rows={16}
            block
            resize="vertical"
            spellCheck={false}
            placeholder={'@id("…")\npermit (principal, action, resource)\nwhen temporal { … };'}
            sx={{ fontFamily: 'mono', fontSize: 1, lineHeight: 1.5 }}
          />
          <FormControl.Caption>{WORDS.setCaption}</FormControl.Caption>
        </FormControl>
        <DogwoodSetSummary value={value} />
      </Box>

      <PurchasingProblems problems={problems} />
    </Box>
  );
}
