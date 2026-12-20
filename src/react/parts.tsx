/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Small parts the policy components share: a section title, a chip, the lock
 * a stricter level puts on a word, and a switch of a few positions. Theme
 * tokens only, so they follow the page's colour mode.
 */

import type { JSX, KeyboardEvent, ReactNode } from 'react';
import { Text } from '@primer/react';
import { LockIcon } from '@primer/octicons-react';
import { Box } from '@datalayer/primer-addons';

export function SectionTitle({ children }: { children: ReactNode }): JSX.Element {
  return (
    <Box as="h4" sx={{ fontSize: 2, fontWeight: 'bold', m: 0 }}>
      {children}
    </Box>
  );
}

/** A small chip: a label in a theme colour, bordered, never filled. */
export function Chip({
  children,
  color = 'fg.muted',
  title,
  mono = false
}: {
  children: ReactNode;
  /** A theme colour token, such as `danger.fg`. */
  color?: string;
  title?: string;
  mono?: boolean;
}): JSX.Element {
  return (
    <Text
      as="span"
      title={title}
      sx={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 1,
        px: 2,
        py: '1px',
        border: '1px solid',
        borderColor: color,
        color,
        borderRadius: 999,
        fontSize: 0,
        fontFamily: mono ? 'mono' : undefined,
        lineHeight: '18px',
        whiteSpace: 'nowrap'
      }}
    >
      {children}
    </Text>
  );
}

/**
 * Who decided at a stricter level, with a lock: it cannot be loosened here.
 * Said in a title, not a Tooltip: Primer's Tooltip wants an interactive child,
 * and the lock is not one.
 */
export function LockedBy({ who }: { who: string }): JSX.Element {
  const says = `Decided by ${who}: it cannot be loosened here.`;
  return (
    <Text
      as="span"
      title={says}
      aria-label={says}
      sx={{ display: 'inline-flex', alignItems: 'center', gap: 1, color: 'fg.muted', fontSize: 0, whiteSpace: 'nowrap' }}
    >
      <LockIcon size={12} />
      {who}
    </Text>
  );
}

export interface SwitchOption<T extends string> {
  value: T;
  label: string;
  says: string;
  /** The theme colour token the chosen option is filled with. */
  color: string;
}

/**
 * A switch of a few positions, one chosen: the chosen one filled in its own
 * colour, the others quiet. Radio buttons to a keyboard and a screen reader:
 * one tab stop, the arrows (and Home, End) moving the focus and the choice.
 */
export function ChoiceSwitch<T extends string>({
  name,
  options,
  value,
  onChange,
  disabled = false,
  busy = false
}: {
  name: string;
  options: ReadonlyArray<SwitchOption<T>>;
  value: T | null;
  onChange: (next: T) => void;
  disabled?: boolean;
  busy?: boolean;
}): JSX.Element {
  const chosenAt = options.findIndex(option => option.value === value);
  const choose = (option: SwitchOption<T> | undefined): void => {
    if (option && !busy && option.value !== value) {
      onChange(option.value);
    }
  };
  const move = (event: KeyboardEvent<HTMLElement>, index: number): void => {
    const last = options.length - 1;
    const steps: Record<string, number> = {
      ArrowRight: index === last ? 0 : index + 1,
      ArrowDown: index === last ? 0 : index + 1,
      ArrowLeft: index === 0 ? last : index - 1,
      ArrowUp: index === 0 ? last : index - 1,
      Home: 0,
      End: last
    };
    const next = steps[event.key];
    if (next === undefined || event.altKey || event.ctrlKey || event.metaKey) {
      return;
    }
    event.preventDefault();
    if (!busy) {
      (event.currentTarget.parentElement?.children[next] as HTMLElement | undefined)?.focus();
      choose(options[next]);
    }
  };
  return (
    <Box
      role="radiogroup"
      aria-label={name}
      sx={{
        display: 'inline-flex',
        border: '1px solid',
        borderColor: 'border.default',
        borderRadius: 2,
        overflow: 'hidden',
        opacity: disabled ? 0.55 : busy ? 0.7 : 1,
        transition: 'opacity 120ms ease'
      }}
    >
      {options.map((option, index) => {
        const chosen = option.value === value;
        return (
          <Box
            as="button"
            key={option.value}
            type="button"
            role="radio"
            aria-checked={chosen}
            title={option.says}
            tabIndex={index === Math.max(chosenAt, 0) ? 0 : -1}
            disabled={disabled}
            // Not `disabled` while a change is saved: the browser would take the focus away.
            aria-disabled={busy || undefined}
            onClick={() => choose(option)}
            onKeyDown={(event: KeyboardEvent<HTMLElement>) => move(event, index)}
            sx={{
              appearance: 'none',
              border: 0,
              borderLeft: index ? '1px solid' : 0,
              borderColor: 'border.default',
              px: 2,
              height: 26,
              minWidth: 46,
              fontSize: 0,
              fontWeight: chosen ? 'bold' : 'normal',
              color: chosen ? 'fg.onEmphasis' : 'fg.muted',
              bg: chosen ? option.color : 'transparent',
              cursor: disabled || busy ? 'not-allowed' : chosen ? 'default' : 'pointer',
              transition: 'background-color 120ms ease, color 120ms ease',
              '&:hover:not(:disabled):not([aria-disabled="true"])': chosen ? {} : { bg: 'canvas.subtle', color: 'fg.default' },
              '&:focus-visible': { outline: '2px solid', outlineColor: 'accent.fg', outlineOffset: '-2px' }
            }}
          >
            {option.label}
          </Box>
        );
      })}
    </Box>
  );
}
