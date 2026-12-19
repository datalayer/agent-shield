/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { toolEntries, type ToolDecisionChoice, type ToolLayer } from '../../index.js';
import { ToolDecisionEditor, rowState } from '../index.js';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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

const LAYERS: ToolLayer[] = [
  { layer: 'organization', subject: 'org', rules: { toolDenylist: ['post_entry'] } },
  { layer: 'team', subject: 'collaborators', rules: { approvalPolicy: { draft_entry: 'ask' } } },
  { layer: 'personal', subject: 'leo', rules: { approvalPolicy: { read_invoice: 'allow' } } }
];
const TOOLS = [{ name: 'read_invoice', title: 'Read an invoice' }, { name: 'draft_entry' }, { name: 'post_entry' }];

// Primer's ToggleSwitch says it is disabled with aria-disabled, not the attribute.
const inert = (button: Element): boolean => (button as HTMLButtonElement).disabled || button.getAttribute('aria-disabled') === 'true';
const row = (name: string): HTMLElement => container.querySelector(`[data-tool-decision="${name}"]`) as HTMLElement;

describe('the tool decisions of one level', () => {
  it('draws each tool, what applies and who decided it', async () => {
    await act(async () =>
      root.render(<ToolDecisionEditor level="personal" tools={toolEntries(TOOLS, LAYERS, 'personal')} onDecide={() => undefined} />)
    );
    expect(row('read_invoice').textContent).toContain('Read an invoice');
    expect(row('read_invoice').textContent).toContain('Allow, decided by you');
    expect(row('draft_entry').textContent).toContain('Ask, decided by your team');
    expect(row('post_entry').getAttribute('data-decision')).toBe('deny');
    expect(row('post_entry').textContent).toContain('Off, decided by your organization');
  });

  it('says a change through onDecide; what a stricter level refused cannot be switched', async () => {
    const onDecide = vi.fn<(tool: string, choice: ToolDecisionChoice) => void>();
    await act(async () =>
      root.render(<ToolDecisionEditor level="personal" tools={toolEntries(TOOLS, LAYERS, 'personal')} onDecide={onDecide} />)
    );
    const ask = row('read_invoice').querySelector('[role="radio"][title="Waits for a person each time."]') as HTMLButtonElement;
    await act(async () => ask.click());
    expect(onDecide).toHaveBeenLastCalledWith('read_invoice', 'ask');
    const clear = [...row('read_invoice').querySelectorAll('button')].find(button => button.textContent === 'Clear') as HTMLButtonElement;
    await act(async () => clear.click());
    expect(onDecide).toHaveBeenLastCalledWith('read_invoice', 'inherit');
    expect(inert(row('post_entry').querySelector('button[aria-labelledby="agent-shield-tool-post_entry"]') as Element)).toBe(true);
  });

  it('read only, offers nothing to press', async () => {
    await act(async () =>
      root.render(<ToolDecisionEditor level="personal" readOnly tools={toolEntries(TOOLS, LAYERS, 'personal')} onDecide={() => undefined} />)
    );
    expect([...container.querySelectorAll('button')].every(inert)).toBe(true);
  });

  it('shows the switches at this level’s own word, or what applies', () => {
    expect(rowState('inherit', { decision: 'allow', layer: 'platform' }, 'personal')).toEqual({ on: true, mode: 'allow', locked: false });
    expect(rowState('deny', { decision: 'deny', layer: 'personal' }, 'personal')).toEqual({ on: false, mode: null, locked: false });
    expect(rowState('allow', { decision: 'deny', layer: 'organization' }, 'personal')).toEqual({ on: false, mode: 'allow', locked: true });
    expect(rowState('inherit', { decision: 'ask', layer: 'team' }, 'personal')).toEqual({ on: true, mode: 'ask', locked: true });
  });
});
