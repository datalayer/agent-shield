/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, useState } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { editedRules, toolEntries, type ToolDecisionChoice, type ToolLayer } from '../../index.js';
import { ChoiceSwitch, ToolDecisionEditor, rowState } from '../index.js';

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

  it('switches a tool this level turned off back on, its allowlist included', async () => {
    const layers: ToolLayer[] = [
      { layer: 'personal', subject: 'leo', rules: { toolDenylist: ['post_entry'], toolAllowlist: ['read_invoice'] } }
    ];
    const onDecide = vi.fn<(tool: string, choice: ToolDecisionChoice) => void>();
    await act(async () =>
      root.render(<ToolDecisionEditor level="personal" tools={toolEntries(TOOLS, layers, 'personal')} onDecide={onDecide} />)
    );
    const toggle = row('post_entry').querySelector('button[aria-labelledby="agent-shield-tool-post_entry"]') as HTMLButtonElement;
    await act(async () => toggle.click());
    expect(onDecide).toHaveBeenLastCalledWith('post_entry', 'allow');
    const [tool, choice] = onDecide.mock.lastCall as [string, ToolDecisionChoice];
    const after = [{ ...layers[0]!, rules: editedRules(layers[0]!.rules, tool, choice) }];
    const entry = toolEntries(TOOLS, after, 'personal').find(one => one.tool.name === 'post_entry')!;
    expect(rowState(entry.own, entry.verdict, 'personal').on).toBe(true);
  });

  it('is one tab stop per group, its arrows moving the focus and the choice', async () => {
    function Page() {
      const [value, setValue] = useState<string | null>(null);
      const options = ['a', 'b', 'c'].map(one => ({ value: one, label: one, says: one, color: 'accent.fg' }));
      return <ChoiceSwitch name="Letters" options={options} value={value} onChange={setValue} />;
    }
    await act(async () => root.render(<Page />));
    const radios = () => [...container.querySelectorAll<HTMLButtonElement>('[role="radio"]')];
    const press = (key: string) =>
      act(async () => document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true })));
    const standing = () => [
      document.activeElement?.textContent,
      radios().find(one => one.getAttribute('aria-checked') === 'true')?.textContent,
      radios().map(one => one.tabIndex).join()
    ];
    // Nothing chosen: the first is the tab stop.
    expect(radios().map(one => one.tabIndex)).toEqual([0, -1, -1]);
    radios()[0]!.focus();
    await press('ArrowRight');
    expect(standing()).toEqual(['b', 'b', '-1,0,-1']);
    await press('ArrowDown');
    await press('ArrowRight');
    expect(standing()).toEqual(['a', 'a', '0,-1,-1']);
    await press('ArrowLeft');
    expect(standing()).toEqual(['c', 'c', '-1,-1,0']);
    await press('Home');
    expect(standing()).toEqual(['a', 'a', '0,-1,-1']);
    await press('End');
    await press('ArrowUp');
    expect(standing()).toEqual(['b', 'b', '-1,0,-1']);
  });

  it('keeps the focus while a change is saved, and takes no other', async () => {
    const onChange = vi.fn();
    const options = ['a', 'b'].map(one => ({ value: one, label: one, says: one, color: 'accent.fg' }));
    const draw = (busy: boolean) =>
      act(async () => root.render(<ChoiceSwitch name="Letters" options={options} value="a" busy={busy} onChange={onChange} />));
    await draw(false);
    const [first, second] = [...container.querySelectorAll<HTMLButtonElement>('[role="radio"]')];
    first!.focus();
    await draw(true);
    expect(document.activeElement).toBe(first);
    expect(inert(first!)).toBe(true);
    await act(async () => second!.click());
    await act(async () => first!.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })));
    expect(onChange).not.toHaveBeenCalled();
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
