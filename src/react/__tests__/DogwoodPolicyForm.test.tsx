/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { DOGWOOD_EXAMPLE, type DogwoodForm } from '../../index.js';
import { DogwoodPolicyForm } from '../index.js';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const VALUE: DogwoodForm = { policies: DOGWOOD_EXAMPLE, mode: 'enforce' };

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
const labelled = (label: string): HTMLInputElement | HTMLTextAreaElement => {
  const found = [...container.querySelectorAll('label')].find(item => item.textContent === label);
  const input = found?.htmlFor ? (document.getElementById(found.htmlFor) as HTMLInputElement | null) : null;
  if (!input) {
    throw new Error(`no control labelled ${label}`);
  }
  return input;
};
const button = (text: string): HTMLButtonElement => {
  const found = [...container.querySelectorAll('button')].find(item => item.textContent === text);
  if (!found) {
    throw new Error(`no button ${text}`);
  }
  return found;
};

describe('the dogwood form', () => {
  it('draws the set in a labelled editor, the mode, and what the set holds', async () => {
    await draw(<DogwoodPolicyForm value={VALUE} onChange={() => undefined} />);
    const editor = labelled('Dogwood policy set') as HTMLTextAreaElement;
    expect(editor.tagName).toBe('TEXTAREA');
    expect(editor.value).toBe(DOGWOOD_EXAMPLE);
    expect((labelled('Enforce') as HTMLInputElement).checked).toBe(true);
    expect(container.textContent).toContain('the action then goes on to the rules');
    expect(container.querySelector('[data-dogwood-summary]')?.textContent).toContain('2 policies, 1 of them temporal.');
    expect(container.textContent).toContain('an entry is posted only once drafted within the hour');
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('says each change through onChange: the mode, the text, the example loaded', async () => {
    const onChange = vi.fn<(next: DogwoodForm) => void>();
    await draw(<DogwoodPolicyForm value={{ policies: '', mode: 'enforce' }} onChange={onChange} />);
    await act(async () => (labelled('Log only') as HTMLInputElement).click());
    expect(onChange).toHaveBeenLastCalledWith({ policies: '', mode: 'log_only' });
    await act(async () => button('Load an example').click());
    expect(onChange).toHaveBeenLastCalledWith({ policies: DOGWOOD_EXAMPLE, mode: 'enforce' });
  });

  it('lists the browser’s problems under the editor, then the Shield’s own', async () => {
    await draw(
      <DogwoodPolicyForm
        value={{ policies: 'permit (principal, action, resource)', mode: 'enforce' }}
        onChange={() => undefined}
        errors={['dogwood: Cedar refuses the set: unexpected token']}
      />
    );
    const items = [...(container.querySelector('[role="alert"]')?.querySelectorAll('li') ?? [])].map(li => li.textContent);
    expect(items).toEqual(['Policy 0 (line 1): a policy ends with ‘;’.', 'dogwood: Cedar refuses the set: unexpected token']);
  });

  it('read only, shows the set and its mode and offers no control', async () => {
    await draw(<DogwoodPolicyForm value={{ ...VALUE, mode: 'log_only' }} onChange={() => undefined} readOnly />);
    expect(container.querySelector('textarea, input, button')).toBeNull();
    expect(container.querySelector('pre')?.textContent).toBe(DOGWOOD_EXAMPLE);
    expect(container.textContent).toContain('Mode: Log only');
  });

  it('disabled, draws the controls disabled', async () => {
    await draw(<DogwoodPolicyForm value={VALUE} onChange={() => undefined} disabled />);
    expect(labelled('Dogwood policy set').disabled).toBe(true);
    expect((labelled('Enforce') as HTMLInputElement).disabled).toBe(true);
    expect(button('Load an example').disabled).toBe(true);
  });
});
