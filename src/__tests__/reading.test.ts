/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

// A command line that only reads the workspace, in TypeScript, held to the rows the Python tests read
// (`commands` of tests/fixtures/rules_cases.json, in tests/test_rules_bridge.py). The fixture's `bridge`
// and `command_verdicts` sections are not read here: they need the policy engine, which is Python's.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { READS_THE_WORKSPACE, readsOnly } from '../reading.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CASES = JSON.parse(readFileSync(join(root, 'tests', 'fixtures', 'rules_cases.json'), 'utf8')) as {
  commands: [string, boolean][];
};

test('the fixture holds the rows this file is held to', () => {
  assert.equal(CASES.commands.length, 127);
});

for (const [command, reads] of CASES.commands) {
  test(`a command reads only when every word of it is understood: ${JSON.stringify(command)}`, () => {
    assert.equal(readsOnly(command), reads);
  });
}

test('git is no reading command, whatever follows it', () => {
  const rows = CASES.commands.filter(([command]) => command === 'git' || command.startsWith('git '));
  assert.ok(rows.length >= 20);
  for (const [command, reads] of rows) {
    assert.equal(reads, false, command);
    assert.equal(readsOnly(command), false, command);
  }
});

test('what is not a command line is not a reading command', () => {
  assert.equal(readsOnly(null), false);
  assert.equal(readsOnly(undefined), false);
  assert.equal(readsOnly(['ls'] as unknown as string), false);
});

test('an option after the pattern may still say the pattern, and then every operand is a path', () => {
  assert.equal(readsOnly('grep foo* src'), false);
  assert.equal(readsOnly("grep 'foo*' src"), true);
  assert.equal(readsOnly('grep /etc/passwd src'), true);
  assert.equal(readsOnly('grep /etc/passwd -e foo src'), false);
  assert.equal(readsOnly('grep src/a.py --regexp=foo'), true);
  assert.equal(readsOnly('grep -- -e /etc'), false);
  assert.equal(readsOnly('grep -- -e src'), true);
});

test('a path is read as written, quoted or not, operand or value', () => {
  assert.equal(readsOnly('cat a/./b'), true);
  assert.equal(readsOnly('cat a/.hidden'), true);
  assert.equal(readsOnly('cat a/.hid*'), false);
  assert.equal(readsOnly("cat 'a/.hid*'"), true);
  assert.equal(readsOnly('cat a~b a@~ a_~'), true);
  assert.equal(readsOnly('cat a=~'), false);
  assert.equal(readsOnly("cat ''~"), false);
  assert.equal(readsOnly('cat --'), true);
  assert.equal(readsOnly('cat -- -n'), true);
  assert.equal(readsOnly('cat -- /etc/passwd'), false);
  assert.equal(readsOnly('head -n20 a'), true);
  assert.equal(readsOnly('head -n 20K a'), true);
  assert.equal(readsOnly('head -n 20KiBs a'), false);
  assert.equal(readsOnly('head -n x a'), false);
  assert.equal(readsOnly('head -n'), false);
  assert.equal(readsOnly('head --lines=5 a'), true);
  assert.equal(readsOnly('head --lines 5 a'), true);
  assert.equal(readsOnly('head --lines'), false);
  assert.equal(readsOnly('ls --color'), true);
  assert.equal(readsOnly('ls --col*'), false);
  assert.equal(readsOnly('ls -l*'), false);
  assert.equal(readsOnly('pwd -P'), true);
  assert.equal(readsOnly('pwd src'), false);
  assert.equal(readsOnly('ls\tsrc'), true);
  assert.equal(readsOnly('ls src\r'), false);
  assert.equal(readsOnly('ls a#b'), false);
  assert.equal(readsOnly('find -L . -name a'), true);
  assert.equal(readsOnly('find . -maxdepth x'), false);
  assert.equal(readsOnly('find . -name'), false);
  assert.equal(readsOnly("find . '!' -name a"), true);
  assert.equal(readsOnly('find'), true);
});

test('the name a Rule gives these commands is one no regular expression matches', () => {
  assert.equal(READS_THE_WORKSPACE, '(?!)a command that only reads the workspace');
  for (const [command] of CASES.commands) {
    assert.equal(new RegExp(READS_THE_WORKSPACE).test(command), false, command);
  }
});

test('the line is read with no regular expression', () => {
  const source = readFileSync(join(root, 'src', 'reading.ts'), 'utf8');
  for (const sign of ['RegExp', '.match(', '.matchAll(', '.replace(', '.search(', '.test(', '.exec(', '.split(/']) {
    assert.equal(source.includes(sign), false, sign);
  }
  // A regular expression written out starts after one of these and a slash; a comment's slash is followed by `*` or `/`.
  for (const line of source.split('\n')) {
    const code = line.trim();
    if (code.startsWith('*') || code.startsWith('/*') || code.startsWith('//')) {
      continue;
    }
    for (const before of ['(/', '= /', ', /', ': /', 'return /']) {
      const at = code.indexOf(before);
      const next = at < 0 ? '' : code.charAt(at + before.length);
      assert.ok(at < 0 || next === '/' || next === '*', line);
    }
  }
});
