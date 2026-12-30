/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Who may answer an approval, held to the cases the Python package is held
 * to (`tests/fixtures/shield_cases.json`, section `answerers`). The sections
 * `sessions` and `authorizations` are a Shield's, which is not ported.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ANSWERING_ROLES,
  ApprovalError,
  answerRefusal,
  answerersChecked,
  answerersFor,
  whoMayAnswer,
  type AnswerableRequest,
  type Answerers,
  type Principal,
} from '../answerers.js';

interface Asked {
  asker: string;
  run_as: string;
  waits_on: Answerers;
}
interface Fixture {
  answerers: {
    roles: string[];
    people: Record<string, Principal>;
    requests: Record<string, Asked>;
    cases: { caller: string; request: string; may: boolean; sentence: string }[];
    refused: { request: string; answerers: Answerers; sentence: string }[];
    narrowed: { request: string; answerers: Answerers; may: string[]; may_not: string[] }[];
  };
}

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = JSON.parse(
  readFileSync(join(here, '..', '..', 'tests', 'fixtures', 'shield_cases.json'), 'utf-8')
) as Fixture;
const SAID = FIXTURE.answerers;

function person(name: string): Principal {
  const found = SAID.people[name];
  assert.ok(found, `the fixture names ${name}`);
  return found;
}

/** A request of the fixture, by its name: asked by its asker for an agent run as its account. */
function asked(name: string, answerers?: Answerers): AnswerableRequest {
  const said = SAID.requests[name];
  assert.ok(said, `the fixture names the request ${name}`);
  const asker = person(said.asker);
  const request = {
    asker,
    run_as: said.run_as,
    agent: 'agent-1',
    answerers: answerers ?? answerersFor(asker, said.run_as),
  };
  answerersChecked(request);
  return request;
}

test('the roles that answer are the fixture’s', () => {
  assert.deepEqual([...ANSWERING_ROLES], SAID.roles);
});

test('a request waits on whom the fixture says', () => {
  for (const [name, said] of Object.entries(SAID.requests)) {
    assert.deepEqual(asked(name).answerers, said.waits_on, name);
  }
});

for (const row of SAID.cases) {
  test(`${row.caller} on ${row.request}`, () => {
    const request = asked(row.request);
    const caller = person(row.caller);
    const refusal = answerRefusal(request, caller);
    assert.equal(whoMayAnswer(request, caller), row.may);
    assert.equal(refusal === null, row.may);
    if (refusal !== null) {
      assert.ok(refusal.includes(row.sentence), refusal);
      assert.ok(refusal.endsWith('.'));
    }
  });
}

for (const row of SAID.refused) {
  test(`a list beyond the rule is refused: ${JSON.stringify(row.answerers)}`, () => {
    assert.throws(
      () => asked(row.request, row.answerers),
      (error: unknown) => error instanceof ApprovalError && error.message.includes(row.sentence)
    );
  });
}

for (const row of SAID.narrowed) {
  test(`a policy narrows within the owners and admins: ${JSON.stringify(row.answerers.roles)}`, () => {
    const narrowed = asked(row.request, row.answerers);
    for (const name of row.may) {
      assert.equal(whoMayAnswer(narrowed, person(name)), true, name);
    }
    for (const name of row.may_not) {
      assert.equal(whoMayAnswer(narrowed, person(name)), false, name);
    }
  });
}

test('an ordinary member never answers, whatever the request says', () => {
  // A request that reached a store before the rule, or was forged since: the role is read again at the answer.
  const forged: AnswerableRequest = {
    asker: person('mia'),
    run_as: 'acme',
    agent: 'agent-1',
    answerers: { people: [], roles: [['acme', 'organization_member']], excludes_asker: true },
  };
  assert.equal(whoMayAnswer(forged, person('max')), false);
  assert.equal(answerRefusal(forged, person('max')), 'This approval waits on somebody else.');
});

test('the agent that asked never answers its own approval', () => {
  const request = asked('own');
  const refusal = answerRefusal(request, { uid: 'agent-1', kind: 'person' });
  assert.equal(refusal, 'The agent that asked never answers its own approval.');
});

test('a turn that is not a person’s has nobody to ask on a person’s own agent', () => {
  assert.deepEqual(answerersFor(person('visitor'), 'v-1'), { people: [], roles: [], excludes_asker: false });
  assert.throws(
    () => answerersChecked({ asker: person('visitor'), run_as: 'v-1', answerers: answerersFor(person('visitor'), 'v-1') }),
    ApprovalError
  );
});
