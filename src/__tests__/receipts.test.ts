/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * The receipt verifier, held to the cases the Python package is held to
 * (`tests/fixtures/session_key_cases.json`): a session's key, its
 * certificate, a chain signed under it, and every way one does not verify.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  GENESIS,
  MAX_SESSION_KEY_SECONDS,
  SESSION_KEY_DOMAIN,
  canonical,
  certificateHash,
  certificateProblem,
  keyIdOf,
  momentOf,
  unb64,
  verify,
  verifyOne,
  type PublicKeys,
  type ReceiptObject,
  type SeenCertificates,
} from '../receipts.js';

interface Fixture {
  domain: string;
  max_seconds: number;
  test_keys: Record<string, { key_id: string; public_key: string }>;
  keys: Record<string, string>;
  certificate: ReceiptObject;
  certificate_hash: string;
  receipts: ReceiptObject[];
  cases: { name: string; keys: Record<string, string>; receipt: ReceiptObject; problem: string | null }[];
}

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = JSON.parse(
  readFileSync(join(here, '..', '..', 'tests', 'fixtures', 'session_key_cases.json'), 'utf-8')
) as Fixture;

test('the constants are the fixture’s', () => {
  assert.equal(SESSION_KEY_DOMAIN, FIXTURE.domain);
  assert.equal(MAX_SESSION_KEY_SECONDS, FIXTURE.max_seconds);
});

test('a key’s id is the first 16 hex of its SHA-256', async () => {
  for (const [name, key] of Object.entries(FIXTURE.test_keys)) {
    const bytes = unb64(key.public_key);
    assert.ok(bytes !== null && bytes.length === 32, name);
    assert.equal(await keyIdOf(bytes), key.key_id, name);
  }
});

test('what the agent’s key signs for the certificate is the fixture’s hash', async () => {
  assert.equal(await certificateHash(FIXTURE.certificate), FIXTURE.certificate_hash);
});

test('the certificate holds under the agent’s key, for its agent and its session', async () => {
  const held = { agent: 'agent-1', session: 'agent-1:s-1', at: momentOf('2030-01-01T12:05:00.000+00:00') as number };
  assert.equal(await certificateProblem(FIXTURE.certificate, FIXTURE.keys, held), null);
  assert.equal(await certificateProblem(FIXTURE.certificate, null, held), null);
  assert.match(
    (await certificateProblem(FIXTURE.certificate, FIXTURE.keys, { ...held, session: 'agent-1:s-2' })) ?? '',
    /another session/
  );
  assert.match((await certificateProblem(FIXTURE.certificate, {}, held)) ?? '', /no public key was given/);
});

test('the chain verifies from the genesis, the certificate checked once', async () => {
  const found = await verify(FIXTURE.receipts, FIXTURE.keys);
  assert.deepEqual(found.problems, []);
  assert.equal(found.ok, true);
  assert.equal(found.receipts, FIXTURE.receipts.length);
  assert.equal(found.head, FIXTURE.receipts[FIXTURE.receipts.length - 1]?.hash);
  assert.deepEqual(found.keys, [FIXTURE.test_keys["the session's"]?.key_id]);
  const seen: SeenCertificates = new Map();
  for (const receipt of FIXTURE.receipts) {
    assert.equal(await verifyOne(receipt, FIXTURE.keys, seen), null);
  }
  // One key id and one signature kept: the second and the third receipt asked for neither again.
  assert.equal(seen.size, 2);
});

test('a chain with a receipt removed, or read from another start, does not verify', async () => {
  const [first, , third] = FIXTURE.receipts;
  assert.ok(first && third);
  const removed = await verify([first, third], FIXTURE.keys);
  assert.equal(removed.ok, false);
  assert.match(removed.problems[0] ?? '', /does not follow the receipt before it/);
  const elsewhere = await verify(FIXTURE.receipts, FIXTURE.keys, 'f'.repeat(64));
  assert.equal(elsewhere.problems.length, 1);
  assert.equal((await verify([], FIXTURE.keys)).head, GENESIS);
});

for (const row of FIXTURE.cases) {
  test(row.name, async () => {
    const problem = await verifyOne(row.receipt, row.keys);
    if (row.problem === null) {
      assert.equal(problem, null);
    } else {
      assert.ok(problem !== null && problem.includes(row.problem), String(problem));
    }
  });
}

test('the keys may be given as bytes', async () => {
  const keys: PublicKeys = Object.fromEntries(
    Object.entries(FIXTURE.keys).map(([id, text]) => [id, unb64(text) as Uint8Array])
  );
  const [first] = FIXTURE.receipts;
  assert.ok(first);
  assert.equal(await verifyOne(first, keys), null);
});

test('a key named like something every object holds is not a key that was given', async () => {
  const [first] = FIXTURE.receipts;
  assert.ok(first);
  const forged = { ...first, sig: { alg: 'Ed25519', key_id: 'constructor', value: 'AA' } };
  assert.match((await verifyOne(forged, FIXTURE.keys)) ?? '', /no public key was given/);
});

test('the canonical form sorts keys by code point, writes text as it is and refuses what is not a whole number', () => {
  assert.equal(canonical({ b: [1, true, null, 'é"\n'], a: { z: -2, y: '' } }), '{"a":{"y":"","z":-2},"b":[1,true,null,"é\\"\\n"]}');
  assert.equal(canonical({ '\uffff': 1, '\u{10000}': 2, a: 3 }), '{"a":3,"\uffff":1,"\u{10000}":2}');
  assert.throws(() => canonical({ a: 1.5 }), /no floating-point number/);
  assert.throws(() => canonical({ a: 2 ** 53 }), /no floating-point number/);
  assert.throws(() => canonical({ a: '\ud800' }), /not Unicode/);
});

test('a moment has a zone, or it is none', () => {
  assert.equal(momentOf('2030-01-01T12:00:00.000+00:00'), Date.UTC(2030, 0, 1, 12));
  assert.equal(momentOf('2030-01-01T12:00:00Z'), Date.UTC(2030, 0, 1, 12));
  assert.equal(momentOf('2030-01-01T14:00:00.250+02:00'), Date.UTC(2030, 0, 1, 12, 0, 0, 250));
  assert.equal(momentOf('2030-01-01T12:00:00.123456-01:30'), Date.UTC(2030, 0, 1, 13, 30, 0, 123));
  for (const none of ['2030-01-01T12:00:00', '2030-01-01', '2030-02-30T12:00:00Z', '2030-01-01 12:00:00Z', '', 'now']) {
    assert.equal(momentOf(none), null, none);
  }
  assert.equal(momentOf(null), null);
  assert.equal(momentOf(1893499200), null);
});

test('base64url with no padding only', () => {
  assert.deepEqual([...(unb64('AQID') as Uint8Array)], [1, 2, 3]);
  assert.deepEqual([...(unb64('AQI') as Uint8Array)], [1, 2]);
  assert.equal(unb64('AQI='), null);
  assert.equal(unb64('A+/A'), null);
  assert.equal(unb64('A'), null);
});
