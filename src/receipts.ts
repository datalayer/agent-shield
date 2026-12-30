/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * A receipt verified, as `agent_shield.aarm.receipts` verifies it in Python:
 * its hash is that of its content, its signature is the key's, and a log's
 * receipts follow one another.
 *
 * The keys a verifier is given are the agent's. A receipt signed under a
 * session's key carries the key's certificate (`sig.session_key`): the
 * certificate is held to the agent's key, to the receipt's agent and session
 * and to the receipt's date, and the receipt's signature to the key it
 * certifies. A session's key is never taken on its own word.
 *
 * This module verifies; it signs nothing. It needs Web Crypto with Ed25519
 * (`crypto.subtle`), which browsers and Node provide, so what it answers is a
 * promise. Framework-free.
 */

export const RECEIPT_VERSION = 1;
export const ALGORITHM = 'Ed25519';
/** What the first receipt of a log follows. */
export const GENESIS = '0'.repeat(64);

export const SESSION_KEY_VERSION = 1;
export const SESSION_KEY_KIND = 'aarm-session-key';
/** What precedes a certificate's canonical form in what the agent's key signs: no receipt's hash begins so. */
export const SESSION_KEY_DOMAIN = 'agent-shield.aarm.session-key.1\u001f';
/** The longest a session's key may last, in seconds. */
export const MAX_SESSION_KEY_SECONDS = 24 * 3600;

/** A receipt that cannot be read. */
export class ReceiptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReceiptError';
  }
}

/** A receipt, or any object of one, as it was read from JSON. */
export type ReceiptObject = Readonly<Record<string, unknown>>;
/** The public keys a verifier trusts, by key id: 32 bytes each, or their base64url text. */
export type PublicKeys = Readonly<Record<string, Uint8Array | string>>;
/**
 * What was already worked out of the certificates of a log read whole (`verify` keeps one): a public key's id,
 * and whether a certificate is signed by the key that was given for its issuer. A certificate met again costs
 * no hash and no signature check.
 */
export type SeenCertificates = Map<string, string>;

const ENCODER = new TextEncoder();
const HEX = '0123456789abcdef';

function isObject(value: unknown): value is ReceiptObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function owns(object: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(object, key);
}

/** Whether a text holds no half of a pair on its own: only such a text has UTF-8 bytes. */
function wellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff) {
      const next = code <= 0xdbff && i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return false;
      }
      i++;
    }
  }
  return true;
}

/** Two keys in the order of their code points, as Python sorts them. */
function byCodePoint(a: string, b: string): number {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i++) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x !== y) {
      // A surrogate is a character beyond U+FFFF: it sorts after every other code unit.
      const high = x >= 0xd800 && x <= 0xdfff;
      if (high !== (y >= 0xd800 && y <= 0xdfff)) {
        return high ? 1 : -1;
      }
      return x - y;
    }
  }
  return a.length - b.length;
}

function written(value: unknown, out: string[]): void {
  if (value === null) {
    out.push('null');
  } else if (typeof value === 'string') {
    if (!wellFormed(value)) {
      throw new ReceiptError('a receipt carries no text that is not Unicode');
    }
    out.push(JSON.stringify(value));
  } else if (typeof value === 'boolean') {
    out.push(value ? 'true' : 'false');
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new ReceiptError('a receipt carries no floating-point number: write thousandths');
    }
    out.push(String(value));
  } else if (Array.isArray(value)) {
    out.push('[');
    for (let i = 0; i < value.length; i++) {
      if (i > 0) {
        out.push(',');
      }
      written(value[i], out);
    }
    out.push(']');
  } else if (typeof value === 'object') {
    const object = value as Record<string, unknown>;
    const keys = Object.keys(object).sort(byCodePoint);
    out.push('{');
    let first = true;
    for (const key of keys) {
      const item = object[key];
      if (item === undefined) {
        continue;
      }
      if (!first) {
        out.push(',');
      }
      first = false;
      if (!wellFormed(key)) {
        throw new ReceiptError('a receipt carries no text that is not Unicode');
      }
      out.push(JSON.stringify(key), ':');
      written(item, out);
    }
    out.push('}');
  } else {
    throw new ReceiptError(`a receipt carries no ${typeof value}`);
  }
}

/**
 * The canonical text of a receipt's value (RFC 8785 for what a receipt
 * carries): keys sorted, no space, text as it is; its UTF-8 bytes are what is
 * hashed. A number that is not a whole one is refused, and so is one too
 * large to be read exactly.
 */
export function canonical(value: unknown): string {
  const out: string[] = [];
  written(value, out);
  return out.join('');
}

function hex(bytes: Uint8Array): string {
  let text = '';
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] as number;
    text += (HEX[byte >> 4] as string) + (HEX[byte & 15] as string);
  }
  return text;
}

function unhex(text: string): Uint8Array {
  const bytes = new Uint8Array(text.length >> 1);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = (HEX.indexOf(text[2 * i] as string) << 4) | HEX.indexOf(text[2 * i + 1] as string);
  }
  return bytes;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource));
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_VALUES: Int8Array = (() => {
  const values = new Int8Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) {
    values[B64.charCodeAt(i)] = i;
  }
  return values;
})();

/** The bytes of a base64url text with no padding, as a receipt writes them; `null` for anything else. */
export function unb64(text: string): Uint8Array | null {
  const length = text.length;
  if (length % 4 === 1) {
    return null;
  }
  const bytes = new Uint8Array(Math.floor((length * 3) / 4));
  let held = 0;
  let bits = 0;
  let at = 0;
  for (let i = 0; i < length; i++) {
    const code = text.charCodeAt(i);
    const value = code < 128 ? (B64_VALUES[code] as number) : -1;
    if (value < 0) {
      return null;
    }
    held = (held << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes[at++] = (held >> bits) & 0xff;
    }
  }
  return bytes;
}

/** A key's id: the first 16 hex of its SHA-256, as a receipt names it. */
export async function keyIdOf(publicKey: Uint8Array): Promise<string> {
  return hex(await sha256(publicKey)).slice(0, 16);
}

/** The SHA-256 of a receipt's content, in hex: of everything but `hash` and `sig`. */
export async function receiptHash(receipt: ReceiptObject): Promise<string> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(receipt)) {
    if (key !== 'hash' && key !== 'sig') {
      body[key] = receipt[key];
    }
  }
  return hex(await sha256(ENCODER.encode(canonical(body))));
}

/** What the agent's key signs for a certificate, in hex: the SHA-256 of the domain and its canonical form without `sig`. */
export async function certificateHash(certificate: ReceiptObject): Promise<string> {
  const unsigned: Record<string, unknown> = {};
  for (const key of Object.keys(certificate)) {
    if (key !== 'sig') {
      unsigned[key] = certificate[key];
    }
  }
  return hex(await sha256(ENCODER.encode(SESSION_KEY_DOMAIN + canonical(unsigned))));
}

function isDigits(text: string, from: number, to: number): boolean {
  if (to > text.length) {
    return false;
  }
  for (let i = from; i < to; i++) {
    const code = text.charCodeAt(i);
    if (code < 48 || code > 57) {
      return false;
    }
  }
  return true;
}

/**
 * A moment a receipt or a certificate wrote, in milliseconds since the epoch;
 * `null` for anything but `YYYY-MM-DDTHH:MM:SS`, a fraction or none, and a
 * zone (`Z` or `±HH:MM`): a date with no zone is no moment.
 */
export function momentOf(text: unknown): number | null {
  if (typeof text !== 'string' || text.length < 20) {
    return null;
  }
  if (
    !isDigits(text, 0, 4) ||
    text[4] !== '-' ||
    !isDigits(text, 5, 7) ||
    text[7] !== '-' ||
    !isDigits(text, 8, 10) ||
    text[10] !== 'T' ||
    !isDigits(text, 11, 13) ||
    text[13] !== ':' ||
    !isDigits(text, 14, 16) ||
    text[16] !== ':' ||
    !isDigits(text, 17, 19)
  ) {
    return null;
  }
  let at = 19;
  let milliseconds = 0;
  if (text[at] === '.') {
    let end = at + 1;
    while (end < text.length && isDigits(text, end, end + 1)) {
      end++;
    }
    const digits = end - at - 1;
    if (digits < 1 || digits > 6) {
      return null;
    }
    milliseconds = Math.floor(Number(text.slice(at + 1, end).padEnd(6, '0')) / 1000);
    at = end;
  }
  let offset = 0;
  const zone = text[at];
  if (zone === 'Z') {
    if (at + 1 !== text.length) {
      return null;
    }
  } else if (zone === '+' || zone === '-') {
    if (at + 6 !== text.length || !isDigits(text, at + 1, at + 3) || text[at + 3] !== ':' || !isDigits(text, at + 4, at + 6)) {
      return null;
    }
    const hours = Number(text.slice(at + 1, at + 3));
    const minutes = Number(text.slice(at + 4, at + 6));
    if (hours > 23 || minutes > 59) {
      return null;
    }
    offset = (hours * 60 + minutes) * 60000 * (zone === '+' ? 1 : -1);
  } else {
    return null;
  }
  const year = Number(text.slice(0, 4));
  const month = Number(text.slice(5, 7));
  const day = Number(text.slice(8, 10));
  const hour = Number(text.slice(11, 13));
  const minute = Number(text.slice(14, 16));
  const second = Number(text.slice(17, 19));
  if (year < 1 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  if (date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
    return null;
  }
  date.setUTCHours(hour, minute, second, milliseconds);
  return date.getTime() - offset;
}

/** A value as a sentence quotes it, the way the Python package writes it. */
function quoted(value: unknown): string {
  if (value === null || value === undefined) {
    return 'None';
  }
  if (typeof value === 'string') {
    return `'${value}'`;
  }
  if (typeof value === 'boolean') {
    return value ? 'True' : 'False';
  }
  return typeof value === 'number' ? String(value) : JSON.stringify(value);
}

function bytesOf(key: Uint8Array | string | undefined): Uint8Array | null {
  if (key === undefined) {
    return null;
  }
  return typeof key === 'string' ? unb64(key) : new Uint8Array(key);
}

/** The keys already imported, by their bytes in hex: importing one costs more than a verification. */
const IMPORTED = new Map<string, Promise<CryptoKey>>();
const IMPORTED_HELD = 256;

/** Whether `signature` is the Ed25519 signature of `message` under `key`; false for a key or a signature that is none. */
async function signedBy(key: Uint8Array, signature: unknown, message: Uint8Array): Promise<boolean> {
  const value = typeof signature === 'string' ? unb64(signature) : null;
  if (value === null || value.length !== 64 || key.length !== 32) {
    return false;
  }
  const name = hex(key);
  let imported = IMPORTED.get(name);
  if (imported === undefined) {
    if (IMPORTED.size >= IMPORTED_HELD) {
      IMPORTED.clear();
    }
    imported = crypto.subtle.importKey('raw', key as BufferSource, { name: ALGORITHM }, false, ['verify']);
    IMPORTED.set(name, imported);
  }
  try {
    return await crypto.subtle.verify({ name: ALGORITHM }, await imported, value as BufferSource, message as BufferSource);
  } catch {
    IMPORTED.delete(name);
    return false;
  }
}

const GOOD = 'good';
const BAD = 'bad';

/** What a certificate is held to, each when given. */
export interface CertificateHeld {
  agent?: string;
  session?: string;
  /** The moment it must hold at, in milliseconds since the epoch. */
  at?: number;
  seen?: SeenCertificates;
}

/**
 * Why a session key's certificate does not hold, as a receipt's verifier
 * says it; `null` when it does.
 *
 * In this order: it is a certificate, of a key whose id is its own; its life
 * is bounded; it names `agent` and `session` and holds at `at`, for each of
 * them given; it is signed by the agent's key, one of `keys` — with `keys`
 * `null` the signature is not read (whoever just asked for it over a
 * connection it trusts).
 */
export async function certificateProblem(
  certificate: unknown,
  keys: PublicKeys | null,
  held: CertificateHeld = {}
): Promise<string | null> {
  const notOne = 'its session key is not a session key';
  if (!isObject(certificate)) {
    return notOne;
  }
  if (certificate.kind !== SESSION_KEY_KIND || certificate.v !== SESSION_KEY_VERSION) {
    return `${notOne} (it says ${quoted(certificate.kind)}, version ${quoted(certificate.v)})`;
  }
  const agent = certificate.agent;
  const session = certificate.session;
  if (typeof agent !== 'string' || agent === '' || typeof session !== 'string' || session === '') {
    return `${notOne} (it names no agent or no session)`;
  }
  const publicKey = typeof certificate.public_key === 'string' ? unb64(certificate.public_key) : null;
  let keyId = publicKey === null || publicKey.length !== 32 ? null : held.seen?.get(`id ${String(certificate.public_key)}`);
  if (keyId === undefined) {
    keyId = await keyIdOf(publicKey as Uint8Array);
    held.seen?.set(`id ${String(certificate.public_key)}`, keyId);
  }
  if (keyId === null || certificate.key_id !== keyId) {
    return `${notOne} (its key is not an Ed25519 key named by its own id)`;
  }
  const begins = momentOf(certificate.not_before);
  const ends = momentOf(certificate.expires);
  if (begins === null || ends === null) {
    return `${notOne} (it does not say when it begins and ends)`;
  }
  if (ends <= begins) {
    return 'its session key ended before it began';
  }
  if ((ends - begins) / 1000 > MAX_SESSION_KEY_SECONDS) {
    return `its session key lasts longer than ${MAX_SESSION_KEY_SECONDS} seconds, the most one may`;
  }
  if (held.agent !== undefined && agent !== held.agent) {
    return `its key is the key of another agent (${agent})`;
  }
  if (held.session !== undefined && session !== held.session) {
    return `its key is the key of another session (${session})`;
  }
  if (held.at !== undefined && held.at < begins) {
    return `it is dated before its session key began (${String(certificate.not_before)})`;
  }
  if (held.at !== undefined && held.at >= ends) {
    return `it is dated after its session key ended (${String(certificate.expires)})`;
  }
  if (keys === null) {
    return null;
  }
  const signature = certificate.sig;
  const issuer = certificate.issuer;
  if (!isObject(signature) || !isObject(issuer)) {
    return `${notOne} (it carries no signature of the agent's key)`;
  }
  if (signature.alg !== ALGORITHM || signature.key_id !== issuer.key_id) {
    return `${notOne} (its signature is not the ${ALGORITHM} signature of the key it names)`;
  }
  const issuerId = String(issuer.key_id);
  const key = owns(keys, issuerId) ? bytesOf(keys[issuerId]) : null;
  if (key === null) {
    return `no public key was given for the key ${quoted(issuer.key_id)}, which certified its session key`;
  }
  let known: string;
  try {
    // The whole certificate, its signature included, and the key it is held to: what the answer depends on.
    known = `signed ${hex(key)} ${canonical(certificate)}`;
  } catch (error) {
    if (error instanceof ReceiptError) {
      return `${notOne} (${error.message})`;
    }
    throw error;
  }
  const answered = held.seen?.get(known);
  let good = answered === GOOD;
  if (answered === undefined) {
    good = await signedBy(key, signature.value, unhex(await certificateHash(certificate)));
    held.seen?.set(known, good ? GOOD : BAD);
  }
  return good ? null : "its session key is not signed by the agent's key";
}

/**
 * Why one receipt does not verify, or `null`: its hash is its own and its
 * signature is the key's. `keys` are the agent's public keys; a receipt
 * signed under a session's key is held to its certificate
 * (`certificateProblem`).
 */
export async function verifyOne(
  receipt: ReceiptObject,
  keys: PublicKeys,
  seen?: SeenCertificates
): Promise<string | null> {
  const signature = receipt.sig;
  if (!isObject(signature)) {
    return 'it carries no signature';
  }
  let value: string;
  try {
    value = await receiptHash(receipt);
  } catch (error) {
    if (error instanceof ReceiptError) {
      return error.message;
    }
    throw error;
  }
  if (value !== receipt.hash) {
    return 'its hash is not that of its content: it was changed after it was signed';
  }
  if (signature.alg !== ALGORITHM) {
    return `its signature is ${quoted(signature.alg)}, not ${ALGORITHM}`;
  }
  const agent = receipt.agent;
  let key: Uint8Array | null;
  if (owns(signature, 'session_key')) {
    const certificate = signature.session_key;
    const dated = momentOf(receipt.ts);
    if (dated === null) {
      return "it carries no date to hold its session key's life to";
    }
    const problem = await certificateProblem(certificate, keys, {
      agent: isObject(agent) ? String(agent.id) : '',
      session: typeof receipt.session === 'string' ? receipt.session : '',
      at: dated,
      seen,
    });
    if (problem !== null) {
      return problem;
    }
    const certified = certificate as ReceiptObject;
    if (signature.key_id !== certified.key_id) {
      return 'its signature names another key than its session key';
    }
    key = unb64(certified.public_key as string);
  } else {
    const keyId = String(signature.key_id);
    key = owns(keys, keyId) ? bytesOf(keys[keyId]) : null;
  }
  if (key === null) {
    return `no public key was given for the key ${quoted(signature.key_id)}`;
  }
  if (!(await signedBy(key, signature.value, unhex(value)))) {
    return "its signature is not the key's";
  }
  if (isObject(agent) && agent.key_id !== signature.key_id) {
    return "it is signed by another key than its agent's";
  }
  return null;
}

/** What verifying a log found. */
export interface Verification {
  ok: boolean;
  receipts: number;
  problems: string[];
  /** The hash of the last receipt read: what the next one follows. */
  head: string;
  /** The ids of the keys the receipts were signed under, sorted. */
  keys: string[];
}

/**
 * A log verified offline: every receipt's hash and signature, and the chain
 * from `prev`. `keys` are the agent's public keys. A session key's
 * certificate is checked against them once, however many receipts were
 * signed under it.
 */
export async function verify(
  receipts: Iterable<ReceiptObject>,
  keys: PublicKeys,
  prev: string = GENESIS
): Promise<Verification> {
  const problems: string[] = [];
  const signedUnder = new Set<string>();
  const seen: SeenCertificates = new Map();
  let count = 0;
  for (const receipt of receipts) {
    count++;
    const name = `receipt ${String(receipt.seq ?? count)} (${String(receipt.id ?? '').slice(0, 8)})`;
    if (receipt.prev !== prev) {
      problems.push(`${name}: it does not follow the receipt before it — one was removed, added or reordered`);
    }
    const problem = await verifyOne(receipt, keys, seen);
    if (problem !== null) {
      problems.push(`${name}: ${problem}`);
    }
    if (isObject(receipt.sig)) {
      signedUnder.add(String(receipt.sig.key_id));
    }
    prev = typeof receipt.hash === 'string' && receipt.hash !== '' ? receipt.hash : prev;
  }
  return { ok: problems.length === 0, receipts: count, problems, head: prev, keys: [...signedUnder].sort() };
}
