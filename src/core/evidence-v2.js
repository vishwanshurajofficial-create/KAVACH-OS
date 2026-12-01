'use strict';

// Versioned evidence envelope. The record is a JSON-only structure: anything
// that does not have exactly one JSON wire meaning is rejected, never coerced.
import crypto from 'node:crypto';

export const EVIDENCE_SCHEMA = 'kavach.evidence/v2';
export const EVIDENCE_LEDGER = 'kavach.evidence.ledger/v1';
export const MAX_CANONICAL_DEPTH = 64;
const MAX_STRING = 1024 * 1024;
const ZERO_HASH = '0'.repeat(64);

export class EvidenceEncodingError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EvidenceEncodingError';
    this.code = 'KAVACH_EVIDENCE_ENCODING';
  }
}

function reject(message) {
  throw new EvidenceEncodingError(message);
}

function checkString(value, label, max = MAX_STRING) {
  if (typeof value !== 'string') reject(`${label} must be a string`);
  if (value.length > max) reject(`${label} is too long`);
  if (value.includes('\u0000')) reject(`${label} contains NUL`);
  return value;
}

function canonicalAtom(value, seen, depth) {
  if (depth > MAX_CANONICAL_DEPTH) reject('evidence value is nested too deeply');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string':
      checkString(value, 'string');
      return JSON.stringify(value);
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) reject('non-finite numbers are not canonical evidence');
      return JSON.stringify(Object.is(value, -0) ? 0 : value);
    case 'bigint':
      reject('BigInt is not JSON evidence; use a decimal string');
      break;
    case 'undefined':
      reject('undefined is not JSON evidence');
      break;
    case 'function':
      reject('functions are not JSON evidence');
      break;
    case 'symbol':
      reject('symbols are not JSON evidence');
      break;
    default:
      break;
  }
  if (seen.has(value)) reject('cyclic evidence value');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        reject('array subclasses are not canonical evidence');
      }
      if (Object.getOwnPropertySymbols(value).length) reject('symbol keys are not canonical evidence');
      const own = Object.getOwnPropertyNames(value);
      for (const key of own) {
        if (key === 'length') continue;
        if (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length) {
          reject('arrays with extra properties are not canonical evidence');
        }
      }
      const parts = [];
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          reject('sparse arrays are not canonical evidence');
        }
        parts.push(canonicalAtom(value[i], seen, depth + 1));
      }
      return '[' + parts.join(',') + ']';
    }
    if (typeof value !== 'object') reject('unsupported evidence value');
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      reject('only plain objects are canonical evidence');
    }
    if (Object.getOwnPropertySymbols(value).length) reject('symbol keys are not canonical evidence');
    const names = Object.getOwnPropertyNames(value);
    const keys = Object.keys(value);
    if (names.length !== keys.length) reject('non-enumerable properties are not canonical evidence');
    if (Object.prototype.hasOwnProperty.call(value, 'toJSON')) {
      reject('toJSON is not honoured; pass the wire JSON value explicitly');
    }
    const sorted = keys.slice().sort();
    const parts = [];
    for (const key of sorted) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || !('value' in desc)) reject('accessor properties are not canonical evidence');
      checkString(key, 'object key', 256);
      parts.push(JSON.stringify(key) + ':' + canonicalAtom(desc.value, seen, depth + 1));
    }
    return '{' + parts.join(',') + '}';
  } finally {
    seen.delete(value);
  }
}

export function canonicalizeV2(value) {
  return canonicalAtom(value, new Set(), 0);
}

export function recordHash(recordJson) {
  return crypto.createHash('sha256')
    .update(EVIDENCE_SCHEMA + '\n' + recordJson, 'utf8')
    .digest('hex');
}

function checkHash(value, label) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) reject(`${label} must be a lowercase sha256`);
  return value;
}

function checkPositive(value, label) {
  if (!Number.isSafeInteger(value) || value < 1) reject(`${label} must be a positive safe integer`);
  return value;
}

function checkOptionalString(value, label, max = MAX_STRING) {
  return value === null || value === undefined ? null : checkString(value, label, max);
}

function normalizePolicy(policy) {
  if (policy === null || policy === undefined) return null;
  if (typeof policy !== 'object' || Array.isArray(policy)) reject('policy provenance must be an object or null');
  const out = {};
  for (const key of ['schema', 'version', 'digest', 'status', 'mode']) {
    if (key === 'version') {
      out[key] = policy[key] === null || policy[key] === undefined ? null : checkPositive(policy[key], 'policy.version');
    } else {
      out[key] = checkOptionalString(policy[key], `policy.${key}`, 256);
    }
  }
  return out;
}

export function createRecord(input) {
  if (!input || typeof input !== 'object') reject('record input required');
  const payload = Object.prototype.hasOwnProperty.call(input, 'payload') ? input.payload : null;
  const record = {
    schema: EVIDENCE_SCHEMA,
    ledger: EVIDENCE_LEDGER,
    chain: checkString(input.sessionId, 'sessionId', 256),
    eventId: checkString(input.eventId, 'eventId', 128),
    seq: checkPositive(input.seq, 'seq'),
    ledgerSeq: checkPositive(input.ledgerSeq, 'ledgerSeq'),
    prevHash: checkHash(input.prevHash || ZERO_HASH, 'prevHash'),
    timestampNs: checkString(input.timestampNs, 'timestampNs', 32),
    sessionId: checkString(input.sessionId, 'sessionId', 256),
    actorType: checkString(input.actorType, 'actorType', 64),
    actorId: checkString(input.actorId, 'actorId', 256),
    eventType: checkString(input.eventType, 'eventType', 128),
    clientEventId: checkOptionalString(input.clientEventId, 'clientEventId', 256),
    clientObservedAt: checkOptionalString(input.clientObservedAt, 'clientObservedAt', 128),
    policy: normalizePolicy(input.policy),
    payload,
  };
  if (!/^(0|[1-9][0-9]*)$/.test(record.timestampNs)) reject('timestampNs must be decimal digits');
  const recordJson = canonicalizeV2(record);
  return { record, recordJson, eventHash: recordHash(recordJson) };
}

export function parseRecord(recordJson) {
  checkString(recordJson, 'recordJson', 8 * 1024 * 1024);
  let parsed;
  try {
    parsed = JSON.parse(recordJson);
  } catch (_) {
    reject('record_json is not valid JSON');
  }
  const canonical = canonicalizeV2(parsed);
  if (canonical !== recordJson) reject('record_json is not in canonical form');
  return parsed;
}

export function verifyRecord(recordJson, expected) {
  let record;
  try {
    record = parseRecord(recordJson);
  } catch (err) {
    return { ok: false, reason: err.message };
  }
  const checks = [
    ['schema', EVIDENCE_SCHEMA],
    ['ledger', EVIDENCE_LEDGER],
    ['chain', expected.sessionId],
    ['sessionId', expected.sessionId],
    ['eventId', expected.eventId],
    ['seq', expected.seq],
    ['ledgerSeq', expected.ledgerSeq],
    ['prevHash', expected.prevHash],
    ['timestampNs', String(expected.timestampNs)],
    ['eventType', expected.eventType],
    ['actorType', expected.actorType],
    ['actorId', expected.actorId],
    ['clientEventId', expected.clientEventId === undefined ? null : expected.clientEventId],
  ];
  for (const [key, value] of checks) {
    if (record[key] !== value) return { ok: false, reason: `record ${key} does not match its stored column` };
  }
  if (expected.payloadJson !== undefined) {
    let payloadJson;
    try {
      payloadJson = canonicalizeV2(record.payload);
    } catch (err) {
      return { ok: false, reason: err.message };
    }
    if (payloadJson !== expected.payloadJson) {
      return { ok: false, reason: 'record payload does not match its stored column' };
    }
  }
  const actual = recordHash(recordJson);
  if (actual !== expected.eventHash) return { ok: false, reason: 'record hash mismatch' };
  return { ok: true, record };
}

export { ZERO_HASH };
