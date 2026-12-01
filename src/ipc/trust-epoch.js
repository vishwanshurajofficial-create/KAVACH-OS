'use strict';

// Stage 2G: trust epochs for a Core that runs under a separate principal.
//
// This is a prototype, not a production protocol. It is deliberately not wired
// into server.js or ipc-server.js: a service-owned key does not exist on this
// machine yet, so accepting an epoch here would be a claim without a boundary.
//
// The problem it models: the v1 Core response key is same-UID readable and must
// be treated as compromised. A new key needs a new identity, an explicit epoch,
// and an explicit retirement record. Historical signatures stay verifiable but
// never authorize a new session. Nothing in this module proves that the new
// private key is protected; only a real OS-principal test can show that.

import crypto from 'node:crypto';
import { canonical } from './managed-channel.js';

export const TRUST_EPOCH_VERSION = 1;
export const TRUST_DOMAIN = 'KAVACH-CORE-TRUST-EPOCH-V1';
export const MAX_RESPONSE_TTL_MS = 30000;
const SKEW_MS = 5000;

export const MIGRATION_STEPS = Object.freeze([
  'keys_provisioned',
  'trust_published',
  'state_owned',
  'evidence_migrated',
  'sessions_reset',
]);

function keyInfo(keyObject) {
  const spki = keyObject.export({ type: 'spki', format: 'der' });
  return {
    keyId: crypto.createHash('sha256').update(spki).digest('hex').slice(0, 32),
    publicKey: spki.toString('base64'),
  };
}

function asKeyObject(value) {
  if (value && value.type === 'public') return value;
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error('a Core public key is required');
  }
  const text = value.trim();
  try {
    return text.includes('BEGIN')
      ? crypto.createPublicKey(text)
      : crypto.createPublicKey({ key: Buffer.from(text, 'base64'), format: 'der', type: 'spki' });
  } catch (err) {
    throw new Error(`Core public key is invalid: ${err.message}`);
  }
}

// An epoch is a trust identity, not a timestamp: it is monotonic and explicit.
// retiredKeyIds may contain old public keys, never old private keys.
export function createTrustAnchor({ epoch, publicKey, retiredKeyIds = [] } = {}) {
  if (!Number.isInteger(epoch) || epoch < 1) throw new Error('trust epoch must be a positive integer');
  const keyObject = asKeyObject(publicKey);
  if (keyObject.asymmetricKeyType !== 'ed25519') throw new Error('Core trust key must be ed25519');
  if (!Array.isArray(retiredKeyIds) || retiredKeyIds.some((id) => typeof id !== 'string')) {
    throw new Error('retiredKeyIds must be an array of key ids');
  }
  const { keyId, publicKey: spki } = keyInfo(keyObject);
  if (retiredKeyIds.includes(keyId)) throw new Error('the current Core key cannot also be retired');
  return Object.freeze({
    version: TRUST_EPOCH_VERSION,
    epoch,
    keyId,
    publicKey: spki,
    retiredKeyIds: Object.freeze([...new Set(retiredKeyIds)]),
  });
}

export function classifyKey(anchor, keyId) {
  if (!anchor) return 'unknown';
  if (anchor.keyId === keyId) return 'current';
  if (anchor.retiredKeyIds.includes(keyId)) return 'retired';
  return 'unknown';
}

// Rotation publishes only public identity. The new private key is provisioned
// by the future protected Core, never returned by this function.
export function rotateTrust({ anchor, nextPublicKey, nextEpoch = anchor.epoch + 1, reason = 'rotation' } = {}) {
  if (!anchor) throw new Error('a current trust anchor is required');
  if (!Number.isInteger(nextEpoch) || nextEpoch <= anchor.epoch) {
    throw new Error('the next trust epoch must be greater than the current epoch');
  }
  const next = createTrustAnchor({
    epoch: nextEpoch,
    publicKey: nextPublicKey,
    retiredKeyIds: [...anchor.retiredKeyIds, anchor.keyId],
  });
  if (next.keyId === anchor.keyId) throw new Error('rotation must produce a different Core key');
  return {
    anchor: next,
    migration: {
      fromEpoch: anchor.epoch,
      toEpoch: next.epoch,
      retiredKeyId: anchor.keyId,
      newKeyId: next.keyId,
      reason,
    },
  };
}

function operationFor(method, params) {
  if (params && typeof params === 'object' && typeof params.operation === 'string') return params.operation;
  return typeof method === 'string' ? method : '';
}

function digest(value) {
  return crypto.createHash('sha256').update(canonical(value)).digest('hex');
}

function statement({ auth, method, params, payload }) {
  return {
    v: TRUST_EPOCH_VERSION,
    alg: 'ed25519',
    epoch: auth.epoch,
    keyId: auth.keyId,
    connectionId: auth.connectionId,
    sessionId: auth.sessionId,
    actorId: auth.actorId,
    nonce: auth.nonce,
    clientNonce: auth.clientNonce,
    seq: auth.seq,
    method,
    operation: operationFor(method, params),
    requestHash: digest(params),
    responseHash: digest(payload),
    iat: auth.iat,
    exp: auth.exp,
  };
}

function signFields(privateKey, fields) {
  return crypto.sign(null, Buffer.from(`${TRUST_DOMAIN}\n${canonical(fields)}`, 'utf8'), privateKey).toString('base64');
}

function verifyFields(keyObject, auth, fields) {
  if (typeof auth.signature !== 'string') return false;
  const signature = Buffer.from(auth.signature, 'base64');
  if (signature.length !== 64) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(`${TRUST_DOMAIN}\n${canonical(fields)}`, 'utf8'),
      keyObject,
      signature,
    );
  } catch (_) {
    return false;
  }
}

function validFreshness(auth, now, skewMs) {
  if (!Number.isInteger(auth.iat) || !Number.isInteger(auth.exp)) return 'response timestamps are malformed';
  if (auth.exp <= auth.iat) return 'response expiry is malformed';
  if (auth.exp - auth.iat > MAX_RESPONSE_TTL_MS) return 'response lifetime is too long';
  if (auth.iat > now + skewMs) return 'response is from the future';
  if (auth.exp < now - skewMs) return 'response has expired';
  return null;
}

function matchesRequest({ auth, channel, session, seq, method, params, payload }) {
  if (!channel || typeof channel.connectionId !== 'string') return 'connection is missing';
  if (!session || typeof session.sessionId !== 'string') return 'session is missing';
  if (auth.connectionId !== channel.connectionId) return 'response from a different connection';
  if (auth.sessionId !== session.sessionId) return 'response from a different session';
  if (auth.actorId !== session.actorId) return 'response for a different actor';
  if (auth.nonce !== channel.nonce) return 'response for a different challenge nonce';
  if (auth.clientNonce !== channel.clientNonce) return 'response for a different client nonce';
  if (auth.seq !== seq) return 'response for a different request';
  if (auth.method !== method) return 'response for a different method';
  if (auth.requestHash !== digest(params)) return 'response for different request parameters';
  if (auth.responseHash !== digest(payload)) return 'response payload was altered';
  return null;
}

// Signs a statement that includes the trust epoch. A checkpoint from the old
// key cannot be relabelled into a new epoch because the epoch is signed.
export function signTrustedResponse(anchor, signer, {
  connectionId, session, nonce, clientNonce, seq, method, params, payload,
  now = Date.now(), ttlMs = MAX_RESPONSE_TTL_MS,
} = {}) {
  if (!anchor || anchor.version !== TRUST_EPOCH_VERSION) throw new Error('a trust anchor is required');
  if (!signer || !signer.privateKey || !signer.keyId) throw new Error('a response signer is required');
  if (signer.keyId !== anchor.keyId) throw new Error('the signer is not the current trust key');
  if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_RESPONSE_TTL_MS) {
    throw new Error('response ttl is out of range');
  }
  const auth = {
    v: TRUST_EPOCH_VERSION,
    alg: 'ed25519',
    epoch: anchor.epoch,
    keyId: anchor.keyId,
    connectionId,
    sessionId: session && session.sessionId,
    actorId: session && session.actorId,
    nonce,
    clientNonce,
    seq,
    method,
    requestHash: digest(params),
    responseHash: digest(payload),
    iat: Number(now),
    exp: Number(now) + Number(ttlMs),
  };
  auth.signature = signFields(signer.privateKey, statement({ auth, method, params, payload }));
  return auth;
}

export function verifyTrustedResponse({
  anchor, auth, channel, session, seq, method, params, payload,
  now = Date.now(), skewMs = SKEW_MS,
} = {}) {
  if (!anchor || anchor.version !== TRUST_EPOCH_VERSION) return { ok: false, reason: 'trust anchor is missing' };
  if (!auth || typeof auth !== 'object') return { ok: false, reason: 'response is not authenticated' };
  if (auth.v !== TRUST_EPOCH_VERSION) return { ok: false, reason: 'unsupported trust response version' };
  if (auth.alg !== 'ed25519') return { ok: false, reason: 'unsupported signature algorithm' };
  const classification = classifyKey(anchor, auth.keyId);
  if (classification !== 'current') return { ok: false, reason: `Core key is ${classification}, not current` };
  // A legacy (pre-epoch) response auth carries no epoch field. Requiring an
  // integer epoch is what makes the legacy signing domain a downgrade that is
  // rejected rather than merely unlucky.
  if (!Number.isInteger(auth.epoch) || auth.epoch !== anchor.epoch) {
    return { ok: false, reason: 'response from a stale or non-epoch trust domain' };
  }
  const freshness = validFreshness(auth, now, skewMs);
  if (freshness) return { ok: false, reason: freshness };
  const mismatch = matchesRequest({ auth, channel, session, seq, method, params, payload });
  if (mismatch) return { ok: false, reason: mismatch };
  const keyObject = asKeyObject(anchor.publicKey);
  if (!verifyFields(keyObject, auth, statement({ auth, method, params, payload }))) {
    return { ok: false, reason: 'response signature is invalid' };
  }
  return { ok: true, epoch: anchor.epoch, keyId: anchor.keyId };
}

// Historical verification is a different question from current authorization.
// This returns integrity and an explicit false, so a caller cannot mistake
// "the bytes were signed by the retired key" for "this response is trusted".
export function verifyHistoricalResponse({
  publicKey, auth, channel, session, seq, method, params, payload,
  now = Date.now(), skewMs = SKEW_MS,
} = {}) {
  if (!publicKey) return { ok: false, reason: 'historical public key is missing' };
  if (!auth || typeof auth !== 'object') return { ok: false, reason: 'response is not authenticated' };
  if (auth.v !== TRUST_EPOCH_VERSION || auth.alg !== 'ed25519' || !Number.isInteger(auth.epoch)) {
    return { ok: false, reason: 'not a historical epoch response' };
  }
  const freshness = validFreshness(auth, now, skewMs);
  if (freshness) return { ok: false, reason: freshness };
  const mismatch = matchesRequest({ auth, channel, session, seq, method, params, payload });
  if (mismatch) return { ok: false, reason: mismatch };
  if (!verifyFields(asKeyObject(publicKey), auth, statement({ auth, method, params, payload }))) {
    return { ok: false, reason: 'historical signature is invalid' };
  }
  return { ok: true, classification: 'historical', authorization: false };
}

export function migrationStatus(completedSteps = []) {
  if (!Array.isArray(completedSteps)) throw new Error('completedSteps must be an array');
  const unknown = completedSteps.filter((step) => !MIGRATION_STEPS.includes(step));
  if (unknown.length > 0) {
    return { status: 'recovery_required', recoveryRequired: true, reason: `unknown migration step: ${unknown.join(', ')}` };
  }
  const indexes = completedSteps.map((step) => MIGRATION_STEPS.indexOf(step));
  const outOfOrder = indexes.some((index, position) => position > 0 && index <= indexes[position - 1]);
  const skipped = completedSteps.some((step) => {
    const index = MIGRATION_STEPS.indexOf(step);
    return MIGRATION_STEPS.slice(0, index).some((earlier) => !completedSteps.includes(earlier));
  });
  if (outOfOrder || skipped) {
    return { status: 'recovery_required', recoveryRequired: true, reason: 'migration steps are incomplete or out of order' };
  }
  const next = MIGRATION_STEPS.find((step) => !completedSteps.includes(step)) || null;
  if (!next) return { status: 'complete', recoveryRequired: false, next: null };
  return {
    status: completedSteps.length === 0 ? 'pending' : 'in_progress',
    recoveryRequired: false,
    next,
  };
}
