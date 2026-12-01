'use strict';

// P1A-03: trust authority for the separate-principal Core.
//
// Stage 2G modelled epochs but never connected them to a store. This module is
// the connection: one trust record, one key, one archive of retired public keys,
// and a verifier that distinguishes three questions that must never collapse
// into one:
//
//   authorization  — may this response authorize anything now? (current key only)
//   integrity      — were these bytes signed by the key they name? (any archived key)
//   history        — is this a genuine old-epoch artifact? (yes, with authorization:false)
//
// The private key is created only by a process running as the service principal.
// There is no code path that copies an existing key, and none that regenerates a
// missing one: a missing key is an operator recovery, which is why every failure
// here names `recovery_required` instead of quietly minting a new root.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  createTrustAnchor,
  classifyKey,
  verifyTrustedResponse,
  verifyHistoricalResponse,
  TRUST_EPOCH_VERSION,
} from './trust-epoch.js';
import { SERVICE_STATE_FILES, SERVICE_STATE_ROOT } from '../runtime/service-principal.js';
import { validateServiceTrustDocument } from '../runtime/service-state.js';

export const RETIRED_KEYS_SCHEMA = 'kavach.service.retired-keys/v1';
export const ROTATION_JOURNAL = 'trust-rotation.json';

// NEW-1: the envelope is untrusted input. Exactly these fields may appear in
// it; anything else — above all `anchor`, `publicKey`, `trusted`, `signer` or
// any other trust selector — is a refusal, not a value to be spread over the
// authoritative one. Trusted key material comes only from the trust store and
// the retired archive, never from a caller.
export const ENVELOPE_FIELDS = Object.freeze([
  'auth', 'channel', 'session', 'seq', 'method', 'params', 'payload', 'now', 'skewMs',
]);
const ENVELOPE_REQUIRED = ['auth', 'channel', 'session', 'seq', 'method', 'params', 'payload'];

function checkEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return 'response envelope must be an object';
  }
  for (const key of Object.keys(envelope)) {
    if (!ENVELOPE_FIELDS.includes(key)) return `unexpected envelope property: ${key}`;
  }
  for (const key of ENVELOPE_REQUIRED) {
    if (!(key in envelope)) return `envelope is missing required field: ${key}`;
  }
  if (envelope.now !== undefined && !Number.isFinite(envelope.now)) return 'envelope now must be a number';
  if (envelope.skewMs !== undefined && !Number.isFinite(envelope.skewMs)) return 'envelope skewMs must be a number';
  return null;
}
const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const MAX_SMALL = 256 * 1024;

function statePath(root, key) {
  return path.join(root, SERVICE_STATE_FILES[key].name);
}

function fsyncDir(dir) {
  const fd = fs.openSync(dir, fs.constants.O_RDONLY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function writeAtomic(dir, name, text, mode = 0o600) {
  const temp = path.join(dir, `.${name}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  let fd;
  try {
    fd = fs.openSync(temp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | O_NOFOLLOW, mode);
    fs.writeFileSync(fd, text, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temp, path.join(dir, name));
    fsyncDir(dir);
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) { /* closed */ } }
    try { fs.unlinkSync(temp); } catch (_) { /* renamed or never created */ }
  }
}

function readSmall(file) {
  const stat = fs.lstatSync(file);
  if (stat.isSymbolicLink() || !stat.isFile()) throw new Error(`${file} is not a regular file`);
  if (stat.size > MAX_SMALL) throw new Error(`${file} is too large`);
  return fs.readFileSync(file, 'utf8');
}

function currentUid() {
  return typeof process.getuid === 'function' ? process.getuid() : null;
}

// The service principal is the only writer of the private key. A root installer
// that provisions the key "for" the service is exactly how a key ends up in two
// ownership domains; the installer creates the directory, then drops to the
// service uid, then this runs.
export function assertServicePrincipal({ uid, gid } = {}) {
  const own = currentUid();
  if (own === null) throw new Error('cannot determine the current uid');
  if (own !== uid) throw new Error(`trust provisioning must run as the service uid ${uid}, not ${own}`);
  if (typeof process.getgid === 'function' && process.getgid() !== gid) {
    throw new Error(`trust provisioning must run with the service gid ${gid}`);
  }
}

function loadRetiredArchive(root) {
  const file = path.join(root, SERVICE_STATE_FILES.retiredKeys.name);
  let raw;
  try {
    raw = readSmall(file);
  } catch (err) {
    if (err.code === 'ENOENT') return { schema: RETIRED_KEYS_SCHEMA, keys: [] };
    throw err;
  }
  let record;
  try { record = JSON.parse(raw); } catch (_) { throw new Error('retired key archive is not valid JSON'); }
  if (!record || record.schema !== RETIRED_KEYS_SCHEMA || !Array.isArray(record.keys)) {
    throw new Error('retired key archive is malformed');
  }
  for (const entry of record.keys) {
    if (!entry || typeof entry.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(entry.keyId)
      || typeof entry.publicKey !== 'string' || !Number.isInteger(entry.epoch)) {
      throw new Error('retired key archive has an invalid entry');
    }
  }
  return record;
}

function saveRetiredArchive(root, archive) {
  writeAtomic(root, SERVICE_STATE_FILES.retiredKeys.name, `${JSON.stringify(archive, null, 2)}\n`);
}

function trustDocument(anchor, createdAt, { helpers, coreSigning, provisionedAt } = {}) {
  // Always present, even when empty: the historical helper verifier reads
  // `helpers` from this same file and refuses a record without the map.
  const document = {
    schema: 'kavach.service.trust/v1',
    version: 1,
    epoch: anchor.epoch,
    keyId: anchor.keyId,
    publicKey: anchor.publicKey,
    retiredKeyIds: [...anchor.retiredKeyIds],
    createdAt,
    helpers: { ...(helpers || {}) },
  };
  if (coreSigning) document.coreSigning = coreSigning;
  if (provisionedAt) document.provisionedAt = provisionedAt;
  return document;
}

function coreSigningEntry(anchor) {
  return { alg: 'ed25519', keyId: anchor.keyId, publicKey: anchor.publicKey };
}

function writeSecret(root, key, value, mode) {
  const target = statePath(root, key);
  const fd = fs.openSync(target, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | O_NOFOLLOW, mode);
  try {
    fs.writeFileSync(fd, value, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fsyncDir(root);
}

// Legacy clients still present a PSK. The service provisions its own random
// one; it is never copied from the agent's home and never leaves protected
// state. Managed clients do not need it, but the file must exist so the
// historical client path is explicit rather than silently unavailable.
function provisionPsk(root) {
  const pskFile = statePath(root, 'psk');
  if (fs.existsSync(pskFile)) throw new Error('an IPC PSK already exists; refusing to replace it');
  writeSecret(root, 'psk', crypto.randomBytes(32).toString('hex'), 0o600);
  return { pskFile, provisioned: true };
}

// First provisioning. Refuses to overwrite anything, so two concurrent
// installers cannot silently pick different keys.
export function provisionServiceEpoch({
  root = SERVICE_STATE_ROOT, uid, gid, helpers = {}, now = () => new Date().toISOString(),
} = {}) {
  assertServicePrincipal({ uid, gid });
  const keyFile = statePath(root, 'signingKey');
  const trustFile = statePath(root, 'trust');
  if (fs.existsSync(trustFile)) throw new Error('a service trust record already exists; refusing to replace it');
  if (fs.existsSync(keyFile)) throw new Error('a service signing key already exists; refusing to replace it');
  if (fs.existsSync(path.join(root, SERVICE_STATE_FILES.retiredKeys.name))) {
    throw new Error('a retired key archive exists without a current trust record; recovery required');
  }
  if (fs.existsSync(statePath(root, 'psk'))) {
    throw new Error('an IPC PSK exists without a trust record; recovery required');
  }

  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const keyFd = fs.openSync(keyFile, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | O_NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(keyFd, pem, 'utf8');
    fs.fsyncSync(keyFd);
  } finally {
    fs.closeSync(keyFd);
  }
  fsyncDir(root);

  const publicKey = crypto.createPublicKey(privateKey);
  const anchor = createTrustAnchor({ epoch: 1, publicKey });
  const createdAt = now();
  const document = trustDocument(anchor, createdAt, {
    helpers,
    coreSigning: coreSigningEntry(anchor),
    provisionedAt: createdAt,
  });
  const checked = validateServiceTrustDocument(document);
  if (!checked.ok) throw new Error(`provisioned trust record is invalid: ${checked.reason}`);
  provisionPsk(root);
  writeAtomic(root, SERVICE_STATE_FILES.trust.name, `${JSON.stringify(document, null, 2)}\n`);
  saveRetiredArchive(root, { schema: RETIRED_KEYS_SCHEMA, keys: [] });
  return { epoch: anchor.epoch, keyId: anchor.keyId, publicKey: anchor.publicKey, helpers: Object.keys(helpers).length };
}

// Rotation is deliberately unsupported in this phase (Option B, P1A.2). The
// pre-2G-P1A.2 implementation republished a new keyId without any path to
// install the matching private key, which left signing dead-ended. A complete
// rotation must generate the new keypair under the real service principal and
// prove the old private key leaves the authorization path — none of which is
// testable unprivileged. Until that experiment runs, rotation refuses before
// touching any file, so repeated attempts cannot partially mutate trust state.
// Initial provisioning (`provisionServiceEpoch`) is the only supported
// key-establishment operation.
export const SERVICE_KEY_ROTATION_UNSUPPORTED = 'SERVICE_KEY_ROTATION_UNSUPPORTED';

export function rotateServiceEpoch() {
  const error = new Error(
    `${SERVICE_KEY_ROTATION_UNSUPPORTED}: service key rotation is disabled in this phase; `
    + 'initial provisioning is the only supported key-establishment operation',
  );
  error.code = SERVICE_KEY_ROTATION_UNSUPPORTED;
  throw error;
}

function loadServiceTrustOrThrow(root) {
  const file = statePath(root, 'trust');
  let document;
  try { document = JSON.parse(readSmall(file)); } catch (err) {
    if (err.code === 'ENOENT') throw new Error('Core trust anchor is missing');
    throw err;
  }
  const checked = validateServiceTrustDocument(document);
  if (!checked.ok) throw new Error(checked.reason);
  return checked.value;
}

export function rotationStatus({ root = SERVICE_STATE_ROOT } = {}) {
  return fs.existsSync(path.join(root, ROTATION_JOURNAL))
    ? { state: 'recovery_required', reason: 'an interrupted trust rotation left a journal' }
    : { state: 'clean', reason: null };
}

// The service-side verifier. Wraps the Stage 2G primitives so the three
// questions above have three different answers, and so a caller cannot mistake
// "signed by a key we archived" for "trusted now".

// A response verifier for one trust anchor. The service Core builds it from the
// authoritative trust store; the managed client builds it from the
// Core-generated service configuration. Both callers must pass the anchor
// explicitly: no envelope property is ever read as trust material.
export function createResponseVerifier({ anchor } = {}) {
  if (!anchor || typeof anchor !== 'object') throw new Error('a response verifier requires a trust anchor');
  return function verify(envelope) {
    const bad = checkEnvelope(envelope);
    if (bad) return { ok: false, reason: bad, classification: 'unknown', authorization: false };
    // The anchor is passed explicitly and last: no envelope property can
    // replace it, because no envelope property is ever read as trust material.
    const result = verifyTrustedResponse({
      anchor,
      auth: envelope.auth,
      channel: envelope.channel,
      session: envelope.session,
      seq: envelope.seq,
      method: envelope.method,
      params: envelope.params,
      payload: envelope.payload,
      ...(typeof envelope.now === 'number' ? { now: envelope.now } : {}),
      ...(typeof envelope.skewMs === 'number' ? { skewMs: envelope.skewMs } : {}),
    });
    if (result.ok) return result;
    // A retired key is an explicit denial, never an unknown key: the difference
    // is the difference between "old artifact" and "someone else's artifact".
    const keyId = envelope.auth && envelope.auth.keyId;
    const classification = classifyKey(anchor, keyId);
    return { ...result, classification, authorization: false };
  };
}

export function createServiceVerifier({ root = SERVICE_STATE_ROOT } = {}) {
  const status = rotationStatus({ root });
  if (status.state !== 'clean') {
    return { ok: false, reason: status.reason, verify: () => ({ ok: false, reason: status.reason }) };
  }
  const loaded = loadServiceTrustOrThrow(root);
  const archive = loadRetiredArchive(root);
  const anchor = createTrustAnchor({
    epoch: loaded.epoch, publicKey: loaded.publicKey, retiredKeyIds: loaded.retiredKeyIds,
  });
  // A trust record and its archive are two halves of one statement. If they
  // disagree, startup must not pick the more convenient half.
  const archivedIds = new Set(archive.keys.map((entry) => entry.keyId));
  if (archivedIds.has(anchor.keyId)) {
    throw new Error('the current trust key is also in the retired archive: recovery required');
  }
  for (const retiredId of anchor.retiredKeyIds) {
    if (!archivedIds.has(retiredId)) {
      throw new Error(`retired key ${retiredId} has no archived public key: recovery required`);
    }
  }
  if (archive.keys.length !== anchor.retiredKeyIds.length) {
    throw new Error('retired key archive contains keys the trust record does not list: recovery required');
  }

  // One verifier closure for every caller: the service Core and the managed
  // client share the same envelope allowlist and the same trust-boundary rule.
  const verify = createResponseVerifier({ anchor });

  function verifyHistorical({ keyId, ...envelope }) {
    const bad = checkEnvelope(envelope);
    if (bad) return { ok: false, reason: bad, authorization: false };
    if (typeof keyId !== 'string' || !/^[0-9a-f]{32}$/.test(keyId)) {
      return { ok: false, reason: 'historical key id is malformed', authorization: false };
    }
    const entry = archive.keys.find((candidate) => candidate.keyId === keyId);
    if (!entry) return { ok: false, reason: 'key is not in the retired archive', authorization: false };
    if (envelope.auth && envelope.auth.keyId !== entry.keyId) {
      return { ok: false, reason: 'response names a different key than the archive entry', authorization: false };
    }
    // The archived public key is passed explicitly and last: the envelope can
    // select which archive entry to check against, but can never supply the
    // key material itself.
    const result = verifyHistoricalResponse({
      publicKey: entry.publicKey,
      auth: envelope.auth,
      channel: envelope.channel,
      session: envelope.session,
      seq: envelope.seq,
      method: envelope.method,
      params: envelope.params,
      payload: envelope.payload,
      ...(typeof envelope.now === 'number' ? { now: envelope.now } : {}),
      ...(typeof envelope.skewMs === 'number' ? { skewMs: envelope.skewMs } : {}),
    });
    return { ...result, epoch: entry.epoch, authorization: false };
  }

  return {
    ok: true,
    epoch: anchor.epoch,
    keyId: anchor.keyId,
    retiredKeyIds: [...anchor.retiredKeyIds],
    version: TRUST_EPOCH_VERSION,
    verify,
    verifyHistorical,
  };
}

// Public projection for `state.read:trust.public`. Never includes a private key,
// and never includes anything the agent could use to impersonate the Core.
export function publicTrustProjection({ root = SERVICE_STATE_ROOT } = {}) {
  const loaded = loadServiceTrustOrThrow(root);
  return {
    epoch: loaded.epoch,
    keyId: loaded.keyId,
    retiredKeyIds: [...loaded.retiredKeyIds],
    createdAt: loaded.createdAt,
  };
}
