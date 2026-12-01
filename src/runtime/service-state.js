'use strict';

// P1A-02: the service-mode Core's state model.
//
// The historical Core resolves its state from ~/.kavach (or KAVACH_HOME), which
// is correct for a same-UID product and wrong for a separate-principal one: a
// path an agent can influence cannot hold authority over that agent. Service
// mode therefore has exactly one state root, it is a constant, and nothing in
// the environment, the working directory or a request can move it.
//
// Three refusals define this module:
//   * a path that came from anywhere but the constant is not the service root;
//   * a store whose ownership or ancestry is wrong does not start;
//   * a missing trust record is an operator recovery, never a reason to mint one.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  SERVICE_STATE_ROOT,
  SERVICE_STATE_FILES,
  SERVICE_SQLITE_SIDECARS,
  SERVICE_UMASK,
  AGENT_UID,
  resolveServiceFile,
  validateServiceStore,
  validateAncestorChain,
  validateServicePrincipal,
  validateTrustedParent,
  startPreflight,
} from './service-principal.js';

export const SERVICE_TRUST_SCHEMA = 'kavach.service.trust/v1';
export const SERVICE_TRUST_VERSION = 1;
export const SERVICE_MODE = 'separate_principal';
export const SERVICE_ENV_OVERRIDE = 'KAVACH_SERVICE_STATE_ROOT';
const MAX_TRUST_BYTES = 64 * 1024;

// The one root. Kept as a function so callers cannot mutate a shared object and
// so a test must go through `testRoot` explicitly rather than by assignment.
export function resolveServiceState({ testRoot, allowTestRoot = false } = {}) {
  const refusedOverride = typeof process.env[SERVICE_ENV_OVERRIDE] === 'string'
    ? SERVICE_ENV_OVERRIDE
    : null;
  if (refusedOverride && testRoot === undefined) {
    throw new Error(`${SERVICE_ENV_OVERRIDE} is set; service mode does not accept a state root from the environment`);
  }
  if (testRoot !== undefined) {
    // Test injection is a different code path, not a different default. It is
    // gated twice: the caller must ask, and the process must already look like a
    // test. A production process cannot reach this by passing an option.
    if (allowTestRoot !== true) throw new Error('test service state root requires allowTestRoot');
    if (!isTestProcess()) throw new Error('test service state root is only available in a test process');
    if (typeof testRoot !== 'string' || !path.isAbsolute(testRoot)) {
      throw new Error('test service state root must be an absolute path');
    }
    return { root: path.resolve(testRoot), test: true, refusedOverride, fixed: false };
  }
  return { root: SERVICE_STATE_ROOT, test: false, refusedOverride, fixed: true };
}

// A test process is a process the test runner started. The argv shape is not
// part of this answer: an argv string is spoofable, and a security boundary must
// not rest on it. The real gate is `allowTestRoot` — no production caller
// passes it — and this check is only its second net.
function isTestProcess() {
  return process.env.KAVACH_TEST_ISOLATION === '1'
    || typeof process.env.NODE_TEST_CONTEXT !== 'undefined';
}

// The service writes with a umask that cannot be widened by an inherited
// environment. Called once at startup, before any file is created.
export function applyServiceUmask() {
  const previous = process.umask(SERVICE_UMASK);
  return { previous, applied: SERVICE_UMASK };
}

function readNoFollow(file, maxBytes) {
  const stat = fs.lstatSync(file);
  if (stat.isSymbolicLink() || !stat.isFile()) throw new Error(`${file} is not a regular file`);
  if (stat.size > maxBytes) throw new Error(`${file} is too large`);
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new Error(`${file} changed while opening`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

// A trust record is a small, closed document. Unknown fields are refused rather
// than ignored: a record an attacker can extend is a record whose meaning can
// change without the verifier changing.
export function validateServiceTrustDocument(document) {
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    return { ok: false, reason: 'trust record must be a JSON object' };
  }
  const allowed = [
    'schema', 'version', 'epoch', 'keyId', 'publicKey', 'retiredKeyIds', 'createdAt',
    'helpers', 'coreSigning', 'provisionedAt',
  ];
  const unknown = Object.keys(document).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) return { ok: false, reason: `unknown trust field: ${unknown.join(', ')}` };
  if (document.schema !== SERVICE_TRUST_SCHEMA) return { ok: false, reason: 'unknown trust schema' };
  if (document.version !== SERVICE_TRUST_VERSION) return { ok: false, reason: 'unknown trust version' };
  if (!Number.isInteger(document.epoch) || document.epoch < 1) return { ok: false, reason: 'trust epoch must be a positive integer' };
  if (typeof document.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(document.keyId)) {
    return { ok: false, reason: 'trust keyId must be 32 lowercase hex characters' };
  }
  if (typeof document.publicKey !== 'string' || document.publicKey.length === 0) {
    return { ok: false, reason: 'trust publicKey is required' };
  }
  if (!Array.isArray(document.retiredKeyIds)
    || document.retiredKeyIds.some((id) => typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id))) {
    return { ok: false, reason: 'retiredKeyIds must be an array of key ids' };
  }
  if (document.retiredKeyIds.includes(document.keyId)) {
    return { ok: false, reason: 'the current key cannot also be retired' };
  }
  if (typeof document.createdAt !== 'string' || Number.isNaN(Date.parse(document.createdAt))) {
    return { ok: false, reason: 'createdAt must be an ISO timestamp' };
  }
  let keyObject;
  try {
    keyObject = crypto.createPublicKey({
      key: Buffer.from(document.publicKey, 'base64'), format: 'der', type: 'spki',
    });
  } catch (err) {
    return { ok: false, reason: `trust publicKey is invalid: ${err.message}` };
  }
  if (keyObject.asymmetricKeyType !== 'ed25519') return { ok: false, reason: 'trust key must be ed25519' };
  const derived = crypto.createHash('sha256')
    .update(keyObject.export({ type: 'spki', format: 'der' }))
    .digest('hex').slice(0, 32);
  if (derived !== document.keyId) return { ok: false, reason: 'trust keyId does not match its public key' };

  // The historical Core reads `helpers` and `coreSigning` from the same
  // trust.json. Service mode therefore has to carry those fields, but their
  // shape is validated here so the service verifier cannot accept a record the
  // legacy verifier would reject (or vice versa).
  if (document.helpers !== undefined) {
    if (!document.helpers || typeof document.helpers !== 'object' || Array.isArray(document.helpers)) {
      return { ok: false, reason: 'helpers must be a map of absolute paths' };
    }
    for (const [helperPath, entry] of Object.entries(document.helpers)) {
      if (!path.isAbsolute(helperPath)) return { ok: false, reason: `helper path is not absolute: ${helperPath}` };
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return { ok: false, reason: `helper entry is not an object: ${helperPath}` };
      }
      if (typeof entry.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(entry.sha256)) {
        return { ok: false, reason: `helper entry has no valid sha256: ${helperPath}` };
      }
    }
  }
  if (document.coreSigning !== undefined) {
    const cs = document.coreSigning;
    if (!cs || typeof cs !== 'object' || Array.isArray(cs)) {
      return { ok: false, reason: 'coreSigning must be an object' };
    }
    if (cs.alg !== 'ed25519') return { ok: false, reason: 'coreSigning algorithm must be ed25519' };
    if (typeof cs.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(cs.keyId)) {
      return { ok: false, reason: 'coreSigning keyId is malformed' };
    }
    let signingKey;
    try {
      signingKey = crypto.createPublicKey({
        key: Buffer.from(String(cs.publicKey || ''), 'base64'), format: 'der', type: 'spki',
      });
    } catch (_) {
      return { ok: false, reason: 'coreSigning publicKey is invalid' };
    }
    if (signingKey.asymmetricKeyType !== 'ed25519') {
      return { ok: false, reason: 'coreSigning publicKey must be ed25519' };
    }
    const signingId = crypto.createHash('sha256')
      .update(signingKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 32);
    if (signingId !== cs.keyId) return { ok: false, reason: 'coreSigning keyId does not match its public key' };
    if (cs.keyId !== document.keyId) {
      return { ok: false, reason: 'coreSigning key must be the current trust key' };
    }
  }
  if (document.provisionedAt !== undefined
    && (typeof document.provisionedAt !== 'string' || Number.isNaN(Date.parse(document.provisionedAt)))) {
    return { ok: false, reason: 'provisionedAt must be an ISO timestamp' };
  }
  return {
    ok: true,
    value: {
      schema: document.schema,
      version: document.version,
      epoch: document.epoch,
      keyId: document.keyId,
      publicKey: document.publicKey,
      retiredKeyIds: [...document.retiredKeyIds],
      createdAt: document.createdAt,
      helpers: document.helpers ? JSON.parse(JSON.stringify(document.helpers)) : {},
      coreSigning: document.coreSigning ? { ...document.coreSigning } : null,
      provisionedAt: document.provisionedAt || null,
    },
  };
}

// Load and validate the record. Returns a reason instead of throwing so startup
// can fail closed with a precise state rather than a stack trace.
export function loadServiceTrust({ root = SERVICE_STATE_ROOT } = {}) {
  const file = path.join(root, SERVICE_STATE_FILES.trust.name);
  let raw;
  try {
    raw = readNoFollow(file, MAX_TRUST_BYTES);
  } catch (err) {
    if (err.code === 'ENOENT') return { ok: false, status: 'missing', file, reason: 'Core trust anchor is missing' };
    return { ok: false, status: 'unreadable', file, reason: err.message };
  }
  let document;
  try { document = JSON.parse(raw); } catch (_) {
    return { ok: false, status: 'invalid', file, reason: 'trust record is not valid JSON' };
  }
  const checked = validateServiceTrustDocument(document);
  if (!checked.ok) return { ok: false, status: 'invalid', file, reason: checked.reason };
  return { ok: true, status: 'configured', file, trust: checked.value };
}

// The state directory holds exactly the allowlisted files and nothing else. A
// stray copy (`events.db.bak`, `trust.json.old`, `core-response-signing-key.pem~`)
// is refused, because a file that is not in the matrix has no owner rule and no
// mode rule, and is therefore outside the contract.
export function validateStateDirectoryContents({ root, extra = [] } = {}) {
  const allowed = new Set([
    ...Object.values(SERVICE_STATE_FILES).map((entry) => entry.name),
    ...SERVICE_SQLITE_SIDECARS,
    ...extra,
  ]);
  const unexpected = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!allowed.has(entry.name)) unexpected.push(entry.name);
  }
  if (unexpected.length > 0) {
    return { ok: false, unexpected, reason: `unexpected entries in service state: ${unexpected.join(', ')}` };
  }
  return { ok: true, unexpected: [] };
}

// SQLite creates -wal and -shm beside the database. Checking only events.db
// leaves the newest committed rows in a file nobody validated.
export function validateSqliteSidecars({ root, ownerUid } = {}) {
  const database = path.join(root, SERVICE_STATE_FILES.evidence.name);
  const present = [];
  for (const name of SERVICE_SQLITE_SIDECARS) {
    const file = path.join(root, name);
    let stat;
    try {
      stat = fs.lstatSync(file);
    } catch (err) {
      if (err.code === 'ENOENT') continue;
      return { ok: false, reason: `sidecar could not be inspected: ${name}` };
    }
    if (stat.isSymbolicLink() || !stat.isFile()) return { ok: false, reason: `sidecar is not a regular file: ${name}` };
    if (stat.uid !== ownerUid) return { ok: false, reason: `sidecar ${name} is owned by uid ${stat.uid}, not ${ownerUid}` };
    if ((stat.mode & 0o077) !== 0) {
      return { ok: false, reason: `sidecar ${name} is readable or writable outside its owner (mode ${(stat.mode & 0o777).toString(8)})` };
    }
    present.push(name);
  }
  let dbExists = true;
  try { fs.lstatSync(database); } catch (_) { dbExists = false; }
  if (present.length > 0 && !dbExists) {
    return { ok: false, reason: 'a SQLite sidecar exists without its database' };
  }
  return { ok: true, present };
}

// Full startup validation. Every failure is a named, non-degradable state; none
// of them falls back to the historical same-UID layout.
export function validateServiceRuntime({
  uid, gid, root = SERVICE_STATE_ROOT, agentUid = AGENT_UID,
  files = [], allowMissing = [],
} = {}) {
  let principal;
  try {
    principal = validateServicePrincipal({ uid, gid, agentUid });
  } catch (err) {
    return { ok: false, state: 'recovery_required', reason: err.message };
  }
  if (root === SERVICE_STATE_ROOT) {
    try {
      validateTrustedParent({ parent: path.dirname(SERVICE_STATE_ROOT), ownerUid: 0 });
    } catch (err) {
      return { ok: false, state: 'recovery_required', reason: err.message };
    }
    try {
      validateAncestorChain(SERVICE_STATE_ROOT, { ownerUid: 0, agentUid });
    } catch (err) {
      return { ok: false, state: 'recovery_required', reason: err.message };
    }
  }
  const required = files.filter((name) => !allowMissing.includes(name));
  try {
    validateServiceStore({ root, ownerUid: principal.uid, files: required });
  } catch (err) {
    return { ok: false, state: 'recovery_required', reason: err.message };
  }
  const contents = validateStateDirectoryContents({ root });
  if (!contents.ok) return { ok: false, state: 'recovery_required', reason: contents.reason };
  const sidecars = validateSqliteSidecars({ root, ownerUid: principal.uid });
  if (!sidecars.ok) return { ok: false, state: 'recovery_required', reason: sidecars.reason };

  const trust = loadServiceTrust({ root });
  const preflight = startPreflight({
    trustPresent: trust.status === 'configured',
    keyPresent: fs.existsSync(path.join(root, SERVICE_STATE_FILES.signingKey.name)),
  });
  if (!preflight.start) {
    return { ok: false, state: preflight.state, reason: preflight.reason || trust.reason || null };
  }
  if (!trust.ok) return { ok: false, state: 'recovery_required', reason: trust.reason };

  return {
    ok: true,
    state: preflight.state,
    mode: SERVICE_MODE,
    principal,
    root,
    trust: trust.trust,
    sidecars: sidecars.present,
  };
}

// The resolution the rest of the service uses. It exists so no caller ever
// builds a service path by hand from an option, an env var or a cwd.
export function serviceFile(key, options = {}) {
  const { root } = resolveServiceState(options);
  if (root === SERVICE_STATE_ROOT) return resolveServiceFile(key);
  const entry = SERVICE_STATE_FILES[key];
  if (!entry) throw new Error(`unknown service state file: ${String(key)}`);
  return path.join(root, entry.name);
}

// P1A-07: fresh state and historical state are different products. A service
// Core starts only on a fresh service store or on a store this module already
// understands. A legacy `~/.kavach` tree is not migrated by starting the Core:
// there is no path here that copies it into the protected store, and no path
// that treats it as trusted. Migration is a separate, offline, reviewable step.
export const STATE_GENERATIONS = Object.freeze([
  'fresh_state', 'existing_service_state', 'partial_state', 'historical_migration_required',
]);

export function classifyStateGeneration({ root = SERVICE_STATE_ROOT, historicalStateRoot = null } = {}) {
  if (historicalStateRoot !== null) {
    let entries = [];
    try { entries = fs.readdirSync(historicalStateRoot); } catch (err) {
      if (!err || err.code !== 'ENOENT') throw new Error(`historical state is unreadable: ${err.message}`);
    }
    if (entries.length > 0) {
      return {
        generation: 'historical_migration_required',
        startable: false,
        reason: 'a historical state tree exists; migrating it into the service store is not part of service start',
      };
    }
  }
  let entries = [];
  try {
    entries = fs.readdirSync(root);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw new Error(`service state root is unreadable: ${err.message}`);
  }
  if (entries.length === 0) {
    return { generation: 'fresh_state', startable: false, reason: 'service state has not been provisioned' };
  }
  const trustFile = path.join(root, SERVICE_STATE_FILES.trust.name);
  if (!fs.existsSync(trustFile)) {
    return { generation: 'partial_state', startable: false, reason: 'service state exists without a trust record' };
  }
  return { generation: 'existing_service_state', startable: true, reason: null };
}
