'use strict';

// Integrity for the native helpers (peer identity and the openat walker).
//
// The Core trusts these binaries to tell it which process is on a socket and to
// read a file without a swap. Trusting a path is not enough: a path can be
// replaced between the check and the exec, and a world-writable file is not
// evidence of anything. So:
//
//   1. resolve the canonical path and reject a file anyone can modify;
//   2. hash the exact bytes that will be executed;
//   3. compare against a digest recorded in the one trust.json;
//   4. copy those bytes into a private directory and re-hash the copy;
//   5. execute the copy.
//
// trust.json is the only pin authority. A missing, unreadable, corrupt or
// schema-invalid record is a refusal, never an invitation to record whatever is
// on disk now. Provisioning is an explicit operator command; start-up only
// verifies. A legacy helper-pin.json is read once at provision time and never
// deleted by this module.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { guardKavachPath, guardKavachDir, productionKavachHome } from '../core/kavach-home.js';
import {
  RESPONSE_SIGNING_FILE,
  createResponseSigningKey,
  loadResponseSigner,
  parseTrustedPublicKey,
  replaceResponseSigningKey,
} from '../ipc/core-signing.js';

const DEFAULT_HELPER = fileURLToPath(new URL('./kavach-peercred', import.meta.url));
const DEFAULT_OPENAT = fileURLToPath(new URL('./kavach-openat', import.meta.url));
const TRUST_VERSION = 1;

export function helperPath(explicit) {
  return explicit || process.env.KAVACH_HELPER_PATH || DEFAULT_HELPER;
}

// One authority, in the fixed KAVACH state directory. The database path cannot
// move it: only an explicit dependency (a test, or the server passing the
// canonical path) selects another file. There is no trust-path environment
// override.
export function pinPath(explicit) {
  if (explicit) return explicit;
  return path.join(productionKavachHome(), 'trust.json');
}

function runDir(explicit) {
  return explicit || process.env.KAVACH_RUN_DIR || path.join(os.homedir(), '.kavach', 'run');
}

function digest(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

// The pre-Stage-1 single-record file. Only provisioning reads it, to carry an
// existing peer-identity pin forward without silently trusting a stale digest.
function readLegacyPin(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return { state: 'missing' };
    return { state: 'invalid', reason: `legacy pin file is unreadable: ${err && err.message}` };
  }
  let record;
  try {
    record = JSON.parse(text);
  } catch (err) {
    return { state: 'invalid', reason: `legacy pin file is not valid JSON: ${err && err.message}` };
  }
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { state: 'invalid', reason: 'legacy pin file is not an object' };
  }
  if (typeof record.path !== 'string' || typeof record.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.sha256)) {
    return { state: 'invalid', reason: 'legacy pin file has no usable path/sha256' };
  }
  return { state: 'ok', record };
}

// Three distinguishable outcomes. "missing" and "invalid" both refuse, but they
// are reported differently because one is a setup step and the other is damage.
function readTrust(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return { state: 'missing' };
    return { state: 'invalid', reason: `trust file is unreadable: ${err && err.message}` };
  }
  let record;
  try {
    record = JSON.parse(text);
  } catch (err) {
    return { state: 'invalid', reason: `trust file is not valid JSON: ${err && err.message}` };
  }
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { state: 'invalid', reason: 'trust file is not an object' };
  }
  if (record.version !== TRUST_VERSION) {
    return { state: 'invalid', reason: `unsupported trust version ${record.version}` };
  }
  if (!record.helpers || typeof record.helpers !== 'object' || Array.isArray(record.helpers)) {
    return { state: 'invalid', reason: 'trust file has no helpers map' };
  }
  for (const [key, entry] of Object.entries(record.helpers)) {
    if (!key || !entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { state: 'invalid', reason: `trust entry for ${key || '<empty>'} is not an object` };
    }
    if (typeof entry.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(entry.sha256)) {
      return { state: 'invalid', reason: `trust entry for ${key} has no usable sha256` };
    }
  }
  if (record.coreSigning !== undefined) {
    const cs = record.coreSigning;
    if (!cs || typeof cs !== 'object' || Array.isArray(cs)) {
      return { state: 'invalid', reason: 'trust coreSigning entry is not an object' };
    }
    if (cs.alg !== 'ed25519') return { state: 'invalid', reason: 'trust coreSigning algorithm is not ed25519' };
    if (typeof cs.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(cs.keyId)) {
      return { state: 'invalid', reason: 'trust coreSigning keyId is malformed' };
    }
    let parsed;
    try {
      parsed = parseTrustedPublicKey(cs.publicKey);
    } catch (err) {
      return { state: 'invalid', reason: `trust coreSigning public key is invalid: ${err.message}` };
    }
    if (parsed.keyId !== cs.keyId) {
      return { state: 'invalid', reason: 'trust coreSigning public key does not match its keyId' };
    }
  }
  return { state: 'ok', trust: record };
}

// Everything that can be learned without executing anything. The digest here is
// informational: the load-bearing check happens on the bytes that get copied.
export function inspectHelper(file) {
  const canonicalPath = fs.realpathSync(file);
  const stat = fs.lstatSync(canonicalPath);
  const dir = path.dirname(canonicalPath);
  const dirStat = fs.statSync(dir);
  return {
    canonicalPath,
    isFile: stat.isFile(),
    mode: stat.mode & 0o777,
    uid: stat.uid,
    dirMode: dirStat.mode & 0o777,
    dirUid: dirStat.uid,
    size: stat.size,
  };
}

function writeTrust(file, trust) {
  guardKavachPath(file, 'helper trust record');
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(file)}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
  let fd;
  try {
    fd = fs.openSync(tmp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY
      | (fs.constants.O_NOFOLLOW || 0), 0o600);
    fs.writeFileSync(fd, JSON.stringify(trust, null, 2) + '\n', 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, file);
    const dirFd = fs.openSync(dir, fs.constants.O_RDONLY);
    try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) {} }
    try { fs.unlinkSync(tmp); } catch (_) { /* renamed or already gone */ }
  }
}

// The signing identity is part of the same operator-provisioned record. The
// private key is never created by Core start-up; only this explicit path may
// create or replace it.
function ensureCoreSigning(store, trust, { rotate = false } = {}) {
  const dir = path.dirname(store);
  const keyPath = path.join(dir, RESPONSE_SIGNING_FILE);
  const bound = trust.coreSigning;
  let signer;
  if (rotate) {
    signer = replaceResponseSigningKey(dir);
  } else if (bound) {
    signer = loadResponseSigner(dir, { keyId: bound.keyId, publicKey: bound.publicKey });
    return bound;
  } else if (fs.existsSync(keyPath)) {
    // Stage 2A created the key without a trust binding. Adoption is explicit
    // here because only the operator runs provisioning.
    signer = loadResponseSigner(dir);
  } else {
    try {
      signer = createResponseSigningKey(dir);
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      signer = loadResponseSigner(dir);
    }
  }
  return {
    alg: 'ed25519',
    keyId: signer.keyId,
    publicKey: signer.publicKey,
    provisionedAt: new Date().toISOString(),
  };
}

// The only writer of trust state. It refuses to pin a helper that would not pass
// the same checks verification applies, so provisioning cannot be used to
// launder a world-writable or foreign-owned binary into trust.
export function provisionHelperPin({ helper, helpers, pin } = {}) {
  const store = pinPath(pin);
  const existing = readTrust(store);
  if (existing.state === 'invalid') {
    throw new Error(`refusing to overwrite an invalid trust record (${store}): ${existing.reason}`);
  }

  const targets = helper
    ? [helperPath(helper)]
    : (Array.isArray(helpers) && helpers.length
      ? helpers.map(helperPath)
      : [DEFAULT_HELPER, DEFAULT_OPENAT].filter((file) => fs.existsSync(file)));
  if (targets.length === 0) {
    throw new Error('refusing to pin: no native helper found (build them with "npm run build:native")');
  }

  const trust = existing.state === 'ok'
    ? existing.trust
    : { version: TRUST_VERSION, helpers: {} };

  if (existing.state === 'missing') {
    const legacy = path.join(path.dirname(store), 'helper-pin.json');
    if (legacy !== store) {
      const old = readLegacyPin(legacy);
      if (old.state === 'ok') {
        try {
          const info = inspectHelper(old.record.path);
          if (digest(fs.readFileSync(info.canonicalPath)) === old.record.sha256) {
            trust.helpers[old.record.path] = {
              sha256: old.record.sha256,
              provisionedAt: new Date().toISOString(),
              importedFrom: legacy,
            };
          }
        } catch (_) { /* a stale legacy pin is not trust */ }
      }
    }
  }

  const entries = [];
  for (const target of targets) {
    const info = inspectHelper(target);
    const verdict = trustChecks(info, target);
    if (!verdict.ok) throw new Error(`refusing to pin helper: ${verdict.reason}`);
    const sha256 = digest(fs.readFileSync(info.canonicalPath));
    trust.helpers[info.canonicalPath] = { sha256, provisionedAt: new Date().toISOString() };
    entries.push({ path: info.canonicalPath, sha256 });
  }
  trust.coreSigning = ensureCoreSigning(store, trust);
  trust.provisionedAt = new Date().toISOString();
  writeTrust(store, trust);
  return {
    ...entries[0],
    pinPath: store,
    helpers: entries.map((entry) => entry.path),
    coreSigning: trust.coreSigning,
  };
}

// Everything that can be decided without comparing digests. Shared by the
// provision and verify paths so they cannot drift apart.
function trustChecks(info, file) {
  if (!info.isFile) return { ok: false, reason: `helper is not a regular file: ${info.canonicalPath}` };
  if ((info.mode & 0o100) === 0) return { ok: false, reason: `helper is not executable: ${info.canonicalPath}` };
  if ((info.mode & 0o022) !== 0) {
    return { ok: false, reason: `helper is group/world writable (mode ${info.mode.toString(8)}): ${info.canonicalPath}` };
  }
  if ((info.dirMode & 0o022) !== 0) {
    return { ok: false, reason: `helper directory is group/world writable (mode ${info.dirMode.toString(8)})` };
  }
  const ownUid = typeof process.getuid === 'function' ? process.getuid() : info.uid;
  if (info.uid !== ownUid && info.uid !== 0) {
    return { ok: false, reason: `helper is owned by uid ${info.uid}, not ${ownUid} or root` };
  }
  if (typeof file === 'string' && file.length === 0) return { ok: false, reason: 'helper path is empty' };
  return { ok: true };
}

// Returns {ok:true, ...} or {ok:false, reason}. Never throws for a bad helper:
// the caller decides what a failure means.
// Read-only by construction: it compares against recorded trust or refuses. It
// never creates, repairs or upgrades the trust record.
export function verifyHelper({ helper, pin, run } = {}) {
  const file = helperPath(helper);
  let info;
  try {
    info = inspectHelper(file);
  } catch (err) {
    return { ok: false, reason: `helper unavailable at ${file}: ${err.message}` };
  }

  const trusted = trustChecks(info, file);
  if (!trusted.ok) return trusted;

  const store = pinPath(pin);
  const state = readTrust(store);
  if (state.state === 'missing') {
    return { ok: false, reason: `no helper pin (trust.json) at ${store}: provision it before this Core is trusted (kavach provision-helper-pin)` };
  }
  if (state.state === 'invalid') {
    return { ok: false, reason: `helper pin is invalid: ${state.reason}` };
  }

  const bytes = fs.readFileSync(info.canonicalPath);
  const sha256 = digest(bytes);
  const pinned = Object.keys(state.trust.helpers);
  const record = state.trust.helpers[info.canonicalPath];

  if (!record) {
    // One pinned path with the same basename is a move of that helper; anything
    // else (including a different helper that was simply never pinned) is just
    // "not pinned". Both refuse.
    const moved = pinned.length === 1
      && path.basename(pinned[0]) === path.basename(info.canonicalPath);
    const reason = moved
      ? `helper path changed since it was pinned (${pinned[0]} -> ${info.canonicalPath})`
      : `helper is not pinned in ${store} (pinned: ${pinned.join(', ') || 'none'})`;
    return { ok: false, reason };
  }
  if (record.sha256 !== sha256) {
    return { ok: false, reason: `helper digest does not match the pinned digest (${sha256} != ${record.sha256})` };
  }

  return {
    ok: true,
    canonicalPath: info.canonicalPath,
    sha256,
    bytes,
    pinned: true,
    pinPath: store,
  };
}

// Explicit operator rotation/recovery. The old public key stops verifying as
// soon as trust is replaced; a running client fails closed and must be
// relaunched with the new KAVACH_CORE_PUBLIC_KEY.
export function rotateCoreSigningKey({ pin, confirm = false } = {}) {
  if (confirm !== true) {
    throw new Error('refusing to rotate the Core signing key without explicit confirmation (pass --yes)');
  }
  const store = pinPath(pin);
  const existing = readTrust(store);
  if (existing.state !== 'ok') {
    throw new Error(`cannot rotate Core signing key: ${existing.reason || 'trust record is missing'}; run "kavach provision-helper-pin" first`);
  }
  const trust = existing.trust;
  trust.coreSigning = ensureCoreSigning(store, trust, { rotate: true });
  trust.provisionedAt = new Date().toISOString();
  writeTrust(store, trust);
  return { ...trust.coreSigning, pinPath: store };
}

// The identity Core startup must load. No implicit creation or adoption here:
// provisioning is the only writer.
export function trustedCoreSigning(pin) {
  const store = pinPath(pin);
  const state = readTrust(store);
  if (state.state === 'missing') {
    throw new Error(`no Core trust record at ${store}; run \"kavach provision-helper-pin\"`);
  }
  if (state.state === 'invalid') {
    throw new Error(`Core trust record is invalid (${store}): ${state.reason}`);
  }
  if (!state.trust.coreSigning) {
    throw new Error(`Core trust record at ${store} has no response signing identity; run \"kavach provision-helper-pin\"`);
  }
  return { ...state.trust.coreSigning, pinPath: store };
}

// What the trust record says, without deciding anything. Used by the Core at
// start-up to tell "never provisioned" (refuse, operator action needed) apart
// from "damaged" (refuse as well, but the reason differs).
export function pinStatus({ helper, pin } = {}) {
  const file = pinPath(pin);
  const state = readTrust(file);
  if (state.state !== 'ok') return { ...state, pinPath: file, pinned: false };
  const wanted = helper ? (() => {
    try { return fs.realpathSync(helper); } catch (_) { return helper; }
  })() : null;
  return {
    state: 'ok',
    pinPath: file,
    pinned: wanted ? Boolean(state.trust.helpers[wanted]) : Object.keys(state.trust.helpers).length > 0,
  };
}

// Verified bytes, copied somewhere private and executed from there.
export function admitHelper({ helper, pin, run } = {}) {
  const verdict = verifyHelper({ helper, pin, run });
  if (!verdict.ok) throw new Error(`helper integrity check failed: ${verdict.reason}`);

  const dir = runDir(run);
  guardKavachDir(dir, 'helper run directory');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);

  const slot = fs.mkdtempSync(path.join(dir, 'helper-'));
  // The copy keeps the helper's own name: peer identity and the openat walker
  // are different programs and must be distinguishable by path.
  const execPath = path.join(slot, path.basename(verdict.canonicalPath));
  fs.writeFileSync(execPath, verdict.bytes, { mode: 0o500 });
  fs.chmodSync(execPath, 0o500);

  // Re-read what landed on disk: the thing that will be executed is verified,
  // not the source path it came from.
  const copied = fs.readFileSync(execPath);
  const copiedSha = digest(copied);
  if (copiedSha !== verdict.sha256) {
    throw new Error('helper copy does not match verified bytes');
  }

  return {
    ok: true,
    execPath,
    sha256: copiedSha,
    canonicalPath: verdict.canonicalPath,
    pinPath: verdict.pinPath,
    pinned: verdict.pinned,
  };
}

export { DEFAULT_HELPER, DEFAULT_OPENAT };
