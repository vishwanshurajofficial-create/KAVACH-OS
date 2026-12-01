'use strict';

// Stage 2G: the proposed separate-principal layout and its preflight rules.
//
// This module is data and pure checks. It does not create a user, directory,
// LaunchDaemon, socket or account. The fixed paths are the design target; a
// privileged installer would create them only after explicit approval.
//
// The important invariant is ownership, not mode. A 0700 directory owned by the
// agent is still the agent's. Every check below therefore compares the owner and
// refuses a symlink in any component below the state root.

import fs from 'node:fs';
import path from 'node:path';

export const SERVICE_ACCOUNT = '_kavach';
export const SERVICE_ROOT = '/Library/Application Support/KAVACH';
export const SERVICE_STATE_ROOT = `${SERVICE_ROOT}/state`;
export const SERVICE_SOCKET_DIR = `${SERVICE_ROOT}/sock`;
export const SERVICE_APP_ROOT = `${SERVICE_ROOT}/app`;
export const SERVICE_STAGE_ROOT = `${SERVICE_ROOT}/stage`;
export const SERVICE_RUN_DIR = `${SERVICE_ROOT}/run`;
export const SERVICE_WORKSPACE_ROOT = `${SERVICE_ROOT}/workspace`;
export const SERVICE_LOG_DIR = `${SERVICE_ROOT}/logs`;
export const SERVICE_TEMP_DIR = `${SERVICE_ROOT}/tmp`;
export const SERVICE_EXPORT_DIR = `${SERVICE_ROOT}/export`;
export const SERVICE_SOCKET = path.join(SERVICE_SOCKET_DIR, 'core.sock');
// The socket is reachable by the agent uid, so a 0600 node would make the
// managed channel impossible. Access control is the kernel peer identity plus
// the admission protocol, not the file mode. The *directory* is 0711: it can be
// traversed, not listed.
export const SERVICE_SOCKET_MODE = 0o666;

export const SERVICE_STATE_FILES = Object.freeze({
  signingKey: { name: 'core-response-signing-key.pem', mode: 0o600 },
  trust: { name: 'trust.json', mode: 0o600 },
  policy: { name: 'policy.json', mode: 0o600 },
  evidence: { name: 'events.db', mode: 0o600 },
  sessions: { name: 'sessions.json', mode: 0o600 },
  retiredKeys: { name: 'retired-keys.json', mode: 0o600 },
  // Legacy same-UID clients still present a PSK. Managed clients use the
  // response-signing key; service mode keeps the legacy key in protected state
  // rather than in the agent's home.
  psk: { name: 'ipc-psk', mode: 0o600 },
});

// Read and write are principals, not modes. `broker` means "only through an
// authenticated Core operation"; `none` means no agent-facing interface exists.
export const RESOURCE_MATRIX = Object.freeze([
  {
    resource: 'app', path: SERVICE_APP_ROOT, owner: 'root:wheel', mode: '0755',
    read: ['I2', 'I1'], write: ['root only'], broker: 'none',
    boundary: 'root-owned code; not writable by I2 or I1',
    coreFailure: 'service cannot start; no fallback', evidence: 'owner/mode check, signed release manifest',
  },
  {
    resource: 'state', path: SERVICE_STATE_ROOT, owner: 'I2:_kavach', mode: '0700',
    read: ['I2'], write: ['I2'], broker: 'none',
    boundary: 'owner uid is not 501; parent is root:wheel',
    coreFailure: 'all protected operations unavailable', evidence: 'owner/mode check plus cross-uid experiment (NOT RUN)',
  },
  {
    resource: 'signing key', path: path.join(SERVICE_STATE_ROOT, 'core-response-signing-key.pem'), owner: 'I2', mode: '0600',
    read: ['I2'], write: ['I2'], broker: 'none (never agent-readable)',
    boundary: 'private key bytes exist only under I2-owned state',
    coreFailure: 'no new signed responses; clients fail closed', evidence: 'A3 cross-uid read denial (NOT RUN)',
  },
  {
    resource: 'trust metadata', path: path.join(SERVICE_STATE_ROOT, 'trust.json'), owner: 'I2', mode: '0600',
    read: ['I2'], write: ['I2'], broker: 'state.read:trust.public (sanitized projection only)',
    boundary: 'epoch and pins cannot be rewritten by I1', coreFailure: 'Core refuses start',
    evidence: 'A3 cross-uid write denial (NOT RUN)',
  },
  {
    resource: 'policy', path: path.join(SERVICE_STATE_ROOT, 'policy.json'), owner: 'I2', mode: '0600',
    read: ['I2'], write: ['I2'], broker: 'policy.query:policy.public (no write)',
    boundary: 'agent cannot install policy', coreFailure: 'deny-only, never legacy policy',
    evidence: 'A2/A3 write denial plus policy digest (NOT RUN)',
  },
  {
    resource: 'evidence database', path: path.join(SERVICE_STATE_ROOT, 'events.db'), owner: 'I2', mode: '0600',
    read: ['I2'], write: ['I2'], broker: 'state.read:evidence.summary; state.append:evidence.audit; state.verify:evidence.chain',
    boundary: 'raw database not exposed; no arbitrary query', coreFailure: 'evidence reads and appends denied',
    evidence: 'A3 read/write denial plus keyed chain (NOT RUN)',
  },
  {
    resource: 'session registry', path: path.join(SERVICE_STATE_ROOT, 'sessions.json'), owner: 'I2', mode: '0600',
    read: ['I2'], write: ['I2'], broker: 'session status only (not raw file)',
    boundary: 'agent cannot mint or inspect another session', coreFailure: 'no admissions until restart',
    evidence: 'mock broker tests; real cross-uid test NOT RUN',
  },
  {
    resource: 'socket directory', path: SERVICE_SOCKET_DIR, owner: 'I2:_kavach', mode: '0711',
    read: ['I1', 'I2'], write: ['I2'], broker: 'peer identity decides admission',
    boundary: 'traversal allowed; connect allowed; unlink denied to I1',
    coreFailure: 'connection refused; no unsigned fallback', evidence: 'peercred test plus cross-uid test (NOT RUN)',
  },
  {
    resource: 'socket node', path: SERVICE_SOCKET, owner: 'I2:_kavach', mode: '0666',
    read: ['I1', 'I2'], write: ['I2'], broker: 'none (permissions grant connect, peer identity grants admission)',
    boundary: 'the agent can connect but cannot replace or unlink the node',
    coreFailure: 'managed channel unavailable', evidence: 'socket ownership test plus cross-uid connect test (NOT RUN)',
  },
  {
    resource: 'stage', path: SERVICE_STAGE_ROOT, owner: 'I2', mode: '0700 plus ACL user:501:r-x',
    read: ['I1 via ACL', 'I2'], write: ['I2'], broker: 'none',
    boundary: 'agent does not own the executable bytes it runs', coreFailure: 'running agent keeps read access; next launch refuses',
    evidence: 'stage ownership experiment (NOT RUN)',
  },
  {
    resource: 'logs', path: SERVICE_LOG_DIR, owner: 'I2', mode: '0700',
    read: ['I2'], write: ['I2'], broker: 'none (agent cannot read Core logs)',
    boundary: 'log path is not an agent-writable directory', coreFailure: 'launchd cannot capture output; install fails closed',
    evidence: 'owner/mode test; cross-uid read denial NOT RUN',
  },
  {
    resource: 'temporary files', path: SERVICE_TEMP_DIR, owner: 'I2', mode: '0700',
    read: ['I2'], write: ['I2'], broker: 'none',
    boundary: 'TMPDIR for the Core is outside both the agent home and the state file set',
    coreFailure: 'startup refuses an unowned TMPDIR', evidence: 'owner/mode test; cross-uid write denial NOT RUN',
  },
  {
    resource: 'export staging', path: SERVICE_EXPORT_DIR, owner: 'I2', mode: '0700',
    read: ['I2'], write: ['I2'], broker: 'operator-initiated export only',
    boundary: 'export bytes are produced by the service, not assembled by the agent',
    coreFailure: 'uninstall cannot verify an export; deletion stays blocked', evidence: 'export verification test; real export NOT RUN',
  },
  {
    resource: 'helper run directory', path: SERVICE_RUN_DIR, owner: 'I2', mode: '0700',
    read: ['I2'], write: ['I2'], broker: 'none',
    boundary: 'verified helper copies land here, not in the agent home',
    coreFailure: 'peer identity unavailable; Core refuses managed connections', evidence: 'mock helper admission tests; real helper copy NOT RUN',
  },
]);

// ---------------------------------------------------------------------------
// P1A-01: canonical identity, allocation and the complete ownership contract.
//
// The Stage 2G prototype hard-coded nothing but also resolved nothing: it left
// `_kavach` vs `_kavachcore` vs "uid 310" open. This section closes that.
// One account, one group, one uid, allocated at install time from the macOS
// role range and recorded in the install manifest. No source file may assume a
// particular number, because the machine where that number is taken is exactly
// the machine where the assumption breaks.
// ---------------------------------------------------------------------------

export const AGENT_UID = 501;
export const ROLE_UID_MIN = 300;
export const ROLE_UID_MAX = 499;
export const SERVICE_UMASK = 0o077;
// SQLite writes these beside events.db. A validator that checks only events.db
// leaves the newest rows in a 0644 sidecar.
export const SERVICE_SQLITE_SIDECARS = Object.freeze(['events.db-wal', 'events.db-shm']);
export const SERVICE_SPAWNER = path.join(SERVICE_APP_ROOT, 'spawner');

// The role-account shape macOS expects. `_kavachcore` and uid 310 are
// superseded: neither appears in any source file or proof artifact that the
// installer reads, and a fixed uid collides silently on a machine where it is
// already in use.
export const SERVICE_ACCOUNT_SPEC = Object.freeze({
  name: SERVICE_ACCOUNT,
  group: SERVICE_ACCOUNT,
  shell: '/usr/bin/false',
  home: '/var/empty',
  isHidden: true,
  noLogin: true,
  createHome: false,
  gidEqualsUid: true,
});

// Lowest free uid in the role range, skipping root and the interactive uid.
export function allocateServiceUid({ takenUids = [], min = ROLE_UID_MIN, max = ROLE_UID_MAX } = {}) {
  const taken = new Set(takenUids.filter((uid) => Number.isInteger(uid)));
  for (let uid = min; uid <= max; uid += 1) {
    if (uid === 0 || uid === AGENT_UID) continue;
    if (!taken.has(uid)) return { uid, gid: uid, source: 'allocated' };
  }
  throw new Error(`no free role uid in ${min}-${max}`);
}

// `existing` is a snapshot the installer took (dscl output), never a live
// privileged query made by this module.
export function detectIdentityCollision({ name = SERVICE_ACCOUNT, uid, existing = [] } = {}) {
  if (!Array.isArray(existing)) throw new Error('existing identities must be an array');
  const byName = existing.filter((entry) => entry && entry.name === name);
  if (byName.length > 0) {
    return { collision: true, reason: `identity name already exists: ${name}`, entries: byName };
  }
  if (Number.isInteger(uid)) {
    const byUid = existing.filter((entry) => entry && entry.uid === uid);
    if (byUid.length > 0) {
      return { collision: true, reason: `uid ${uid} is already in use`, entries: byUid };
    }
  }
  return { collision: false, reason: null, entries: [] };
}

// The service principal is a *role*, so root and the interactive user are both
// disqualifying, and a mismatched gid means the group was not created with it.
export function validateServicePrincipal({ uid, gid, agentUid = AGENT_UID } = {}) {
  if (!Number.isInteger(uid) || !Number.isInteger(gid)) throw new Error('service uid and gid must be integers');
  if (uid === 0) throw new Error('the service principal must not be root');
  if (uid === agentUid) throw new Error(`the service principal must not be the agent uid ${agentUid}`);
  if (gid !== uid) throw new Error(`service gid ${gid} must equal its uid ${uid} (dedicated group)`);
  if (uid < ROLE_UID_MIN || uid > ROLE_UID_MAX) {
    throw new Error(`service uid ${uid} is outside the role range ${ROLE_UID_MIN}-${ROLE_UID_MAX}`);
  }
  return { uid, gid };
}

// Ownership is only as strong as the weakest ancestor. A 0700 file under a
// 0777 directory is a 0777 file. Every component from / down to the parent is
// checked, and an ancestor owned by the agent is a hard stop even if its mode
// looks tight.
export function validateAncestorChain(target, {
  ownerUid = 0,
  agentUid = AGENT_UID,
  statOf = (p) => fs.lstatSync(p),
  realpathOf = (p) => fs.realpathSync(p),
} = {}) {
  if (typeof target !== 'string' || !path.isAbsolute(target)) {
    throw new Error('a protected path must be absolute');
  }
  const canonical = path.resolve(target);
  const parts = [];
  let current = path.dirname(canonical);
  for (;;) {
    parts.push(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  parts.reverse();
  for (const dir of parts) {
    const stat = statOf(dir);
    if (stat.isSymbolicLink()) throw new Error(`ancestor is a symlink: ${dir}`);
    if (!stat.isDirectory()) throw new Error(`ancestor is not a directory: ${dir}`);
    if (stat.uid === agentUid) throw new Error(`ancestor is owned by the agent uid ${agentUid}: ${dir}`);
    if (stat.uid !== ownerUid) throw new Error(`ancestor is owned by uid ${stat.uid}, not ${ownerUid}: ${dir}`);
    if ((stat.mode & 0o022) !== 0) {
      throw new Error(`ancestor is group/world writable (mode ${(stat.mode & 0o777).toString(8)}): ${dir}`);
    }
  }
  if (realpathOf(canonical) !== canonical) {
    throw new Error(`protected path resolves through a symlink: ${canonical}`);
  }
  return { path: canonical, chain: parts };
}

// Complete resource set for the separate-principal Core. Supersedes the
// Stage 2G matrix above by covering the resources it left implicit: the SQLite
// sidecars, logs, temporary files, exports, native helpers, the spawner and the
// socket node itself (the 2G matrix listed only the directory).
export const OWNERSHIP_MATRIX = Object.freeze([
  { resource: 'application', path: SERVICE_APP_ROOT, owner: 'root:wheel', mode: '0755', acl: null,
    read: ['I2', 'I1'], write: ['root'], boundary: 'code the agent runs but cannot replace' },
  { resource: 'core executable', path: path.join(SERVICE_APP_ROOT, 'src', 'service-server.js'), owner: 'root:wheel', mode: '0444', acl: null,
    read: ['I2', 'I1'], write: ['root'], boundary: 'read-only for every non-root principal' },
  { resource: 'spawner executable', path: SERVICE_SPAWNER, owner: 'root:wheel', mode: '0555', acl: null,
    read: ['root', 'I2', 'I1'], write: ['root'], boundary: 'world-readable and world-executable by design; root-owned and not writable by any non-root principal' },
  { resource: 'native helpers', path: path.join(SERVICE_APP_ROOT, 'src', 'native'), owner: 'root:wheel', mode: '0555', acl: null,
    read: ['I2', 'I1'], write: ['root'], boundary: 'pinned by hash in the install manifest' },
  { resource: 'state', path: SERVICE_STATE_ROOT, owner: 'I2', mode: '0700', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'no agent-facing path at all' },
  { resource: 'private key', path: path.join(SERVICE_STATE_ROOT, 'core-response-signing-key.pem'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'never agent-readable, never exported' },
  { resource: 'trust metadata', path: path.join(SERVICE_STATE_ROOT, 'trust.json'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'broker exposes a sanitized projection only' },
  { resource: 'retired key archive', path: path.join(SERVICE_STATE_ROOT, 'retired-keys.json'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'public keys only; no private material' },
  { resource: 'policy', path: path.join(SERVICE_STATE_ROOT, 'policy.json'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'no policy.write operation exists' },
  { resource: 'evidence database', path: path.join(SERVICE_STATE_ROOT, 'events.db'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'raw handle never leaves the Core' },
  { resource: 'evidence wal', path: path.join(SERVICE_STATE_ROOT, 'events.db-wal'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'newest rows live here; same owner as the database' },
  { resource: 'evidence shm', path: path.join(SERVICE_STATE_ROOT, 'events.db-shm'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'same owner as the database' },
  { resource: 'session registry', path: path.join(SERVICE_STATE_ROOT, 'sessions.json'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'status projection only; raw file never served' },
  { resource: 'socket directory', path: SERVICE_SOCKET_DIR, owner: 'I2', mode: '0711', acl: null,
    read: ['I1', 'I2'], write: ['I2'], boundary: 'traverse and connect only; no unlink for I1' },
  { resource: 'socket node', path: SERVICE_SOCKET, owner: 'I2', mode: '0666', acl: null,
    read: ['I1', 'I2'], write: ['I2'], boundary: 'mode grants connect only; peer credential plus admission decides access' },
  { resource: 'spawner socket', path: '/Library/Application Support/KAVACH/priv/spawner.sock', owner: 'root:_kavach', mode: '0660 in 0710 dir', acl: null,
    read: ['root', 'I2'], write: ['root'], boundary: 'Core connects to the spawner here; the agent uid fails the directory and the node; peercred requires the service uid' },
  { resource: 'legacy PSK', path: path.join(SERVICE_STATE_ROOT, 'ipc-psk'), owner: 'I2', mode: '0600', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'never in the agent home; managed clients do not need it' },
  { resource: 'stage', path: SERVICE_STAGE_ROOT, owner: 'I2', mode: '0700', acl: 'user:501:r-x',
    read: ['I1 via ACL', 'I2'], write: ['I2'], boundary: 'agent does not own the bytes it executes' },
  { resource: 'helper run directory', path: SERVICE_RUN_DIR, owner: 'I2', mode: '0700', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'verified helper copies are outside the agent home' },
  { resource: 'workspace', path: SERVICE_WORKSPACE_ROOT, owner: 'I2', mode: '0700', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'fixed launch workspace; no cwd or env selection' },
  { resource: 'logs', path: SERVICE_LOG_DIR, owner: 'I2', mode: '0700', acl: null,
    read: ['I2', 'root'], write: ['I2'], boundary: 'agent cannot read or forge Core logs' },
  { resource: 'temporary files', path: SERVICE_TEMP_DIR, owner: 'I2', mode: '0700', acl: null,
    read: ['I2'], write: ['I2'], boundary: 'Core TMPDIR; umask 077 applies' },
  { resource: 'backup and export', path: SERVICE_EXPORT_DIR, owner: 'I2', mode: '0700', acl: null,
    read: ['I2', 'root'], write: ['I2'], boundary: 'export is verified before any deletion' },
]);

export function resolveServiceFile(key) {
  const entry = SERVICE_STATE_FILES[key];
  if (!entry) throw new Error(`unknown service state file: ${String(key)}`);
  // Fixed root. There is no environment variable, cwd or caller path in this
  // resolution, so a user-owned path cannot become authoritative.
  return path.join(SERVICE_STATE_ROOT, entry.name);
}

function lstatOrThrow(target, what) {
  try {
    return fs.lstatSync(target);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error(`${what} is missing: ${target}`);
    throw err;
  }
}

function assertNoSymlink(stat, target, what) {
  if (stat.isSymbolicLink()) throw new Error(`${what} is a symlink: ${target}`);
}

function assertOwned(stat, ownerUid, what, target) {
  if (Number.isInteger(ownerUid) && stat.uid !== ownerUid) {
    throw new Error(`${what} is owned by uid ${stat.uid}, not ${ownerUid}: ${target}`);
  }
}

function assertPrivateMode(stat, what, target) {
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(`${what} is readable or writable outside its owner (mode ${(stat.mode & 0o777).toString(8)}): ${target}`);
  }
}

// Validate the store a future installer would create. `root` is injectable for
// a disposable test; production resolution never takes it from input.
export function validateServiceStore({ root = SERVICE_STATE_ROOT, ownerUid, files = [] } = {}) {
  const canonicalRoot = path.resolve(root);
  const rootStat = lstatOrThrow(canonicalRoot, 'service state root');
  assertNoSymlink(rootStat, canonicalRoot, 'service state root');
  if (!rootStat.isDirectory()) throw new Error(`service state root is not a directory: ${canonicalRoot}`);
  assertOwned(rootStat, ownerUid, 'service state root', canonicalRoot);
  if ((rootStat.mode & 0o077) !== 0) {
    throw new Error(`service state root is readable or writable outside its owner: ${canonicalRoot}`);
  }
  if (fs.realpathSync(canonicalRoot) !== canonicalRoot) {
    throw new Error(`service state root resolves through a symlink: ${canonicalRoot}`);
  }
  for (const file of files) {
    if (typeof file !== 'string' || file.length === 0 || path.isAbsolute(file) || file.includes('/')) {
      throw new Error(`invalid service state file name: ${String(file)}`);
    }
    const target = path.join(canonicalRoot, file);
    const stat = lstatOrThrow(target, 'service state file');
    assertNoSymlink(stat, target, 'service state file');
    if (!stat.isFile()) throw new Error(`service state file is not a regular file: ${target}`);
    assertOwned(stat, ownerUid, 'service state file', target);
    assertPrivateMode(stat, 'service state file', target);
  }
  return { root: canonicalRoot, ownerUid, files: [...files] };
}

// There is no "strong-looking" fallback. Absent a service identity the only
// choices are an explicitly labelled historical A1-only compatibility mode or
// unavailable; both are worse than the proposed mode and must say so.
// A trusted parent (e.g. /Library/Application Support/KAVACH) must be owned by
// root and not group/world writable. The installer checks this on the real path;
// a test can probe the same rule on a disposable directory.
export function validateTrustedParent({ parent, ownerUid = 0 } = {}) {
  if (typeof parent !== 'string' || !path.isAbsolute(parent)) throw new Error('a trusted parent must be absolute');
  const canonical = path.resolve(parent);
  const stat = lstatOrThrow(canonical, 'trusted parent');
  assertNoSymlink(stat, canonical, 'trusted parent');
  if (!stat.isDirectory()) throw new Error(`trusted parent is not a directory: ${canonical}`);
  assertOwned(stat, ownerUid, 'trusted parent', canonical);
  if ((stat.mode & 0o022) !== 0) throw new Error(`trusted parent is group/world writable: ${canonical}`);
  return { parent: canonical, ownerUid };
}

export function selectSecurityMode({ serviceIdentityPresent = false, authenticatedCore = false, allowA1Compatibility = false } = {}) {
  if (serviceIdentityPresent && authenticatedCore) {
    return { mode: 'separate_principal', isolation: 'proposed', downgraded: false, failClosed: false };
  }
  if (allowA1Compatibility) {
    return {
      mode: 'a1_only_compatibility',
      isolation: 'A1-only',
      downgraded: true,
      failClosed: true,
      reason: 'historical mode: no separate-principal claims',
    };
  }
  return { mode: 'unavailable', isolation: 'none', downgraded: false, failClosed: true };
}

export function startPreflight({ trustPresent = false, keyPresent = false } = {}) {
  // Start-up never provisions. A missing key or epoch is an operator recovery,
  // not permission to generate a new trust root behind the user's back.
  if (!trustPresent) return { start: false, state: 'recovery_required', reason: 'Core trust anchor is missing' };
  if (!keyPresent) return { start: false, state: 'recovery_required', reason: 'Core signing key is missing' };
  return { start: true, state: 'starting', reason: null };
}

export const SERVICE_STATES = Object.freeze(['unavailable', 'starting', 'ready', 'recovery_required', 'stopped']);

export function reduceServiceState(state, event) {
  if (!SERVICE_STATES.includes(state)) throw new Error(`unknown service state: ${state}`);
  if (event === 'start' && (state === 'unavailable' || state === 'stopped')) return 'starting';
  if (event === 'ready' && state === 'starting') return 'ready';
  if (event === 'fail') return 'recovery_required';
  if (event === 'recover' && state === 'recovery_required') return 'starting';
  if (event === 'stop' && (state === 'ready' || state === 'starting')) return 'stopped';
  throw new Error(`invalid service transition: ${state} + ${event}`);
}
