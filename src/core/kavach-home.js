'use strict';

// Where KAVACH keeps its state, and the one thing a test may never touch.
//
// The product default is ~/.kavach: the database, the IPC socket, the shared
// key, the helper pin and the verified helper copies all live there. A test that
// accidentally resolves that default writes into the developer's real KAVACH
// state, which is how Phase I-A produced dozens of helper copies in ~/.kavach/run
// without anyone deciding to.
//
// Two devices, and they are different in kind:
//
//   * isolation: tests are given their own root explicitly (test/fixtures/
//     isolate-home.mjs). That is what normally keeps them away from ~/.kavach.
//   * this guard: a second net. If a test process resolves a production path
//     anyway, the mutation is refused before it happens.
//
// The guard is not a security boundary against an attacker - same uid, same
// filesystem. It is a boundary against a mistake, and it is deliberately narrow:
// it only fires in a test process, and only for the exact production root.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const GUARD_CODE = 'KAVACH_TEST_WRITE_TO_PRODUCTION';
// A test process that has lost its record of the real home cannot tell
// production from a fixture, so it refuses instead of guessing.
export const ISOLATION_UNSET_CODE = 'KAVACH_TEST_ISOLATION_UNSET';

// The two markers a test *runner* sets (and every child of one inherits). The
// argv heuristic below also arms the guard for a proof script run by hand, but a
// hand-run proof has not been given a recorded home by anyone, so only these two
// make that record mandatory.
function requiresRecordedHome() {
  return process.env.KAVACH_TEST_ISOLATION === '1'
    || typeof process.env.NODE_TEST_CONTEXT !== 'undefined';
}

function isTestMarker() {
  return process.env.KAVACH_TEST_ISOLATION === '1'
    || typeof process.env.NODE_TEST_CONTEXT !== 'undefined'
    || process.argv.some((arg) => /(^|\/)(test\/|proofs\/)/.test(arg));
}

// Computed, never listed or read: naming the path is not inspecting it.
//
// The home this process started with, not the one it currently has: a test may
// deliberately substitute HOME with a throwaway directory to exercise the
// product default (test/production.test.js does exactly that), and that
// substitute is not production. The test preload records the original before
// anything can replace it.
export function productionKavachHome() {
  const recorded = process.env.KAVACH_REAL_HOME;
  // In a test process the recorded home is required. Falling back to the current
  // HOME is what let a child with an altered environment redefine "production"
  // as whatever it had been given, so the guard would have guarded nothing.
  if (requiresRecordedHome() && (typeof recorded !== 'string' || recorded.length === 0)) {
    const error = new Error(
      'test isolation marker present but KAVACH_REAL_HOME is not set: refusing to decide which home is production',
    );
    error.code = ISOLATION_UNSET_CODE;
    throw error;
  }
  const home = recorded || os.homedir();
  return path.join(home, '.kavach');
}

// P2-1: state directories and files are owner-only. These checks are
// cooperative hardening, not an atomic boundary: a same-UID process can still
// swap a path between the lstat/chmod and the later open, link or unlink. They
// stop permissive modes, symlinks and another user's entries from being adopted.
function statePermissionError(message) {
  const error = new Error(message);
  error.code = 'KAVACH_STATE_PERMISSIONS';
  return error;
}

function currentUid() {
  return typeof process.getuid === 'function' ? process.getuid() : null;
}

function assertOwnedEntry(entry, target, what, kind) {
  if (entry.isSymbolicLink()) {
    throw statePermissionError(`${what} must not be a symbolic link: ${target}`);
  }
  if (kind === 'dir' ? !entry.isDirectory() : !entry.isFile()) {
    throw statePermissionError(`${what} must be a ${kind === 'dir' ? 'directory' : 'regular file'}: ${target}`);
  }
  const uid = currentUid();
  if (uid !== null && entry.uid !== uid) {
    throw statePermissionError(`${what} is not owned by the current user: ${target}`);
  }
}

// Validate (and optionally tighten, for the product's own ~/.kavach) a
// directory that holds state. `harden` only tightens a directory the current
// user owns; a custom path with group/other access is refused rather than
// silently chmodded. Missing directories are created 0700.
export function ensureOwnerOnlyDir(dir, what = 'KAVACH state directory', { harden = false } = {}) {
  if (typeof dir !== 'string' || dir.length === 0) {
    throw statePermissionError(`${what} path is empty`);
  }
  guardKavachPath(dir, what);
  let entry = null;
  try {
    entry = fs.lstatSync(dir);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (!entry) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    entry = fs.lstatSync(dir);
  }
  assertOwnedEntry(entry, dir, what, 'dir');
  if ((entry.mode & 0o7777) !== 0o700) {
    if (!harden) {
      throw statePermissionError(`${what} must be owner-only (mode 0700): ${dir}`);
    }
    fs.chmodSync(dir, 0o700);
    entry = fs.lstatSync(dir);
    assertOwnedEntry(entry, dir, what, 'dir');
    if ((entry.mode & 0o7777) !== 0o700) {
      throw statePermissionError(`${what} could not be restricted to mode 0700: ${dir}`);
    }
  }
  return entry;
}

// Validate an existing state file and force it to 0600. A missing file is not
// an error here (the caller may be about to create it); a symlink, a
// non-regular file or another owner's file is refused.
export function ensureOwnerOnlyFile(file, what = 'KAVACH state file') {
  if (typeof file !== 'string' || file.length === 0) {
    throw statePermissionError(`${what} path is empty`);
  }
  guardKavachPath(file, what);
  let entry;
  try {
    entry = fs.lstatSync(file);
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
  assertOwnedEntry(entry, file, what, 'file');
  if ((entry.mode & 0o7777) !== 0o600) {
    fs.chmodSync(file, 0o600);
    entry = fs.lstatSync(file);
    assertOwnedEntry(entry, file, what, 'file');
    if ((entry.mode & 0o7777) !== 0o600) {
      throw statePermissionError(`${what} could not be restricted to mode 0600: ${file}`);
    }
  }
  return entry;
}

// A socket directory must be owned by the current user and 0700, or be a
// shared sticky directory such as /tmp. A shared non-sticky directory or a
// directory owned by someone else is refused. A final-component symlink is
// resolved and its target validated (macOS /tmp is a symlink to /private/tmp);
// unsafe targets are refused. On /tmp the sticky bit stops another user from
// replacing our entry and the socket itself is 0600; same-UID path replacement
// remains possible there.
export function ensureSocketDir(dir, what = 'IPC socket directory') {
  if (typeof dir !== 'string' || dir.length === 0) {
    throw statePermissionError(`${what} path is empty`);
  }
  guardKavachPath(dir, what);
  let entry = null;
  try {
    entry = fs.lstatSync(dir);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (!entry) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    entry = fs.lstatSync(dir);
  }
  let target = dir;
  if (entry.isSymbolicLink()) {
    try {
      target = fs.realpathSync(dir);
      entry = fs.lstatSync(target);
    } catch (_) {
      throw statePermissionError(`${what} is an unresolvable symbolic link: ${dir}`);
    }
  }
  if (!entry.isDirectory()) {
    throw statePermissionError(`${what} must be a directory: ${dir}`);
  }
  const uid = currentUid();
  if (uid !== null && entry.uid === uid) {
    return ensureOwnerOnlyDir(target, what);
  }
  if ((entry.mode & 0o1002) === 0o1002) return entry;
  throw statePermissionError(`${what} must be owned by the current user or be a shared sticky directory: ${dir}`);
}

// Test context is detected structurally where possible. NODE_TEST_CONTEXT is set
// by node's own test runner, not by us; KAVACH_TEST_ISOLATION is set by the test
// preload. Neither is used as proof of anything - they only decide whether the
// guard is armed.
export function isTestProcess() {
  return isTestMarker();
}

// The environment a managed child is about to receive. A test may pass extra
// variables, and it may give the child another *temporary* home (the Kilo proof
// does exactly that so Kilo's own config stays out of the operator's). What it may
// not do is move the child into the operator's home, or drop the record of which
// home is real - either would leave the child free to resolve a production path.
export function guardChildEnvironment(childEnv, label = 'managed child environment') {
  if (!isTestProcess()) return childEnv;
  const real = process.env.KAVACH_REAL_HOME;
  const parentHome = process.env.HOME;
  const home = childEnv && childEnv.HOME;

  if (typeof real === 'string' && real.length > 0) {
    if (childEnv.KAVACH_REAL_HOME !== real) {
      const error = new Error(`${label} drops or rewrites KAVACH_REAL_HOME; the child could not tell production from a fixture`);
      error.code = GUARD_CODE;
      throw error;
    }
    if (typeof home === 'string' && home.length > 0 && samePath(home, real)
      && !(parentHome && samePath(parentHome, real) === true && parentHome === home)) {
      const error = new Error(`${label} moves the child into the recorded home (${real}); a test child may not run as the operator`);
      error.code = GUARD_CODE;
      throw error;
    }
  }

  if (typeof home === 'string' && home.length > 0 && parentHome && !samePath(home, parentHome) && !isUnderTempDir(home)) {
    const error = new Error(
      `${label} changes HOME to ${home}, which is neither the test home nor a temporary directory`,
    );
    error.code = GUARD_CODE;
    throw error;
  }
  return childEnv;
}

// Resolve the nearest existing ancestor so a not-yet-created path under a
// symlinked root (/tmp -> /private/tmp, a symlinked home) compares correctly.
function canonicalParent(target) {
  let current = path.resolve(target);
  const missing = [];
  for (;;) {
    try {
      return path.join(fs.realpathSync(current), ...missing.reverse());
    } catch (_) {
      const parent = path.dirname(current);
      if (parent === current) return path.resolve(target);
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function samePath(a, b) {
  return canonicalParent(a) === canonicalParent(b);
}

function isUnderTempDir(target) {
  const real = canonicalParent(target);
  for (const candidate of [os.tmpdir(), '/tmp', '/private/tmp', '/var/tmp']) {
    if (isInside(real, canonicalParent(candidate))) return true;
  }
  return false;
}

// Throws in a test process when `target` resolves inside the production KAVACH
// home. Returns the target unchanged otherwise, so it can wrap an expression.
export function guardKavachPath(target, what = 'kavach state') {
  if (typeof target !== 'string' || target.length === 0) return target;
  if (!isTestProcess()) return target;

  const production = productionKavachHome();
  const lexical = path.resolve(target);
  const real = canonicalParent(target);
  if (isInside(lexical, production) || isInside(real, canonicalParent(production))) {
    const error = new Error(
      `${what} resolves to the production KAVACH home (${production}) during a test run; `
      + 'give the test its own root instead',
    );
    error.code = GUARD_CODE;
    throw error;
  }
  return target;
}

// Convenience for the call sites that own a directory they are about to create.
export function guardKavachDir(dir, what = 'kavach directory') {
  guardKavachPath(dir, what);
  return dir;
}
