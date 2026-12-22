'use strict';

// Integrity for the native peer-identity helper.
//
// The Core trusts this binary to tell it which process is on a socket. Trusting
// a path is not enough: a path can be replaced between the check and the exec,
// and a world-writable file is not evidence of anything. So:
//
//   1. resolve the canonical path and reject a file anyone can modify;
//   2. hash the exact bytes that will be executed;
//   3. compare against a pinned digest recorded when the helper was installed;
//   4. copy those bytes into a private directory and re-hash the copy;
//   5. execute the copy.
//
// From step 4 onward the original path can be replaced, renamed or unlinked
// without changing what runs: the bytes already read are the bytes executed.
// A first use pins the digest it saw (trust on first use); every later failure
// to match is fatal, not a warning.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { guardKavachPath, guardKavachDir } from '../core/kavach-home.js';

const DEFAULT_HELPER = fileURLToPath(new URL('./kavach-peercred', import.meta.url));

export function helperPath(explicit) {
  return explicit || process.env.KAVACH_HELPER_PATH || DEFAULT_HELPER;
}

export function pinPath(explicit) {
  return explicit || process.env.KAVACH_HELPER_PIN || path.join(os.homedir(), '.kavach', 'helper-pin.json');
}

function runDir(explicit) {
  return explicit || process.env.KAVACH_RUN_DIR || path.join(os.homedir(), '.kavach', 'run');
}

function digest(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function readPin(file) {
  try {
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (typeof record.sha256 !== 'string' || typeof record.path !== 'string') return null;
    return record;
  } catch (_) {
    return null;
  }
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

export function provisionHelperPin({ helper, pin } = {}) {
  const target = helperPath(helper);
  const info = inspectHelper(target);
  const record = {
    path: info.canonicalPath,
    sha256: digest(fs.readFileSync(info.canonicalPath)),
    provisionedAt: new Date().toISOString(),
  };
  const file = pinPath(pin);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
  return record;
}

// Returns {ok:true, ...} or {ok:false, reason}. Never throws for a bad helper:
// the caller decides what a failure means.
export function verifyHelper({ helper, pin, run } = {}) {
  const file = helperPath(helper);
  let info;
  try {
    info = inspectHelper(file);
  } catch (err) {
    return { ok: false, reason: `helper unavailable at ${file}: ${err.message}` };
  }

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

  const bytes = fs.readFileSync(info.canonicalPath);
  const sha256 = digest(bytes);
  const store = pinPath(pin);
  const record = readPin(store);

  if (!record) {
    // First use on this machine: record what is there. Anything later that does
    // not match is refused.
    guardKavachPath(store, 'helper pin');
    fs.mkdirSync(path.dirname(store), { recursive: true, mode: 0o700 });
    fs.writeFileSync(store, JSON.stringify({
      path: info.canonicalPath,
      sha256,
      provisionedAt: new Date().toISOString(),
    }, null, 2) + '\n', { mode: 0o600 });
  } else {
    if (record.path !== info.canonicalPath) {
      return { ok: false, reason: `helper path changed since it was pinned (${record.path} -> ${info.canonicalPath})` };
    }
    if (record.sha256 !== sha256) {
      return { ok: false, reason: `helper digest does not match the pinned digest (${sha256} != ${record.sha256})` };
    }
  }

  return {
    ok: true,
    canonicalPath: info.canonicalPath,
    sha256,
    bytes,
    pinned: Boolean(record),
    pinPath: store,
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
  const execPath = path.join(slot, 'kavach-peercred');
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

export { DEFAULT_HELPER };
