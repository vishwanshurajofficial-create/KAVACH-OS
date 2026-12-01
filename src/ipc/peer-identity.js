'use strict';

// Who is on the other end, according to the kernel.
//
// A psK proves the caller read a file. A peer credential proves which process is
// talking, which is what a session has to be bound to: the client cannot choose
// its own pid, and pid + start time cannot be recycled while the session lives.

import { spawnSync } from 'node:child_process';
import { admitHelper, helperPath, pinPath } from '../native/helper-integrity.js';

// One admission per (helper, pin) pair for the life of the process: the check is
// not free, and the answer cannot change while the pinned bytes are the same.
const admitted = new Map();

function helper(options = {}) {
  const file = helperPath(options.helper);
  const pin = pinPath(options.pin);
  // The run directory is part of the admission identity: the same pinned bytes
  // copied into two places are two executable paths, and the Core must know
  // which one it is allowed to execute.
  const run = options.run || process.env.KAVACH_RUN_DIR || '';
  const key = `${file}\u0000${pin}\u0000${run}`;
  if (admitted.has(key)) return admitted.get(key);
  const result = admitHelper({ helper: file, pin, run: options.run });
  admitted.set(key, result);
  return result;
}

function parse(output) {
  const match = /uid=(\d+) pid=(\d+) start=(\d+) ppid=(-?\d+)/.exec(output || '');
  if (!match) return null;
  return {
    uid: Number(match[1]),
    pid: Number(match[2]),
    start: Number(match[3]),
    ppid: Number(match[4]),
    // The identity key: pid alone is reusable, pid + start is not.
    key: `${match[2]}:${match[3]}`,
  };
}

// Reports whether a managed session can be authenticated at all. A helper that
// fails its integrity check makes the answer no, and the Core then refuses
// managed connections instead of trusting an unverified binary.
export function helperStatus(options = {}) {
  try {
    const h = helper(options);
    return { ok: true, execPath: h.execPath, sha256: h.sha256, canonicalPath: h.canonicalPath, pinned: h.pinned };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
}

export function isAvailable(options = {}) {
  return helperStatus(options).ok;
}

// Identity of the process connected on `fd`.
export function peerIdentity(fd, options = {}) {
  const h = helper(options);
  // The socket becomes the helper's fd 0, so the helper is asked about fd 0,
  // not about the number it happens to have in this process.
  const result = spawnSync(h.execPath, ['0'], {
    stdio: [fd, 'pipe', 'pipe'],
    encoding: 'utf8',
  });
  const identity = parse(result.stdout);
  if (!identity) {
    throw new Error(`peer identity unavailable: ${String(result.stderr || '').trim() || 'no output'}`);
  }
  return identity;
}

// Identity of an arbitrary pid, used when the Core binds the agent it spawned.
// Returns null if the process is gone.
export function processIdentity(pid, options = {}) {
  let h;
  try {
    h = helper(options);
  } catch (_) {
    return null;
  }
  const result = spawnSync(h.execPath, ['--pid', String(pid)], { encoding: 'utf8' });
  return parse(result.stdout);
}
