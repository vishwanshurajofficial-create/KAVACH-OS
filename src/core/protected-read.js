'use strict';

// Privileged read primitives. Only the Core process uses these: the agent-side
// broker holds no filesystem read at all, so sandboxing the agent cannot be
// turned into a bypass by any tool, child process, or native API.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { admitHelper } from '../native/helper-integrity.js';

const MAX_READ_BYTES = 1024 * 1024;

// Component-wise openat walker. Compiled from kavach-openat.c; used when present
// so the read cannot be redirected between resolution and open. fileURLToPath,
// not URL.pathname: a checkout or install path with a space decodes to %20 there.
const NATIVE_HELPER = fileURLToPath(new URL('../native/kavach-openat', import.meta.url));
const NATIVE_HELPER_AVAILABLE = fs.existsSync(NATIVE_HELPER);

// Admission is expensive (hash, copy, re-hash), so the verified copy is reused
// for the life of the process. A different trust record or run directory gets a
// fresh admission; a refusal is never cached.
let admittedOpenat = null;

function openatExecPath(auth) {
  const key = `${auth && auth.pin ? auth.pin : ''}\u0000${auth && auth.run ? auth.run : ''}`;
  if (admittedOpenat && admittedOpenat.key === key) return admittedOpenat.execPath;
  const admitted = admitHelper({ helper: NATIVE_HELPER, ...(auth || {}) });
  admittedOpenat = { key, execPath: admitted.execPath };
  return admitted.execPath;
}

function denyError(code, reason) {
  const err = new Error(reason);
  err.kavachCode = code;
  return err;
}

function isInside(rootReal, candidateReal) {
  return candidateReal.startsWith(rootReal + path.sep);
}

// The open fd must still be the inode the authorized path resolves to.
function verifyUnchanged(fd, requested, resolved) {
  const fdStat = fs.fstatSync(fd);
  let nowResolved;
  try {
    nowResolved = fs.realpathSync(requested);
  } catch (_) {
    throw denyError('OUTSIDE_ROOT', 'resource moved during access');
  }
  if (nowResolved !== resolved) {
    throw denyError('OUTSIDE_ROOT', 'resource moved during access');
  }
  let pathStat;
  try {
    pathStat = fs.lstatSync(resolved);
  } catch (_) {
    throw denyError('OUTSIDE_ROOT', 'resource moved during access');
  }
  if (pathStat.dev !== fdStat.dev || pathStat.ino !== fdStat.ino) {
    throw denyError('OUTSIDE_ROOT', 'resource replaced during access');
  }
}

function readContained(rootReal, requested, resolved, auth = {}) {
  // Preferred path: a native component-wise openat walk with O_NOFOLLOW on
  // every component. The bytes come from the fd that passed the walk, so a
  // swap during the read cannot redirect it. The binary must be pinned in
  // trust.json: an unpinned or changed helper is a refusal, not a fallback.
  if (NATIVE_HELPER_AVAILABLE) {
    const relative = path.relative(rootReal, resolved);
    let helper;
    try {
      helper = openatExecPath(auth);
    } catch (err) {
      throw denyError('HELPER_UNTRUSTED', err.message);
    }
    try {
      const out = execFileSync(helper, [rootReal, relative, String(MAX_READ_BYTES)], {
        maxBuffer: MAX_READ_BYTES + 1,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return { content: out.toString('utf8'), bytes: out.length };
    } catch (err) {
      const code = err && err.status;
      if (code === 4) throw denyError('TOO_LARGE', 'resource exceeds read limit');
      if (code === 3) throw denyError('NOT_A_FILE', 'resource is not a regular file');
      if (code === 2) throw denyError('OUTSIDE_ROOT', 'resource outside authorized root');
      throw denyError('OPEN_FAILED', 'resource could not be opened');
    }
  }

  // Fallback when the helper is not built: open then re-verify the inode.
  // shortcut: narrower than the native walk - a swap that completes entirely
  // between the lstat and the read is undetectable. Build the helper to close it.
  let fd;
  try {
    fd = fs.openSync(resolved, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (_) {
    throw denyError('OPEN_FAILED', 'resource could not be opened');
  }

  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw denyError('NOT_A_FILE', 'resource is not a regular file');

    // Post-open verification: the open fd must be the inode the authorized path
    // still resolves to, so an intermediate directory swapped around the open
    // is caught. After this, reading the open fd is safe.
    verifyUnchanged(fd, requested, resolved);

    // Read one byte past the cap so an oversized file is detected without a
    // size check that could race with a growing file.
    const buffer = Buffer.allocUnsafe(MAX_READ_BYTES + 1);
    const bytes = fs.readSync(fd, buffer, 0, buffer.length, 0);
    if (bytes > MAX_READ_BYTES) throw denyError('TOO_LARGE', 'resource exceeds read limit');

    return { content: buffer.subarray(0, bytes).toString('utf8'), bytes };
  } finally {
    fs.closeSync(fd);
  }
}

export {
  MAX_READ_BYTES,
  NATIVE_HELPER_AVAILABLE,
  denyError,
  isInside,
  verifyUnchanged,
  readContained,
};
