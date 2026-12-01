#!/usr/bin/env node
'use strict';

// Standalone Core. A managed launch needs a Core socket outside ~/.kavach: the
// agent's sandbox denies that directory so the psK is unreadable, and the agent
// still has to reach the Core socket. The database and trust stay inside it.
//
//   KAVACH_IPC_SOCKET=/tmp/kavach-<uid>/core.sock \
//   node src/server.js
//
// The workspace (and therefore the policy root) defaults to the working
// directory.

import fs from 'node:fs';
import path from 'node:path';
import { KavachCore } from './core/kavach-core.js';
import { productionKavachHome } from './core/kavach-home.js';

const socketPath = process.env.KAVACH_IPC_SOCKET;
const stateDir = productionKavachHome();
const canonicalDb = path.join(stateDir, 'events.db');
const dbPath = process.env.KAVACH_DB_PATH || canonicalDb;
const externalDb = path.resolve(dbPath) !== path.resolve(canonicalDb);

if (!socketPath) {
  console.error('KAVACH_IPC_SOCKET is required: refusing to start on the default socket');
  process.exit(1);
}

// The socket is the one thing the sandboxed agent must still reach, so it stays
// outside the state directory. Keeping it there would put a writable entry point
// next to trust and evidence.
function within(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
}
function canonical(p) {
  try { return fs.realpathSync(p); } catch (_) { return path.resolve(p); }
}
const socketDir = canonical(path.dirname(path.resolve(socketPath)));
const realSocket = path.join(socketDir, path.basename(socketPath));
if (within(canonical(stateDir), realSocket)) {
  console.error(`KAVACH_IPC_SOCKET must stay outside the KAVACH state directory (${stateDir}): refusing to put the socket next to trust and evidence`);
  process.exit(1);
}

if (externalDb && process.env.KAVACH_UNSUPPORTED_EXTERNAL_DB !== '1') {
  console.error(
    `KAVACH_DB_PATH must be ${canonicalDb}: refusing to move the production database out of the KAVACH state directory (set KAVACH_UNSUPPORTED_EXTERNAL_DB=1 to run unsupported)`,
  );
  process.exit(1);
}
if (externalDb) {
  console.error('[KAVACH] unsupported external database mode: evidence is outside the protected state directory');
}

fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });

const core = new KavachCore({
  workspaceRoot: process.env.KAVACH_WORKSPACE || process.cwd(),
  dbPath,
  pin: path.join(stateDir, 'trust.json'),
  // In unsupported external-db mode the run directory follows trust, not evidence.
  runDir: path.join(stateDir, 'helper-run'),
  // The Core enforces the same restriction independently of this entrypoint.
  unsupportedExternalDb: externalDb,
});

// start() refuses synchronously when trust state is missing or damaged: an
// operator needs the reason and the command, not a stack trace.
let started;
try {
  started = core.start();
} catch (err) {
  console.error(`[KAVACH] core failed to start: ${err.message}`);
  process.exit(1);
}

started.then(() => {
  // Machine-readable readiness line: callers wait for this instead of sleeping.
  // Policy status is reported, never assumed: a missing or invalid file starts
  // deny-only rather than blocking Core availability or falling back open.
  const policy = core.policyStatus();
  console.log(
    `KAVACH_CORE_READY socket=${socketPath} db=${dbPath} security=${core.securityStatus} `
    + `policy=${policy.status} policyMode=${policy.mode} policyDigest=${policy.digest || '-'}`,
  );
}).catch((err) => {
  console.error(`[KAVACH] core failed to start: ${err.message}`);
  process.exit(1);
});

function shutdown() {
  try {
    core.stop();
  } finally {
    process.exit(0);
  }
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
