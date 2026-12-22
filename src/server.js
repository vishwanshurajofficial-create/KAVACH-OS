#!/usr/bin/env node
'use strict';

// Standalone Core. A managed launch needs a Core that lives outside ~/.kavach:
// the agent's sandbox denies that directory so the psK is unreadable, and the
// agent still has to reach the Core socket.
//
//   KAVACH_IPC_SOCKET=/tmp/kavach-<uid>/core.sock \
//   KAVACH_DB_PATH=/tmp/kavach-<uid>/events.db \
//   node src/server.js
//
// The workspace (and therefore the policy root) defaults to the working
// directory.

import fs from 'node:fs';
import path from 'node:path';
import { KavachCore } from './core/kavach-core.js';

const socketPath = process.env.KAVACH_IPC_SOCKET;
const dbPath = process.env.KAVACH_DB_PATH;

if (!socketPath) {
  console.error('KAVACH_IPC_SOCKET is required: refusing to start on the default socket');
  process.exit(1);
}
if (!dbPath) {
  console.error('KAVACH_DB_PATH is required: refusing to start on the default database');
  process.exit(1);
}

fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });

const core = new KavachCore({
  workspaceRoot: process.env.KAVACH_WORKSPACE || process.cwd(),
  dbPath,
});

core.start().then(() => {
  // Machine-readable readiness line: callers wait for this instead of sleeping.
  console.log(`KAVACH_CORE_READY socket=${socketPath} db=${dbPath}`);
}).catch((err) => {
  console.error(`[KAVACH] core failed to start: ${err.message}`);
  process.exit(1);
});

let shuttingDown = false;
async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    // Let accepted requests finish (bounded by drainTimeout) and close the
    // recorder before the process exits.
    await core.stop();
  } catch (err) {
    console.error(`[KAVACH] core shutdown failed: ${err.message}`);
  }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
