// Test isolation preload.
//
// Loaded by every `node --test` invocation in package.json, so each test *file*
// (node runs one process per file) starts with its own KAVACH root and never
// resolves a production default.
//
// Why a preload and not a per-test variable: the resolution that leaked in Phase
// I-A was not a test deciding to use ~/.kavach, it was library code defaulting to
// os.homedir() when nothing had been set. Setting the root once, before any
// module reads it, is the smallest thing that covers every path - including the
// ones added later.
//
// Explicit paths are the load-bearing mechanism; the environment is how they
// reach the library defaults. The guard in src/core/kavach-home.js is the second
// net, and it is what fails a test that undoes this on purpose.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Recorded before anything substitutes HOME: the guard compares against the home
// this run actually started in, so a throwaway HOME is not mistaken for it.
if (!process.env.KAVACH_REAL_HOME) process.env.KAVACH_REAL_HOME = os.homedir();

const isolate = process.env.KAVACH_TEST_ISOLATE === '0' ? null : fs.mkdtempSync(
  path.join(os.tmpdir(), `kavach-test-${process.pid}-`),
);

export const TEST_HOME = isolate;

function own(name, value) {
  if (isolate && !process.env[name]) process.env[name] = value;
}

if (isolate) {
  // Every default the product would resolve under ~/.kavach, pointed at the
  // test root. An existing value wins: a test is allowed to choose its own.
  own('KAVACH_HOME', isolate);
  own('KAVACH_RUN_DIR', path.join(isolate, 'run'));
  // The trust record is not an env override: it is provisioned explicitly below
  // in the state directory the Core derives from KAVACH_DB_PATH.
  own('KAVACH_DB_PATH', path.join(isolate, 'events.db'));
  own('KAVACH_IPC_SOCKET', path.join(isolate, 'kavach-core.sock'));
  own('KAVACH_EVIDENCE_ROOT', path.join(isolate, 'evidence'));
  own('KAVACH_CHECKPOINT_ROOT', path.join(isolate, 'checkpoints.bare'));
  // The two defaults Phase I-A.1 left unexercised: an evidence aggregator cursor
  // directory and the T3 bridge socket. Both now guarded, so tests are given a
  // root for them instead of resolving a production one.
  own('KAVACH_T3_BRIDGE_SOCKET', path.join(isolate, 't3-bridge.sock'));
  own('KAVACH_AGGREGATOR_CURSOR_DIR', path.join(isolate, 'evidence', 'aggregator'));
  own('KAVACH_OBSERVER_LOG', path.join(isolate, 'observer', 'kilo-events.jsonl'));
  process.env.KAVACH_TEST_ISOLATION = '1';

  // Stage 1: start-up verifies trust and never provisions it. Give the isolated
  // Core the record it needs, from the helpers this checkout built.
  try {
    const { provisionHelperPin } = await import('../../src/native/helper-integrity.js');
    provisionHelperPin({ pin: path.join(isolate, 'trust.json') });
  } catch (_) {
    // Helper not built: the Core's start-up refusal says what to run.
  }

  const remove = () => {
    try {
      fs.rmSync(isolate, { recursive: true, force: true });
    } catch (_) { /* a leftover temp directory is not a test failure */ }
  };
  process.on('exit', remove);
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => { remove(); process.exit(130); });
  }
}

// What the test root is, for tests that need to assert on it.
export function testHome() {
  return isolate;
}
