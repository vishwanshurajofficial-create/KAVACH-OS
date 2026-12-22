'use strict';

// P2-2 regression evidence: cross-process evidence serialization.
//
// Implementation under test: src/core/flight-recorder.js, exercised through
// KavachCore in src/core/kavach-core.js. Every writer, lock holder and verifier
// in this file is a separate Node process launched by
// test/fixtures/evidence-multiprocess-worker.mjs. Nothing writes evidence from
// this parent test process: it coordinates child processes, reads the SQLite
// file afterwards for an independent hash-chain recomputation, and does one
// test-only DDL cleanup (DROP TRIGGER) after the killed-writer scenario.
//
// The suite is meant to run under the isolate-home preload. Each scenario uses
// a private temp directory below os.tmpdir(); HOME and ~/.kavach are never used
// as a database or evidence location. Child processes receive an explicit
// dbPath, a synthetic PSK (production ~/.kavach/ipc-psk is never read), and
// inherit the isolation guard environment.
//
// Run with:
//   node --test --import ./test/fixtures/isolate-home.mjs test/evidence/evidence-multiprocess.test.js

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn as spawnProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { hashEvent } from '../../src/core/flight-recorder.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, '..', '..');
const WORKER_PATH = path.join(REPO_ROOT, 'test', 'fixtures', 'evidence-multiprocess-worker.mjs');
const ZERO_HASH = '0'.repeat(64);
const TEST_TIMEOUT = 45_000;
const WORKER_TIMEOUT = 20_000;

// This file opens real SQLite databases and spawns processes. It is only safe
// when the isolate-home preload has armed the guard and supplied a temp root.
if (process.env.KAVACH_TEST_ISOLATION !== '1') {
  throw new Error(
    'evidence-multiprocess.test.js requires the isolate-home preload '
    + '(--import ./test/fixtures/isolate-home.mjs); refusing to run without isolation',
  );
}

// ---------------------------------------------------------------------------
// Process harness
// ---------------------------------------------------------------------------

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms waiting for ${label}`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function waitFor(predicate, { timeoutMs = WORKER_TIMEOUT, intervalMs = 10, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await predicate();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`timed out after ${timeoutMs}ms waiting for ${label}`);
    await delay(intervalMs);
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return null;
  }
}

function workerFailure(record, exit) {
  const result = readJson(record.resultFile);
  return [
    `worker #${record.id} (${record.config.mode}${record.config.writerId ? `/${record.config.writerId}` : ''}) failed`,
    `exit code=${exit.code} signal=${exit.signal}${exit.error ? ` error=${exit.error.message}` : ''}`,
    `result: ${result ? JSON.stringify(result) : '<none>'}`,
    `stdout:\n${exit.stdout || ''}`,
    `stderr:\n${exit.stderr || ''}`,
  ].join('\n');
}

function createHarness() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-mp-')));
  const dbPath = path.join(root, 'events.db');
  const spawned = [];
  let nextId = 0;

  function spawnWorker(config) {
    const id = ++nextId;
    const fullConfig = {
      dbPath,
      resultFile: path.join(root, `result-${id}.json`),
      ...config,
    };
    const env = {
      ...process.env,
      KAVACH_MP_WORKER: JSON.stringify(fullConfig),
      KAVACH_HOME: root,
      KAVACH_DB_PATH: dbPath,
    };
    // Workers are plain scripts, not node:test children. Do not let the test
    // runner's child marker leak into them.
    delete env.NODE_TEST_CONTEXT;

    const child = spawnProcess(process.execPath, [WORKER_PATH], {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const record = {
      id,
      child,
      config: fullConfig,
      resultFile: fullConfig.resultFile,
      stdout: '',
      stderr: '',
    };
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { record.stdout += chunk; });
    child.stderr.on('data', (chunk) => { record.stderr += chunk; });
    const exited = new Promise((resolve) => {
      let settled = false;
      const finish = (exit) => {
        if (settled) return;
        settled = true;
        resolve(exit);
      };
      child.once('error', (error) => finish({ code: null, signal: null, error }));
      child.once('close', (code, signal) => finish({ code, signal }));
    });
    record.done = exited.then((exit) => ({
      ...exit,
      stdout: record.stdout,
      stderr: record.stderr,
    }));
    spawned.push(record);
    return record;
  }

  async function awaitExit(record, timeoutMs = WORKER_TIMEOUT) {
    return await withTimeout(record.done, timeoutMs, `worker #${record.id} (${record.config.mode}) exit`);
  }

  // Spawn, wait for exit, require success, and return the worker's result file.
  async function run(config, timeoutMs = WORKER_TIMEOUT) {
    const record = spawnWorker(config);
    const exit = await awaitExit(record, timeoutMs);
    if (exit.code !== 0) assert.fail(workerFailure(record, exit));
    const result = readJson(record.resultFile);
    assert.ok(result, `worker #${record.id} (${record.config.mode}) produced no result file`);
    return result;
  }

  async function waitFile(file, label = path.basename(file), timeoutMs = WORKER_TIMEOUT) {
    await waitFor(() => fs.existsSync(file), { timeoutMs, label: `file ${label}` });
  }

  // SIGKILL a worker that the scenario has deterministically paused. Returns
  // whether the process was actually alive when the signal was sent.
  async function kill(record, signal = 'SIGKILL') {
    const wasAlive = record.child.exitCode === null && record.child.signalCode === null;
    if (wasAlive) record.child.kill(signal);
    const exit = await awaitExit(record, 10_000);
    return { exit, wasAlive };
  }

  async function cleanup() {
    for (const record of spawned) {
      if (record.child.exitCode === null && record.child.signalCode === null) {
        try { record.child.kill('SIGKILL'); } catch (_) { /* already gone */ }
      }
    }
    await Promise.allSettled(spawned.map((record) => (
      withTimeout(record.done, 5_000, 'worker cleanup').catch(() => null)
    )));
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  return {
    root,
    dbPath,
    file: (name) => path.join(root, name),
    spawn: spawnWorker,
    run,
    awaitExit,
    waitFile,
    kill,
    cleanup,
    readResult: (record) => readJson(record.resultFile),
  };
}

// ---------------------------------------------------------------------------
// Raw-database observation (parent process, read-only except one DROP TRIGGER)
// ---------------------------------------------------------------------------

function queryDatabase(dbPath, fn) {
  const db = new DatabaseSync(dbPath, { timeout: 5000 });
  try {
    db.exec('PRAGMA busy_timeout = 5000');
    return fn(db);
  } finally {
    db.close();
  }
}

function snapshotDatabase(dbPath) {
  return queryDatabase(dbPath, (db) => ({
    events: db.prepare(`
      SELECT event_id, event_seq, session_id, event_type, actor_type, actor_id,
             payload_json, prev_hash, event_hash
      FROM events ORDER BY event_seq ASC
    `).all(),
    heads: db.prepare('SELECT session_id, head_seq, head_hash FROM hash_head ORDER BY session_id').all(),
    registry: db.prepare(`
      SELECT session_id, event_count, head_seq, head_hash
      FROM session_registry ORDER BY session_id
    `).all(),
  }));
}

function dropTrigger(dbPath, triggerName) {
  queryDatabase(dbPath, (db) => db.exec(`DROP TRIGGER IF EXISTS ${triggerName}`));
}

function rowsForSession(snapshot, sessionId) {
  return snapshot.events.filter((row) => row.session_id === sessionId);
}

// Every fresh database in this suite starts at event_seq 1, and event_seq is a
// global, monotonic ledger sequence (MAX(event_seq) + 1). Completion of the
// scenarios below must therefore leave a dense 1..N sequence with no gaps.
function assertGlobalLedger(snapshot, expectedCount) {
  assert.equal(snapshot.events.length, expectedCount, 'stored event count');
  snapshot.events.forEach((row, index) => {
    assert.equal(
      Number(row.event_seq),
      index + 1,
      `global event_seq must be contiguous at row ${index} (event ${row.event_id})`,
    );
  });
}

// Recompute each session's chain from rows read by the parent out of SQLite.
// This does not use FlightRecorder.verifyChain: it checks prev_hash/event_hash
// independently with the exported hashEvent primitive.
function assertSessionLinks(snapshot, sessionId, expectedCount) {
  const rows = rowsForSession(snapshot, sessionId);
  assert.equal(rows.length, expectedCount, `event count for session ${sessionId}`);
  let previous = ZERO_HASH;
  for (const row of rows) {
    assert.equal(
      row.prev_hash,
      previous,
      `[${sessionId}] prev_hash does not link to the previous row at event_seq ${row.event_seq}`,
    );
    const recomputed = hashEvent(previous, row.payload_json);
    assert.equal(
      row.event_hash,
      recomputed,
      `[${sessionId}] event_hash does not match SHA-256(prev_hash + payload_json) at event_seq ${row.event_seq}`,
    );
    previous = row.event_hash;
  }
  return rows;
}

// The head table and the registry must both point at the session's last row.
function assertHeadAndRegistry(snapshot, sessionId, expectedCount) {
  const rows = rowsForSession(snapshot, sessionId);
  assert.equal(rows.length, expectedCount, `event count for session ${sessionId}`);
  const last = rows[rows.length - 1];
  assert.ok(last, `session ${sessionId} must have a last row`);
  const head = snapshot.heads.find((row) => row.session_id === sessionId);
  const registry = snapshot.registry.find((row) => row.session_id === sessionId);
  assert.ok(head, `hash_head row for ${sessionId}`);
  assert.ok(registry, `session_registry row for ${sessionId}`);
  assert.equal(Number(registry.event_count), expectedCount, `session_registry.event_count for ${sessionId}`);
  assert.equal(Number(registry.head_seq), Number(last.event_seq), `session_registry.head_seq for ${sessionId}`);
  assert.equal(registry.head_hash, last.event_hash, `session_registry.head_hash for ${sessionId}`);
  assert.equal(Number(head.head_seq), Number(last.event_seq), `hash_head.head_seq for ${sessionId}`);
  assert.equal(head.head_hash, last.event_hash, `hash_head.head_hash for ${sessionId}`);
  return last;
}

// ---------------------------------------------------------------------------
// Separate-process verification
// ---------------------------------------------------------------------------

async function verifyFresh(h, sessions) {
  const result = await h.run({ mode: 'verify', sessions });
  assert.notEqual(result.pid, process.pid, 'verification must run in a separate Node process');
  return result.sessions;
}

// Assert on verifyChain's *state*, not merely that it did not throw, plus the
// event count, last-vs-head sequence, and head hash. `head`/`events`/`count`
// were produced by the fresh verifier process through the product handlers.
function assertVerified(verification, { sessionId, expectedCount, expectedLastSeq, expectedHeadHash }) {
  const { verify, events, head, count } = verification;
  assert.equal(
    verify.state,
    'verified',
    `session ${sessionId} verifyChain state (result: ${JSON.stringify(verify)})`,
  );
  assert.equal(verify.valid, true, `session ${sessionId} verifyChain.valid`);
  assert.equal(verify.known, true, `session ${sessionId} verifyChain.known`);
  assert.equal(verify.events, expectedCount, `session ${sessionId} verifyChain.events`);
  assert.equal(verify.lastValidSeq, expectedLastSeq, `session ${sessionId} verifyChain.lastValidSeq`);
  assert.equal(verify.headSeq, expectedLastSeq, `session ${sessionId} verifyChain.headSeq`);
  assert.equal(verify.headHash, expectedHeadHash, `session ${sessionId} verifyChain.headHash`);
  assert.equal(verify.corruptedSeq, null, `session ${sessionId} verifyChain.corruptedSeq`);
  assert.equal(count, expectedCount, `session ${sessionId} countEvents`);
  assert.equal(events.length, expectedCount, `session ${sessionId} getEvents length`);
  assert.ok(head, `session ${sessionId} getHead`);
  assert.equal(Number(head.head_seq), expectedLastSeq, `session ${sessionId} getHead.head_seq`);
  assert.equal(head.head_hash, expectedHeadHash, `session ${sessionId} getHead.head_hash`);
  assert.equal(
    events[events.length - 1].event_hash,
    verify.headHash,
    `session ${sessionId} last event hash must equal the reported head hash`,
  );
  return verify;
}

// Read the raw ledger, recompute every selected session's chain, and verify
// each session in a brand-new process. Returns the snapshot so callers can make
// scenario-specific assertions without opening SQLite themselves.
async function assertLedger(h, { sessions, expectedTotal }) {
  const snapshot = snapshotDatabase(h.dbPath);
  assertGlobalLedger(snapshot, expectedTotal);
  const lastBySession = new Map();
  for (const [sessionId, expectedCount] of Object.entries(sessions)) {
    assertSessionLinks(snapshot, sessionId, expectedCount);
    lastBySession.set(sessionId, assertHeadAndRegistry(snapshot, sessionId, expectedCount));
  }
  const verification = await verifyFresh(h, Object.keys(sessions));
  for (const [sessionId, expectedCount] of Object.entries(sessions)) {
    const last = lastBySession.get(sessionId);
    assertVerified(verification[sessionId], {
      sessionId,
      expectedCount,
      expectedLastSeq: last.event_seq,
      expectedHeadHash: last.event_hash,
    });
  }
  return { snapshot, lastBySession, verification };
}

// ---------------------------------------------------------------------------
// Barrier helpers
// ---------------------------------------------------------------------------

// Spawn workers that open the database, signal readyFile, and block on a shared
// startFile. Release the barrier only after proving every writer is still
// alive, so an "overlap" claim is an observed fact rather than an assumption.
async function startTogether(h, writers) {
  await Promise.all(writers.map((record) => (
    h.waitFile(record.config.readyFile, `${record.config.writerId || record.config.mode} ready`)
  )));
  for (const record of writers) {
    assert.equal(record.child.exitCode, null, `worker #${record.id} exited before the start barrier`);
    assert.equal(record.child.signalCode, null, `worker #${record.id} was signalled before the start barrier`);
  }
  const pids = new Set(writers.map((record) => record.child.pid));
  if (writers.length > 1) {
    assert.equal(pids.size, writers.length, 'each writer must be a distinct OS process');
    assert.equal(pids.has(process.pid), false, 'a writer must not be the parent test process');
  }
  for (const record of new Set(writers.map((entry) => entry.config.startFile))) {
    fs.writeFileSync(record, String(process.pid));
  }
}

async function awaitWriter(h, record) {
  const exit = await h.awaitExit(record);
  if (exit.code !== 0) assert.fail(workerFailure(record, exit));
  const result = h.readResult(record);
  assert.ok(result, `worker #${record.id} (${record.config.writerId || record.config.mode}) produced no result file`);
  assert.equal(result.pid, record.child.pid, `result pid for worker #${record.id}`);
  return result;
}

// Wait for a marker file or for the worker to exit, whichever happens first.
// A process that fails while opening the database never reaches the next
// barrier, so waiting only for the marker would stall until the timeout and
// hide the real error. Exits are returned immediately for diagnostics.
async function waitForFileOrExit(h, record, filePath, label, timeoutMs = WORKER_TIMEOUT) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (fs.existsSync(filePath)) return { status: 'file' };
    if (record.child.exitCode !== null || record.child.signalCode !== null) {
      return { status: 'exit', exit: await h.awaitExit(record, 10_000) };
    }
    if (Date.now() > deadline) {
      throw new Error(
        `timed out after ${timeoutMs}ms waiting for ${label} or worker #${record.id} exit`,
      );
    }
    await delay(5);
  }
}

// A minimal valid event for explicit (non-generated) scenarios.
function explicitEvent(sessionId, eventId, actorId, payload, timestampNs) {
  return {
    eventId,
    sessionId,
    eventType: 'tool.start',
    actorType: 'agent',
    actorId,
    timestampNs,
    payload,
  };
}

function writerDefaults(writerId) {
  return {
    mode: 'append',
    writerId,
    actorId: `agent-${writerId}`,
    prefix: writerId,
    busyTimeout: 5000,
    busyRetries: 20,
  };
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

describe('P2-2 cross-process evidence serialization', () => {
  test('three independent writer processes share one session across an explicit start barrier', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      const init = await h.run({ mode: 'init' });
      assert.equal(init.ok, true);

      const sessionId = 'mp-three';
      const goFile = h.file('three.go');
      const writers = ['w0', 'w1', 'w2'].map((writerId) => h.spawn({
        ...writerDefaults(writerId),
        sessionId,
        count: 30,
        readyFile: h.file(`${writerId}.ready`),
        startFile: goFile,
      }));

      await startTogether(h, writers);
      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));

      assert.equal(new Set(writers.map((record) => record.child.pid)).size, 3, 'three writer PIDs');
      const eventIds = [];
      const eventSeqs = [];
      for (const result of results) {
        assert.equal(result.results.length, 30, 'one append result per requested event');
        for (const outcome of result.results) {
          assert.equal(outcome.status, 'inserted', `unexpected append outcome: ${JSON.stringify(outcome)}`);
          eventIds.push(outcome.eventId);
          eventSeqs.push(outcome.eventSeq);
        }
      }
      assert.equal(new Set(eventIds).size, 90, '90 distinct event ids');
      assert.equal(new Set(eventSeqs).size, 90, '90 distinct event_seq values');
      assert.deepEqual(
        [...eventSeqs].sort((a, b) => a - b),
        Array.from({ length: 90 }, (_, index) => index + 1),
        'the three writers must jointly consume exactly 1..90',
      );

      const { snapshot } = await assertLedger(h, { sessions: { [sessionId]: 90 }, expectedTotal: 90 });
      assert.equal(snapshot.events[0].prev_hash, ZERO_HASH, 'first chain link starts at the genesis hash');
      assert.equal(new Set(snapshot.events.map((row) => row.event_id)).size, 90);
    } finally {
      await h.cleanup();
    }
  });

  test('two processes x 100 writes: all 200 events survive with a contiguous chain and a separately verified head', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      const init = await h.run({ mode: 'init' });
      assert.equal(init.ok, true);

      const sessionId = 'mp-200';
      const goFile = h.file('two-hundred.go');
      const writers = ['w0', 'w1'].map((writerId) => h.spawn({
        ...writerDefaults(writerId),
        sessionId,
        count: 100,
        readyFile: h.file(`${writerId}.ready`),
        startFile: goFile,
      }));

      await startTogether(h, writers);
      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));

      const insertedIds = [];
      for (const result of results) {
        assert.equal(result.results.length, 100, 'one append result per requested event');
        const statuses = result.results.map((outcome) => outcome.status);
        assert.deepEqual(statuses, Array(100).fill('inserted'), 'no silent loss or non-inserted outcome');
        insertedIds.push(...result.results.map((outcome) => outcome.eventId));
      }
      assert.equal(new Set(insertedIds).size, 200, '200 distinct event ids');

      const { snapshot, lastBySession, verification } = await assertLedger(h, {
        sessions: { [sessionId]: 200 },
        expectedTotal: 200,
      });
      const last = lastBySession.get(sessionId);
      assert.equal(last.event_seq, 200, 'the 200th event is the session head');
      // Requirement 8: state, count, lastValidSeq and head all agree, produced
      // by a fresh Node process, not just an absence of thrown errors.
      const verified = verification[sessionId].verify;
      assert.equal(verified.state, 'verified');
      assert.equal(verified.events, 200);
      assert.equal(verified.lastValidSeq, 200);
      assert.equal(verified.headSeq, 200);
      assert.equal(verified.headHash, snapshot.events[199].event_hash);

      // The two writers' rows are interleaved by commit order; each row links
      // to the previous row of this session regardless of which process wrote it.
      const rows = rowsForSession(snapshot, sessionId);
      let previous = ZERO_HASH;
      for (const row of rows) {
        assert.equal(row.prev_hash, previous, `prev_hash at seq ${row.event_seq}`);
        previous = row.event_hash;
      }
    } finally {
      await h.cleanup();
    }
  });

  test('two writers on different sessions keep separate heads and lose no cross-session evidence', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });

      const sessionA = 'mp-session-a';
      const sessionB = 'mp-session-b';
      const goFile = h.file('sessions.go');
      const writers = [
        h.spawn({
          ...writerDefaults('sa'),
          sessionId: sessionA,
          count: 40,
          readyFile: h.file('sa.ready'),
          startFile: goFile,
        }),
        h.spawn({
          ...writerDefaults('sb'),
          sessionId: sessionB,
          count: 40,
          readyFile: h.file('sb.ready'),
          startFile: goFile,
        }),
      ];

      await startTogether(h, writers);
      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));
      for (const result of results) {
        assert.deepEqual(
          result.results.map((outcome) => outcome.status),
          Array(40).fill('inserted'),
          'every append must be inserted',
        );
      }

      // Global event_seq is contiguous 1..80; per-session sequences are
      // interleaved and therefore not contiguous. That is expected and is why
      // assertSessionLinks does not require per-session seq density.
      const { snapshot, lastBySession } = await assertLedger(h, {
        sessions: { [sessionA]: 40, [sessionB]: 40 },
        expectedTotal: 80,
      });

      const rowsA = rowsForSession(snapshot, sessionA);
      const rowsB = rowsForSession(snapshot, sessionB);
      assert.ok(rowsA.every((row) => row.actor_id === 'agent-sa' && row.event_id.startsWith('sa-')), 'session A rows belong to writer A');
      assert.ok(rowsB.every((row) => row.actor_id === 'agent-sb' && row.event_id.startsWith('sb-')), 'session B rows belong to writer B');
      assert.ok(rowsA.every((row) => !row.event_id.startsWith('sb-')), 'no cross-session row leakage into A');
      assert.ok(rowsB.every((row) => !row.event_id.startsWith('sa-')), 'no cross-session row leakage into B');
      assert.equal(
        new Set([...rowsA, ...rowsB].map((row) => row.event_id)).size,
        80,
        '80 distinct event ids across the two sessions',
      );

      const lastA = lastBySession.get(sessionA);
      const lastB = lastBySession.get(sessionB);
      assert.notEqual(lastA.event_seq, lastB.event_seq, 'each session has its own head sequence');
      assert.equal(lastA.event_hash, rowsA[rowsA.length - 1].event_hash);
      assert.equal(lastB.event_hash, rowsB[rowsB.length - 1].event_hash);
      assert.equal(snapshot.heads.length, 2, 'exactly one hash_head row per session');
      assert.equal(snapshot.registry.length, 2, 'exactly one registry row per session');
    } finally {
      await h.cleanup();
    }
  });

  test('concurrent duplicate event id with identical payload inserts once and reports the existing row', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });

      const sessionId = 'mp-dup-same';
      const payload = {
        operation: 'fs.read',
        decision: 'ALLOW',
        note: 'duplicate-same-payload',
        resource: { type: 'path', value: '/workspace/dup/same.txt' },
      };
      const shared = explicitEvent(sessionId, 'dup-same', 'agent-dup', payload, 1_700_000_100_000);
      const followA = explicitEvent(
        sessionId, 'dup-same-follow-a', 'agent-dup-a',
        { operation: 'fs.read', decision: 'ALLOW', note: 'follow-a', resource: { type: 'path', value: '/workspace/dup/a.txt' } },
        1_700_000_100_100,
      );
      const followB = explicitEvent(
        sessionId, 'dup-same-follow-b', 'agent-dup-b',
        { operation: 'fs.read', decision: 'ALLOW', note: 'follow-b', resource: { type: 'path', value: '/workspace/dup/b.txt' } },
        1_700_000_100_200,
      );

      const goFile = h.file('dup-same.go');
      const writers = [
        h.spawn({
          ...writerDefaults('dup-a'),
          sessionId,
          events: [shared, followA],
          readyFile: h.file('dup-a.ready'),
          startFile: goFile,
        }),
        h.spawn({
          ...writerDefaults('dup-b'),
          sessionId,
          events: [shared, followB],
          readyFile: h.file('dup-b.ready'),
          startFile: goFile,
        }),
      ];

      await startTogether(h, writers);
      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));
      // Each worker submitted the shared id first and its unique follow-up
      // second, so the follow-up also proves the duplicate path rolled back
      // cleanly and left the connection usable.
      const sharedOutcomes = results.map((result) => result.results[0]);
      const inserted = sharedOutcomes.filter((outcome) => outcome.status === 'inserted');
      const duplicates = sharedOutcomes.filter((outcome) => outcome.status === 'duplicate');
      assert.equal(inserted.length, 1, `exactly one shared id insert, got ${JSON.stringify(sharedOutcomes)}`);
      assert.equal(duplicates.length, 1, `exactly one explicit duplicate outcome, got ${JSON.stringify(sharedOutcomes)}`);
      assert.equal(duplicates[0].eventSeq, inserted[0].eventSeq, 'duplicate reports the winning row seq');
      assert.equal(duplicates[0].eventHash, inserted[0].eventHash, 'duplicate reports the winning row hash');
      assert.equal(duplicates[0].error, undefined, 'a same-payload duplicate is not corruption');

      const followOutcomes = results.map((result) => result.results[1]);
      assert.deepEqual(followOutcomes.map((outcome) => outcome.status), ['inserted', 'inserted']);
      assert.equal(new Set(followOutcomes.map((outcome) => outcome.eventSeq)).size, 2, 'follow-ups have distinct seqs');
      assert.equal(
        new Set([inserted[0].eventId, followOutcomes[0].eventId, followOutcomes[1].eventId]).size,
        3,
        'one shared row plus two follow-up rows',
      );

      const snapshot = snapshotDatabase(h.dbPath);
      assertGlobalLedger(snapshot, 3);
      const sharedRows = snapshot.events.filter((row) => row.event_id === 'dup-same');
      assert.equal(sharedRows.length, 1, 'exactly one physical row for the shared event id');
      assert.equal(sharedRows[0].event_seq, inserted[0].eventSeq);
      assert.equal(sharedRows[0].event_hash, inserted[0].eventHash);
      assert.equal(JSON.parse(sharedRows[0].payload_json).note, 'duplicate-same-payload');
      assert.equal(snapshot.events.filter((row) => row.event_id === 'dup-same-follow-a').length, 1);
      assert.equal(snapshot.events.filter((row) => row.event_id === 'dup-same-follow-b').length, 1);
      assertSessionLinks(snapshot, sessionId, 3);
      const last = assertHeadAndRegistry(snapshot, sessionId, 3);

      // Sequential replays from a fresh process: the same id + payload in the
      // owning session is an idempotent duplicate, but the same id presented
      // for another session is refused outright. Event ids are globally unique;
      // a different session must get neither the winning row nor its seq/hash.
      const replay = await h.run({
        mode: 'append',
        sessionId,
        busyTimeout: 5000,
        busyRetries: 20,
        events: [
          { ...shared, actorId: 'agent-dup-replay' },
          { ...shared, sessionId: 'mp-dup-other', actorId: 'agent-dup-other' },
        ],
      });
      assert.equal(replay.results.length, 2);

      const sameSessionReplay = replay.results[0];
      assert.equal(sameSessionReplay.status, 'duplicate', `same-session replay: ${JSON.stringify(sameSessionReplay)}`);
      assert.equal(sameSessionReplay.eventSeq, inserted[0].eventSeq, 'same-session replay reports the existing seq');
      assert.equal(sameSessionReplay.eventHash, inserted[0].eventHash, 'same-session replay reports the existing hash');
      assert.equal(sameSessionReplay.error, undefined, 'a same-session replay is not corruption');

      const otherSessionReplay = replay.results[1];
      assert.equal(otherSessionReplay.status, 'corrupted', `cross-session replay: ${JSON.stringify(otherSessionReplay)}`);
      assert.equal(otherSessionReplay.eventId, 'dup-same');
      assert.match(otherSessionReplay.error, /event id already belongs to another session/);
      assert.equal(otherSessionReplay.eventSeq, undefined, 'the owning session\'s sequence must not leak');
      assert.equal(otherSessionReplay.eventHash, undefined, 'the owning session\'s hash must not leak');

      await assertLedger(h, { sessions: { [sessionId]: 3 }, expectedTotal: 3 });
      const finalSnapshot = snapshotDatabase(h.dbPath);
      assert.equal(finalSnapshot.events.filter((row) => row.event_id === 'dup-same').length, 1, 'replays added no row');
      assert.equal(finalSnapshot.heads.some((row) => row.session_id === 'mp-dup-other'), false, 'no head for the other session');
      assert.equal(finalSnapshot.registry.some((row) => row.session_id === 'mp-dup-other'), false, 'no registry row for the other session');
      const other = await verifyFresh(h, ['mp-dup-other']);
      assert.equal(other['mp-dup-other'].verify.state, 'empty');
      assert.equal(other['mp-dup-other'].verify.known, false);
      assert.equal(other['mp-dup-other'].count, 0);
      assert.equal(other['mp-dup-other'].events.length, 0);
      assert.equal(other['mp-dup-other'].head, undefined);
      assert.ok(last, 'original head remains present');
      assert.equal(last.event_seq, 3);
    } finally {
      await h.cleanup();
    }
  });

  test('concurrent reuse of an event id with different payloads yields one insert and an explicit corruption result', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });

      const sessionId = 'mp-dup-diff';
      const payloadA = {
        operation: 'fs.read',
        decision: 'ALLOW',
        marker: 'A',
        note: 'duplicate-different-payload-A',
        resource: { type: 'path', value: '/workspace/dup/diff-a.txt' },
      };
      const payloadB = {
        operation: 'fs.read',
        decision: 'ALLOW',
        marker: 'B',
        note: 'duplicate-different-payload-B',
        resource: { type: 'path', value: '/workspace/dup/diff-b.txt' },
      };
      const sharedId = 'dup-diff';
      const eventsA = [
        explicitEvent(sessionId, sharedId, 'agent-diff', payloadA, 1_700_000_110_000),
        explicitEvent(
          sessionId, 'dup-diff-follow-a', 'agent-diff-a',
          { operation: 'fs.read', decision: 'ALLOW', marker: 'follow-a', resource: { type: 'path', value: '/workspace/dup/follow-a.txt' } },
          1_700_000_110_100,
        ),
      ];
      const eventsB = [
        explicitEvent(sessionId, sharedId, 'agent-diff', payloadB, 1_700_000_110_000),
        explicitEvent(
          sessionId, 'dup-diff-follow-b', 'agent-diff-b',
          { operation: 'fs.read', decision: 'ALLOW', marker: 'follow-b', resource: { type: 'path', value: '/workspace/dup/follow-b.txt' } },
          1_700_000_110_200,
        ),
      ];

      const goFile = h.file('dup-diff.go');
      const writers = [
        h.spawn({
          ...writerDefaults('diff-a'),
          sessionId,
          events: eventsA,
          readyFile: h.file('diff-a.ready'),
          startFile: goFile,
        }),
        h.spawn({
          ...writerDefaults('diff-b'),
          sessionId,
          events: eventsB,
          readyFile: h.file('diff-b.ready'),
          startFile: goFile,
        }),
      ];

      await startTogether(h, writers);
      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));
      const sharedOutcomes = results.map((result) => result.results[0]);
      const inserted = sharedOutcomes.filter((outcome) => outcome.status === 'inserted');
      const corrupted = sharedOutcomes.filter((outcome) => outcome.status === 'corrupted');
      assert.equal(inserted.length, 1, `exactly one shared id insert, got ${JSON.stringify(sharedOutcomes)}`);
      assert.equal(corrupted.length, 1, `exactly one explicit corruption outcome, got ${JSON.stringify(sharedOutcomes)}`);
      assert.equal(corrupted[0].eventSeq, inserted[0].eventSeq, 'corruption reports the existing row seq');
      assert.match(
        corrupted[0].error || '',
        /event id was reused with different content/,
        'the corruption reason must be explicit',
      );
      assert.equal(sharedOutcomes.filter((outcome) => outcome.status === 'duplicate').length, 0);

      const winnerIndex = results.findIndex((result) => result.results[0].status === 'inserted');
      assert.ok(winnerIndex === 0 || winnerIndex === 1, 'one writer must be the winner');
      const winnerPayload = winnerIndex === 0 ? payloadA : payloadB;
      const winnerMarker = winnerIndex === 0 ? 'A' : 'B';
      const loserPayload = winnerIndex === 0 ? payloadB : payloadA;

      const followOutcomes = results.map((result) => result.results[1]);
      assert.deepEqual(followOutcomes.map((outcome) => outcome.status), ['inserted', 'inserted']);
      assert.equal(new Set(followOutcomes.map((outcome) => outcome.eventSeq)).size, 2);

      const snapshot = snapshotDatabase(h.dbPath);
      assertGlobalLedger(snapshot, 3);
      const diffRows = snapshot.events.filter((row) => row.event_id === sharedId);
      assert.equal(diffRows.length, 1, 'exactly one physical row survives the conflicting pair');
      assert.equal(diffRows[0].event_seq, inserted[0].eventSeq);
      assert.equal(
        JSON.parse(diffRows[0].payload_json).marker,
        winnerMarker,
        'the surviving row must contain the winner payload, not the loser payload',
      );
      assert.deepEqual(JSON.parse(diffRows[0].payload_json), winnerPayload);
      assertSessionLinks(snapshot, sessionId, 3);
      const last = assertHeadAndRegistry(snapshot, sessionId, 3);

      // Sequential replays from a fresh process: matching the winner is a
      // duplicate, matching the loser is corruption, and neither adds a row.
      const replay = await h.run({
        mode: 'append',
        sessionId,
        busyTimeout: 5000,
        busyRetries: 20,
        events: [
          explicitEvent(sessionId, sharedId, 'agent-replay-winner', winnerPayload, 1_700_000_110_000),
          explicitEvent(sessionId, sharedId, 'agent-replay-loser', loserPayload, 1_700_000_110_000),
        ],
      });
      assert.equal(replay.results.length, 2);
      assert.equal(replay.results[0].status, 'duplicate', `winner replay: ${JSON.stringify(replay.results[0])}`);
      assert.equal(replay.results[0].eventSeq, inserted[0].eventSeq);
      assert.equal(replay.results[0].eventHash, inserted[0].eventHash);
      assert.equal(replay.results[1].status, 'corrupted', `loser replay: ${JSON.stringify(replay.results[1])}`);
      assert.equal(replay.results[1].eventSeq, inserted[0].eventSeq);
      assert.match(replay.results[1].error || '', /event id was reused with different content/);

      const final = await assertLedger(h, { sessions: { [sessionId]: 3 }, expectedTotal: 3 });
      assert.equal(final.snapshot.events.filter((row) => row.event_id === sharedId).length, 1, 'replays added no row');
      assert.equal(JSON.parse(final.snapshot.events.find((row) => row.event_id === sharedId).payload_json).marker, winnerMarker);
      assert.equal(final.lastBySession.get(sessionId).event_seq, last.event_seq);
    } finally {
      await h.cleanup();
    }
  });

  test('a writer waiting on a held write transaction gives up with an explicit unavailable result and consumes no sequence', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });
      const sessionId = 'mp-busy-bounded';

      const baseline = await h.run({
        ...writerDefaults('baseline'),
        sessionId,
        count: 1,
      });
      assert.equal(baseline.results.length, 1);
      assert.equal(baseline.results[0].status, 'inserted');
      assert.equal(baseline.results[0].eventSeq, 1);
      const baselineLedger = await assertLedger(h, { sessions: { [sessionId]: 1 }, expectedTotal: 1 });

      const lockReady = h.file('lock.ready');
      const lockGo = h.file('lock.go');
      const lockHeld = h.file('lock.held');
      const lockRelease = h.file('lock.release');
      const locker = h.spawn({
        mode: 'locker',
        readyFile: lockReady,
        startFile: lockGo,
        heldFile: lockHeld,
        releaseFile: lockRelease,
      });

      const writerReady = h.file('blocked.ready');
      const writerGo = h.file('blocked.go');
      const writerAttempt = h.file('blocked.attempt');
      const blocked = h.spawn({
        ...writerDefaults('blocked'),
        sessionId,
        count: 1,
        // Long enough to be a real wait, short enough to bound the scenario.
        busyTimeout: 25,
        busyRetries: 2,
        readyFile: writerReady,
        startFile: writerGo,
        attemptFile: writerAttempt,
      });

      await Promise.all([
        h.waitFile(lockReady, 'locker ready'),
        h.waitFile(writerReady, 'blocked writer ready'),
      ]);
      fs.writeFileSync(lockGo, 'go');
      await h.waitFile(lockHeld, 'write lock held');
      fs.writeFileSync(writerGo, 'go');
      await h.waitFile(writerAttempt, 'blocked writer first attempt');

      // The writer must finish and report a bounded, explicit failure while the
      // lock is still held; nothing here waits on a sleep-based timeout guess.
      const writerExit = await h.awaitExit(blocked, 10_000);
      assert.equal(writerExit.code, 0, workerFailure(blocked, writerExit));
      const blockedResult = h.readResult(blocked);
      assert.ok(blockedResult, 'blocked writer result');
      assert.equal(blockedResult.results.length, 1);
      const outcome = blockedResult.results[0];
      assert.equal(outcome.status, 'unavailable', `expected an explicit unavailable outcome, got ${JSON.stringify(outcome)}`);
      // The exact wording is the recorder's choice; it must name the contention
      // or the exhausted attempt budget rather than be empty or opaque.
      assert.match(outcome.error || '', /locked|busy|retr(y|ies)|exhaust/i, 'the unavailable reason must describe the lock/busy contention');
      assert.equal('eventSeq' in outcome, false, 'a refused append must not report a sequence');
      assert.equal('eventHash' in outcome, false, 'a refused append must not report a hash');
      assert.ok(
        blockedResult.durationMs < 5000,
        `bounded retry must finish promptly, took ${blockedResult.durationMs}ms`,
      );
      assert.equal(locker.child.exitCode, null, 'the lock holder must still be running when the writer gives up');

      fs.writeFileSync(lockRelease, 'release');
      const lockerExit = await h.awaitExit(locker);
      assert.equal(lockerExit.code, 0, workerFailure(locker, lockerExit));
      assert.equal(h.readResult(locker).ok, true);

      // While the lock was held, the refused append must not have written a row,
      // moved the head, consumed a sequence number, or left the chain broken.
      const afterRelease = await assertLedger(h, { sessions: { [sessionId]: 1 }, expectedTotal: 1 });
      assert.equal(afterRelease.snapshot.events.some((row) => row.event_id === 'blocked-0'), false);
      assert.equal(afterRelease.lastBySession.get(sessionId).event_seq, baselineLedger.lastBySession.get(sessionId).event_seq);
      assert.equal(afterRelease.lastBySession.get(sessionId).event_hash, baselineLedger.lastBySession.get(sessionId).event_hash);

      // The first sequence after the failed attempt is 2, not 3: the failed
      // BEGIN IMMEDIATE + ROLLBACK did not consume or leak a sequence.
      const after = await h.run({
        ...writerDefaults('after-busy'),
        sessionId,
        count: 1,
      });
      assert.equal(after.results.length, 1);
      assert.equal(after.results[0].status, 'inserted', JSON.stringify(after.results[0]));
      assert.equal(after.results[0].eventSeq, 2, 'the refused attempt must not consume event_seq 2');
      const final = await assertLedger(h, { sessions: { [sessionId]: 2 }, expectedTotal: 2 });
      assert.equal(final.snapshot.events[1].prev_hash, baselineLedger.lastBySession.get(sessionId).event_hash);
    } finally {
      await h.cleanup();
    }
  });

  test('writers retry across a held lock and converge to a complete verified chain', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });
      const sessionId = 'mp-busy-retry';
      const writerCount = 3;
      const perWriter = 5;

      const lockReady = h.file('lock.ready');
      const lockGo = h.file('lock.go');
      const lockHeld = h.file('lock.held');
      const lockRelease = h.file('lock.release');
      const locker = h.spawn({
        mode: 'locker',
        readyFile: lockReady,
        startFile: lockGo,
        heldFile: lockHeld,
        releaseFile: lockRelease,
      });

      const goFile = h.file('retry.go');
      const writers = Array.from({ length: writerCount }, (_, index) => {
        const writerId = `r${index}`;
        return h.spawn({
          ...writerDefaults(writerId),
          sessionId,
          count: perWriter,
          // Shorter than the lock hold, so every writer must actually retry
          // the busy operation rather than relying on a long SQLite wait.
          busyTimeout: 30,
          busyRetries: 120,
          readyFile: h.file(`${writerId}.ready`),
          startFile: goFile,
          attemptFile: h.file(`${writerId}.attempt`),
        });
      });

      await Promise.all([
        h.waitFile(lockReady, 'locker ready'),
        ...writers.map((record) => h.waitFile(record.config.readyFile, `${record.config.writerId} ready`)),
      ]);
      fs.writeFileSync(lockGo, 'go');
      await h.waitFile(lockHeld, 'write lock held');
      fs.writeFileSync(goFile, 'go');
      await Promise.all(writers.map((record) => (
        h.waitFile(record.config.attemptFile, `${record.config.writerId} attempted append`)
      )));

      // Keep the lock held for well over the writers' busyTimeout. A writer
      // without bounded retry would have exited with `unavailable` by now.
      const holdMs = 800;
      await delay(holdMs);
      assert.equal(locker.child.exitCode, null, 'lock holder must still be holding the lock');
      for (const record of writers) {
        assert.equal(
          record.child.exitCode,
          null,
          `${record.config.writerId} exited while the lock was still held: ${record.stderr}`,
        );
        assert.equal(record.child.signalCode, null);
      }

      fs.writeFileSync(lockRelease, 'release');
      const lockerExit = await h.awaitExit(locker);
      assert.equal(lockerExit.code, 0, workerFailure(locker, lockerExit));
      assert.equal(h.readResult(locker).ok, true);

      const results = await Promise.all(writers.map((record) => awaitWriter(h, record)));
      for (const result of results) {
        assert.equal(result.results.length, perWriter);
        assert.deepEqual(
          result.results.map((outcome) => outcome.status),
          Array(perWriter).fill('inserted'),
          `writer results after retry: ${JSON.stringify(result.results)}`,
        );
        // Each writer's clock starts before the parent observed all attempts
        // and before the lock was released, so it includes most of the hold.
        // This is a loose sanity bound, not a timing race: the lock is held for
        // 800ms and the assertion is far below that.
        assert.ok(result.durationMs >= 200, `writer should have waited for the lock, durationMs=${result.durationMs}`);
      }

      const expectedTotal = writerCount * perWriter;
      const { snapshot } = await assertLedger(h, { sessions: { [sessionId]: expectedTotal }, expectedTotal });
      assert.equal(snapshot.events.length, expectedTotal);
      assert.equal(new Set(snapshot.events.map((row) => row.event_id)).size, expectedTotal);
    } finally {
      await h.cleanup();
    }
  });

  test('SIGKILL inside an open transaction rolls the event back and a fresh writer continues the chain', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });
      const sessionId = 'mp-kill-inside';
      const triggerName = 'kavach_mp_pause_trigger';

      const baseline = await h.run({
        ...writerDefaults('baseline'),
        sessionId,
        count: 2,
      });
      assert.deepEqual(baseline.results.map((outcome) => outcome.status), ['inserted', 'inserted']);
      assert.deepEqual(baseline.results.map((outcome) => outcome.eventSeq), [1, 2]);
      const baselineLedger = await assertLedger(h, { sessions: { [sessionId]: 2 }, expectedTotal: 2 });
      const baselineHead = baselineLedger.lastBySession.get(sessionId);

      const marker = h.file('paused.inside');
      const ready = h.file('pause.ready');
      const start = h.file('pause.go');
      const uncommittedEvent = explicitEvent(
        sessionId,
        'kill-inside',
        'agent-kill-inside',
        {
          operation: 'fs.write',
          decision: 'ALLOW',
          note: 'killed inside the transaction',
          resource: { type: 'path', value: '/workspace/kill/inside.txt' },
        },
        1_700_000_200_000,
      );
      const paused = h.spawn({
        mode: 'pause-inside',
        triggerName,
        event: uncommittedEvent,
        markerFile: marker,
        readyFile: ready,
        startFile: start,
      });

      await h.waitFile(ready, 'pause-inside worker ready');
      fs.writeFileSync(start, 'go');
      await h.waitFile(marker, 'AFTER INSERT trigger pause');
      const pausedMarker = readJson(marker);
      assert.equal(pausedMarker.eventId, 'kill-inside');
      assert.equal(paused.child.exitCode, null, 'worker must be alive and blocked inside the transaction');
      assert.equal(paused.child.signalCode, null);

      const killed = await h.kill(paused);
      assert.equal(killed.wasAlive, true, 'SIGKILL must be delivered to a live producer');
      assert.equal(killed.exit.signal, 'SIGKILL', `expected SIGKILL death, got code=${killed.exit.code} signal=${killed.exit.signal}`);
      assert.equal(h.readResult(paused), null, 'a worker killed at the trigger cannot have written a completion result');

      // The trigger and its custom function belonged to the killed connection's
      // schema setup; remove the persisted trigger before further writes. This
      // DDL is also the first connection to touch the WAL after the crash, so it
      // exercises SQLite's crash recovery; a busy/locked failure here is itself
      // evidence of a problem.
      dropTrigger(h.dbPath, triggerName);

      // Observed outcome, not an assumption: the paused row and its metadata
      // are both absent, and the chain is exactly the two committed baseline rows.
      const afterKill = await assertLedger(h, { sessions: { [sessionId]: 2 }, expectedTotal: 2 });
      assert.equal(afterKill.snapshot.events.some((row) => row.event_id === 'kill-inside'), false, 'uncommitted row must be gone');
      assert.equal(afterKill.snapshot.events.some((row) => row.event_seq === 3), false, 'no sequence 3 row after interruption');
      assert.equal(afterKill.lastBySession.get(sessionId).event_seq, baselineHead.event_seq);
      assert.equal(afterKill.lastBySession.get(sessionId).event_hash, baselineHead.event_hash);
      assert.equal(afterKill.snapshot.events[0].event_id, 'baseline-0');
      assert.equal(afterKill.snapshot.events[1].event_id, 'baseline-1');

      const post = await h.run({
        ...writerDefaults('post-kill'),
        sessionId,
        count: 1,
      });
      assert.equal(post.results.length, 1);
      assert.equal(post.results[0].status, 'inserted', JSON.stringify(post.results[0]));
      assert.equal(post.results[0].eventSeq, 3, 'the fresh writer reuses the sequence the rolled-back append attempted');

      const final = await assertLedger(h, { sessions: { [sessionId]: 3 }, expectedTotal: 3 });
      const postRow = final.snapshot.events.find((row) => row.event_id === 'post-kill-0');
      assert.ok(postRow, 'post-crash event present');
      assert.equal(postRow.prev_hash, baselineHead.event_hash, 'post-crash event chains to the pre-crash head');
      assert.equal(final.snapshot.events.some((row) => row.event_id === 'kill-inside'), false, 'rolled-back event never appears');
    } finally {
      await h.cleanup();
    }
  });

  test('SIGKILL after commit leaves every committed event durable and verifiable', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });
      const sessionId = 'mp-kill-after';

      const ready = h.file('committed.ready');
      const start = h.file('committed.go');
      const hold = h.file('committed.hold');
      const worker = h.spawn({
        ...writerDefaults('committed'),
        mode: 'crash-after-commit',
        sessionId,
        count: 3,
        readyFile: ready,
        startFile: start,
        holdFile: hold,
      });

      await h.waitFile(ready, 'crash-after-commit worker ready');
      fs.writeFileSync(start, 'go');
      await h.waitFile(hold, 'worker holding after commit');

      const committed = h.readResult(worker);
      assert.ok(committed, 'worker must record the committed events before holding');
      assert.equal(committed.results.length, 3);
      assert.deepEqual(committed.results.map((outcome) => outcome.status), ['inserted', 'inserted', 'inserted']);
      assert.deepEqual(committed.results.map((outcome) => outcome.eventSeq), [1, 2, 3]);
      assert.equal(committed.committed.length, 3);
      assert.equal(worker.child.exitCode, null, 'worker must still be alive when SIGKILL is sent');
      assert.equal(worker.child.signalCode, null);

      const killed = await h.kill(worker);
      assert.equal(killed.wasAlive, true);
      assert.equal(killed.exit.signal, 'SIGKILL');

      // Every event the worker reported as committed, and nothing partial, is
      // present after the immediate SIGKILL.
      const afterKill = await assertLedger(h, { sessions: { [sessionId]: 3 }, expectedTotal: 3 });
      assert.deepEqual(
        afterKill.snapshot.events.map((row) => row.event_id),
        committed.results.map((outcome) => outcome.eventId),
        'all committed rows survive in commit order',
      );
      assert.equal(afterKill.lastBySession.get(sessionId).event_seq, 3);
      const committedHead = afterKill.lastBySession.get(sessionId);

      const post = await h.run({
        ...writerDefaults('after-crash'),
        sessionId,
        count: 1,
      });
      assert.equal(post.results.length, 1);
      assert.equal(post.results[0].status, 'inserted', JSON.stringify(post.results[0]));
      assert.equal(post.results[0].eventSeq, 4);

      const final = await assertLedger(h, { sessions: { [sessionId]: 4 }, expectedTotal: 4 });
      assert.equal(
        final.snapshot.events.find((row) => row.event_id === 'after-crash-0').prev_hash,
        committedHead.event_hash,
        'post-crash event links to the committed head',
      );
    } finally {
      await h.cleanup();
    }
  });

  test('SIGKILL during a live stream preserves committed events and leaves no partial transaction', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      await h.run({ mode: 'init' });
      const sessionId = 'mp-kill-live';

      const ready = h.file('live.ready');
      const start = h.file('live.go');
      const progressFile = h.file('live.progress.json');
      const worker = h.spawn({
        ...writerDefaults('live'),
        mode: 'stream',
        sessionId,
        readyFile: ready,
        startFile: start,
        progressFile,
      });

      await h.waitFile(ready, 'stream worker ready');
      fs.writeFileSync(start, 'go');

      // The worker appends indefinitely, so the kill cannot land after it has
      // already finished. Wait until at least a few commits have been observed
      // through its progress journal, then SIGKILL it mid-run.
      const beforeKill = await waitFor(() => {
        const progress = readJson(progressFile);
        return progress && progress.committed >= 5 ? progress : null;
      }, { timeoutMs: 20_000, label: 'at least 5 observed commits from the stream worker' });
      assert.ok(beforeKill.committed >= 5);
      assert.equal(worker.child.exitCode, null, 'stream worker must still be running when SIGKILL is sent');
      assert.equal(worker.child.signalCode, null);

      const killed = await h.kill(worker);
      assert.equal(killed.wasAlive, true);
      assert.equal(killed.exit.signal, 'SIGKILL');

      const observed = readJson(progressFile);
      assert.ok(observed, 'progress journal must be readable after the kill');
      assert.ok(observed.committed >= 5, 'progress observed before the kill must persist');
      assert.equal(observed.pid, worker.child.pid);

      // Inspect the database as the next connection would: recovery of the
      // interrupted writer's WAL happens here. Every event the worker journalled
      // as committed must exist; at most the one commit that could have landed
      // between the last journal write and the SIGKILL may be extra.
      const snapshot = snapshotDatabase(h.dbPath);
      const storedCount = snapshot.events.length;
      assert.ok(storedCount >= observed.committed, `observed ${observed.committed} commits but only ${storedCount} rows stored`);
      assert.ok(
        storedCount - observed.committed <= 1,
        `at most one committed-but-unjournalled row is possible, observed ${observed.committed}, stored ${storedCount}`,
      );
      assert.equal(storedCount > 0, true);
      for (const eventId of observed.eventIds) {
        assert.ok(
          snapshot.events.some((row) => row.event_id === eventId),
          `journalled committed event ${eventId} is missing after SIGKILL`,
        );
      }

      // Single sequential writer: the stored prefix must be exactly live-0..N-1
      // with contiguous global seqs and no gaps from an in-flight transaction.
      assert.deepEqual(
        snapshot.events.map((row) => row.event_id),
        Array.from({ length: storedCount }, (_, index) => `live-${index}`),
        'surviving rows must be an unbroken prefix of the stream',
      );
      assertGlobalLedger(snapshot, storedCount);
      assertSessionLinks(snapshot, sessionId, storedCount);
      const last = assertHeadAndRegistry(snapshot, sessionId, storedCount);
      const verification = await verifyFresh(h, [sessionId]);
      assertVerified(verification[sessionId], {
        sessionId,
        expectedCount: storedCount,
        expectedLastSeq: last.event_seq,
        expectedHeadHash: last.event_hash,
      });

      const post = await h.run({
        ...writerDefaults('after-live-kill'),
        sessionId,
        count: 1,
      });
      assert.equal(post.results.length, 1);
      assert.equal(post.results[0].status, 'inserted', JSON.stringify(post.results[0]));
      assert.equal(post.results[0].eventSeq, storedCount + 1, 'fresh writer continues immediately after the surviving prefix');

      const final = await assertLedger(h, {
        sessions: { [sessionId]: storedCount + 1 },
        expectedTotal: storedCount + 1,
      });
      assert.equal(
        final.snapshot.events.find((row) => row.event_id === 'after-live-kill-0').prev_hash,
        last.event_hash,
      );
    } finally {
      await h.cleanup();
    }
  });

  // -------------------------------------------------------------------------
  // Initialization races: these scenarios do not run an init worker first.
  // -------------------------------------------------------------------------

  test('opening a rollback-journal ledger during a transient write lock retries and then succeeds', { timeout: TEST_TIMEOUT }, async () => {
    const h = createHarness();
    try {
      // A brand-new KAVACH_HOME: an empty database still in rollback-journal
      // mode. Giving the writer a write lock before its first open is the
      // deterministic form of the cold-start WAL-conversion race.
      const initialMode = queryDatabase(
        h.dbPath,
        (db) => db.prepare('PRAGMA journal_mode').get().journal_mode,
      );
      assert.equal(initialMode, 'delete', 'precondition: a brand-new database starts in rollback-journal mode');
      assert.ok(fs.statSync(h.dbPath).isFile(), 'precondition: the database file exists');

      const lockReady = h.file('lock.ready');
      const lockStart = h.file('lock.go');
      const lockHeld = h.file('lock.held');
      const lockRelease = h.file('lock.release');
      const locker = h.spawn({
        mode: 'locker',
        readyFile: lockReady,
        startFile: lockStart,
        heldFile: lockHeld,
        releaseFile: lockRelease,
        rollbackOnRelease: true,
      });
      await h.waitFile(lockReady, 'lock holder ready');
      fs.writeFileSync(lockStart, 'go');
      await h.waitFile(lockHeld, 'BEGIN IMMEDIATE held');

      const sessionId = 'mp-open-under-lock';
      const writer = h.spawn({
        ...writerDefaults('open-lock'),
        sessionId,
        count: 3,
        busyTimeout: 50,
        busyRetries: 200,
        openAttemptFile: h.file('writer.open-attempt'),
        readyFile: h.file('writer.ready'),
        startFile: h.file('writer.go'),
      });
      // openAttemptFile is written immediately before open(); the write lock is
      // still held at that point.
      await h.waitFile(writer.config.openAttemptFile, 'writer about to call open()');

      // Keep the transaction held across the writer's first open attempt. The
      // current open() issues PRAGMA journal_mode = WAL once and dies here;
      // a retrying open() simply waits until the lock is released below.
      await delay(250);
      assert.equal(locker.child.exitCode, null, 'lock holder must remain alive while holding the transaction');
      assert.equal(locker.child.signalCode, null);

      fs.writeFileSync(lockRelease, 'release');
      const lockerExit = await h.awaitExit(locker);
      assert.equal(lockerExit.code, 0, workerFailure(locker, lockerExit));

      const opened = await waitForFileOrExit(
        h,
        writer,
        writer.config.readyFile,
        'writer ready after the transient lock was released',
      );
      if (opened.status !== 'file') {
        assert.fail(
          'a writer could not open a brand-new ledger while another connection held a write transaction; '
          + 'open() must retry the WAL conversion instead of failing the process\n'
          + workerFailure(writer, opened.exit),
        );
      }
      assert.equal(writer.child.exitCode, null, 'writer must be alive at the start barrier');
      fs.writeFileSync(writer.config.startFile, 'go');

      const result = await awaitWriter(h, writer);
      assert.equal(result.results.length, 3);
      assert.deepEqual(result.results.map((outcome) => outcome.status), ['inserted', 'inserted', 'inserted']);
      assert.deepEqual(result.results.map((outcome) => outcome.eventSeq), [1, 2, 3]);

      await assertLedger(h, { sessions: { [sessionId]: 3 }, expectedTotal: 3 });
    } finally {
      await h.cleanup();
    }
  });

  test('simultaneous cold start of a fresh ledger serializes WAL conversion and initialization', { timeout: TEST_TIMEOUT }, async () => {
    const rounds = 4;
    const writerCount = 3;
    const eventsPerWriter = 5;

    for (let round = 0; round < rounds; round += 1) {
      const h = createHarness();
      try {
        const sessionId = `mp-cold-start-${round}`;
        const preOpenGo = h.file('pre-open.go');
        const appendGo = h.file('append.go');
        const writers = Array.from({ length: writerCount }, (_, index) => {
          const writerId = `cold${round}w${index}`;
          return h.spawn({
            ...writerDefaults(writerId),
            sessionId,
            count: eventsPerWriter,
            // The initialization window is short. These bounds let a correct
            // open() retry through it and let SQLite wait on schema locks.
            busyTimeout: 500,
            busyRetries: 100,
            preOpenReadyFile: h.file(`pre-open-ready-${index}`),
            preOpenStartFile: preOpenGo,
            readyFile: h.file(`ready-${index}`),
            startFile: appendGo,
          });
        });

        // Barrier #1: every process is poised to call open(), but none has
        // touched the database yet. The parent then releases them together.
        const preOpen = await Promise.all(writers.map((record, index) => (
          waitForFileOrExit(h, record, record.config.preOpenReadyFile, `cold writer ${index} at the pre-open barrier`)
        )));
        const earlyExits = [];
        writers.forEach((record, index) => {
          if (preOpen[index].status !== 'file') earlyExits.push(workerFailure(record, preOpen[index].exit));
        });
        assert.equal(
          earlyExits.length,
          0,
          `cold-start round ${round + 1}/${rounds}: workers exited before the pre-open barrier\n${earlyExits.join('\n---\n')}`,
        );
        for (const record of writers) {
          assert.equal(record.child.exitCode, null, 'every cold starter must be alive at the pre-open barrier');
          assert.equal(record.child.signalCode, null);
        }
        assert.equal(new Set(writers.map((record) => record.child.pid)).size, writerCount, 'each cold starter is a distinct process');
        assert.equal(fs.existsSync(h.dbPath), false, 'precondition: no process has created the database yet');
        fs.writeFileSync(preOpenGo, 'go');

        // Barrier #2: wait for each process to report either a successful first
        // open or an exit. With no prior init worker, these opens race on the
        // WAL conversion and then on schema creation/additive migration.
        const opened = await Promise.all(writers.map((record, index) => (
          waitForFileOrExit(h, record, record.config.readyFile, `cold writer ${index} ready after first open`)
        )));

        // Release the append barrier even if some opens failed, so surviving
        // workers finish and the failure can be reported with full diagnostics.
        fs.writeFileSync(appendGo, 'go');
        const exits = await Promise.all(writers.map((record) => h.awaitExit(record, 10_000)));

        const failures = [];
        let openedCount = 0;
        writers.forEach((record, index) => {
          if (opened[index].status === 'file') openedCount += 1;
          if (opened[index].status !== 'file' || exits[index].code !== 0) {
            failures.push(workerFailure(record, exits[index]));
          }
        });
        assert.equal(
          failures.length,
          0,
          `cold-start round ${round + 1}/${rounds}: ${writerCount - openedCount}/${writerCount} writers failed to open a brand-new database (WAL conversion and/or initialization raced)\n${failures.join('\n---\n')}`,
        );

        const results = writers.map((record) => h.readResult(record));
        const statuses = [];
        const eventIds = [];
        results.forEach((result, index) => {
          assert.ok(result, `cold writer ${index} produced no result`);
          assert.deepEqual(
            result.results.map((outcome) => outcome.status),
            Array(eventsPerWriter).fill('inserted'),
            `cold writer ${index} statuses`,
          );
          for (const outcome of result.results) {
            statuses.push(outcome.status);
            eventIds.push(outcome.eventId);
          }
        });
        assert.equal(statuses.length, writerCount * eventsPerWriter);
        assert.equal(
          new Set(eventIds).size,
          writerCount * eventsPerWriter,
          'every cold-start event id must be unique across processes',
        );

        await assertLedger(h, {
          sessions: { [sessionId]: writerCount * eventsPerWriter },
          expectedTotal: writerCount * eventsPerWriter,
        });
      } finally {
        await h.cleanup();
      }
    }
  });

  test('concurrent opens of a pre-v2 ledger serialize the additive schema migration', { timeout: TEST_TIMEOUT }, async () => {
    const rounds = 5;
    const writerCount = 10;
    const eventsPerWriter = 2;
    const v1Columns = [
      'event_id', 'event_seq', 'session_id', 'event_type', 'timestamp_ns',
      'actor_type', 'actor_id', 'payload_json', 'prev_hash', 'event_hash', 'created_at',
    ];

    for (let round = 0; round < rounds; round += 1) {
      const h = createHarness();
      try {
        // Create the normal schema, then strip it back to v1. This is the state
        // left by a KAVACH version predating events.schema_version and the v2
        // columns, so the only initialization race left is additive migration.
        await h.run({ mode: 'init' });
        const downgrade = await h.run({ mode: 'downgrade-v1' });
        assert.equal(downgrade.journalMode, 'wal', 'precondition: the old ledger is already in WAL mode');
        assert.equal(downgrade.v2IndexPresent, false, 'precondition: the v2 index is absent');
        assert.deepEqual(downgrade.columns, v1Columns, 'precondition: the ledger has only the v1 events columns');

        const sessionId = `mp-migrate-${round}`;
        const preOpenGo = h.file('pre-open.go');
        const appendGo = h.file('append.go');
        const writers = Array.from({ length: writerCount }, (_, index) => {
          const writerId = `mig${round}w${index}`;
          return h.spawn({
            ...writerDefaults(writerId),
            sessionId,
            count: eventsPerWriter,
            // Migration runs under a write lock in a correct open(); these
            // bounds let every opener take its turn.
            busyTimeout: 500,
            busyRetries: 100,
            preOpenReadyFile: h.file(`pre-open-ready-${index}`),
            preOpenStartFile: preOpenGo,
            readyFile: h.file(`ready-${index}`),
            startFile: appendGo,
          });
        });

        const preOpen = await Promise.all(writers.map((record, index) => (
          waitForFileOrExit(h, record, record.config.preOpenReadyFile, `migrating writer ${index} at the pre-open barrier`)
        )));
        const earlyExits = [];
        writers.forEach((record, index) => {
          if (preOpen[index].status !== 'file') earlyExits.push(workerFailure(record, preOpen[index].exit));
        });
        assert.equal(
          earlyExits.length,
          0,
          `migration round ${round + 1}/${rounds}: workers exited before the pre-open barrier\n${earlyExits.join('\n---\n')}`,
        );
        assert.equal(new Set(writers.map((record) => record.child.pid)).size, writerCount, 'each opener is a distinct process');
        fs.writeFileSync(preOpenGo, 'go');

        // Every opener now reads the v1 column list and may try to ALTER TABLE.
        const opened = await Promise.all(writers.map((record, index) => (
          waitForFileOrExit(h, record, record.config.readyFile, `migrating writer ${index} ready after open`)
        )));

        fs.writeFileSync(appendGo, 'go');
        const exits = await Promise.all(writers.map((record) => h.awaitExit(record, 10_000)));

        const failures = [];
        let openedCount = 0;
        writers.forEach((record, index) => {
          if (opened[index].status === 'file') openedCount += 1;
          if (opened[index].status !== 'file' || exits[index].code !== 0) {
            failures.push(workerFailure(record, exits[index]));
          }
        });
        assert.equal(
          failures.length,
          0,
          `migration round ${round + 1}/${rounds}: ${writerCount - openedCount}/${writerCount} openers failed during additive migration\n${failures.join('\n---\n')}`,
        );

        for (let index = 0; index < writers.length; index += 1) {
          const result = h.readResult(writers[index]);
          assert.ok(result, `migrating writer ${index} produced no result`);
          assert.deepEqual(
            result.results.map((outcome) => outcome.status),
            Array(eventsPerWriter).fill('inserted'),
            `migrating writer ${index} statuses`,
          );
        }

        await assertLedger(h, {
          sessions: { [sessionId]: writerCount * eventsPerWriter },
          expectedTotal: writerCount * eventsPerWriter,
        });
      } finally {
        await h.cleanup();
      }
    }
  });
});
