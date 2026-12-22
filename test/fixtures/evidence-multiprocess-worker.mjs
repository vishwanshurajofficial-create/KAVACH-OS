// Child-process worker for test/evidence/evidence-multiprocess.test.js.
//
// Every scenario in the P2-2 multiprocess suite is executed by real, independent
// Node processes. Each worker opens its own KavachCore (and therefore its own
// FlightRecorder/SQLite connection) or, for the lock holder, a raw connection.
// Nothing about the evidence store is shared in memory between workers.
//
// The parent test process communicates through JSON config (KAVACH_MP_WORKER)
// and marker files. Marker files give the suite an explicit start barrier and
// deterministic crash hooks:
//
//   preOpenReadyFile append only: written before the database is opened (cold start)
//   preOpenStartFile append only: the parent writes this to release all cold starters together
//   openAttemptFile  append only: written immediately before openCore(); lets the parent
//                    time lock release while this process is provably trying to open
//   readyFile   written after this worker has opened the database and is ready
//   startFile   the parent writes this to release the start barrier
//   heldFile    locker only: written while BEGIN IMMEDIATE is held
//   attemptFile written immediately before the worker's first append
//   progressFile updated after every append (used by the SIGKILL mid-run test)
//   markerFile  pause-inside only: written from inside an AFTER INSERT trigger
//
// Exit code 0 and a result file are the normal completion contract. A worker
// that is expected to be SIGKILLed (pause-inside, crash-after-commit, stream)
// never writes a normal completion result.

'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { KavachCore } from '../../src/core/kavach-core.js';

const PSK = 'synthetic-multiprocess-evidence-psk-0123456789';
const config = JSON.parse(process.env.KAVACH_MP_WORKER || '{}');

function writeJsonAtomic(file, value) {
  if (!file) return;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(value));
  fs.renameSync(temp, file);
}

function signal(file, value) {
  if (!file) return;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (typeof value === 'string' || Buffer.isBuffer(value)) {
    fs.writeFileSync(file, value);
  } else {
    fs.writeFileSync(file, JSON.stringify({ pid: process.pid, ...(value || {}) }));
  }
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function waitForFile(file, label = path.basename(file), timeoutMs = config.waitTimeoutMs || 30000) {
  if (!file) return;
  const deadline = Date.now() + timeoutMs;
  while (!fs.existsSync(file)) {
    if (Date.now() > deadline) {
      throw new Error(`worker timed out waiting for ${label} (${file})`);
    }
    sleepSync(5);
  }
}

function openCore() {
  const core = new KavachCore({
    workspaceRoot: config.workspaceRoot || path.dirname(config.dbPath),
    dbPath: config.dbPath,
    psk: PSK,
    busyTimeout: config.busyTimeout,
    busyRetries: config.busyRetries,
  });
  core.recorder.open();
  return core;
}

// Modes that exercise opening the database itself (cold start / open under a
// held lock) can announce the attempt and synchronise before calling open().
function openWithBarrier() {
  if (config.openAttemptFile) signal(config.openAttemptFile);
  if (config.preOpenReadyFile) {
    signal(config.preOpenReadyFile);
    waitForFile(config.preOpenStartFile, 'pre-open barrier');
  }
  return openCore();
}

// An append is made through KavachCore's public ingestEvent handler, not by
// reaching into FlightRecorder. This is the same path an adapter's evidence
// takes once it has crossed the Core boundary.
async function ingest(core, entry) {
  const params = {
    sessionId: entry.sessionId ?? config.sessionId,
    eventType: entry.eventType ?? config.eventType ?? 'tool.start',
    eventId: entry.eventId,
    actorType: entry.actorType ?? config.actorType ?? 'agent',
    actorId: entry.actorId ?? config.actorId ?? 'mp-worker',
    timestampNs: entry.timestampNs ?? config.timestampNs ?? 1_700_000_000_000,
    payload: entry.payload ?? {},
  };
  const result = await core.ipcServer.handler('ingestEvent', params);
  return { eventId: entry.eventId, sessionId: params.sessionId, ...result };
}

function makeGeneratedEvent(n) {
  const prefix = config.prefix || `${config.writerId || 'w'}-event`;
  const actorId = config.actorId || config.writerId || 'mp-worker';
  return {
    eventId: `${prefix}-${n}`,
    sessionId: config.sessionId,
    eventType: config.eventType || 'tool.start',
    actorType: 'agent',
    actorId,
    timestampNs: Number(config.timestampBase || 1_700_000_000_000) + n,
    payload: {
      writer: actorId,
      index: n,
      operation: 'fs.read',
      decision: 'ALLOW',
      resource: { type: 'path', value: `/workspace/${prefix}/${n}.txt` },
    },
  };
}

function eventsForThisWorker() {
  if (Array.isArray(config.events)) return config.events;
  const count = Number(config.count || 0);
  const start = Number(config.startIndex || 0);
  return Array.from({ length: count }, (_, index) => makeGeneratedEvent(start + index));
}

// Signals readiness and then blocks until the parent opens the barrier. Every
// writer in the barrier scenario therefore reaches its first ingest only after
// all of the other writers have opened the database.
function passBarrier() {
  signal(config.readyFile);
  waitForFile(config.startFile, 'start barrier');
  if (config.attemptFile) signal(config.attemptFile);
}

function writeResult(value) {
  writeJsonAtomic(config.resultFile, { pid: process.pid, ...value });
}

async function appendMode() {
  const core = openWithBarrier();
  try {
    passBarrier();
    const events = eventsForThisWorker();
    const startedAt = performance.now();
    const results = [];
    for (const entry of events) {
      const result = await ingest(core, entry);
      results.push(result);
      if (config.progressFile) {
        const inserted = results.filter((r) => r.status === 'inserted');
        writeJsonAtomic(config.progressFile, {
          pid: process.pid,
          committed: inserted.length,
          eventIds: inserted.map((r) => r.eventId),
          results,
        });
      }
    }
    writeResult({ results, durationMs: performance.now() - startedAt });
  } finally {
    core.recorder.close();
  }
}

// Appends forever until the parent SIGKILLs it. There is no completion path,
// so the mid-run kill in the suite cannot degenerate into "the worker had
// already finished".
async function streamMode() {
  const core = openCore();
  passBarrier();
  const committedIds = [];
  for (let index = 0; ; index += 1) {
    const entry = makeGeneratedEvent(index);
    const result = await ingest(core, entry);
    if (result.status !== 'inserted') {
      writeResult({ failedAt: index, result });
      throw new Error(`stream append ${entry.eventId} returned ${result.status}: ${result.error || ''}`);
    }
    committedIds.push(entry.eventId);
    writeJsonAtomic(config.progressFile, {
      pid: process.pid,
      committed: committedIds.length,
      eventIds: committedIds,
      lastSeq: result.eventSeq,
    });
  }
}

// Holds a write transaction in a separate connection so the suite can prove
// busy handling without racing a timer inside the writer.
async function lockerMode() {
  const db = new DatabaseSync(config.dbPath, { timeout: 10000 });
  db.exec('PRAGMA busy_timeout = 10000');
  try {
    signal(config.readyFile);
    waitForFile(config.startFile, 'lock start barrier');
    db.exec('BEGIN IMMEDIATE');
    signal(config.heldFile);
    waitForFile(config.releaseFile, 'lock release');
    if (config.rollbackOnRelease) db.exec('ROLLBACK');
    else db.exec('COMMIT');
    writeResult({ ok: true, released: true });
  } finally {
    db.close();
  }
}

// Appends through KavachCore while an AFTER INSERT trigger calls a JavaScript
// function that blocks inside the open transaction. The row has been written
// to the events table by the time markerFile exists, but hash_head,
// session_registry and COMMIT have not run. SIGKILL here must roll the whole
// transaction back.
async function pauseInsideMode() {
  const core = openCore();
  const event = config.event;
  const triggerName = config.triggerName || 'kavach_mp_pause_trigger';
  core.recorder.db.function('kavach_mp_pause', () => {
    signal(config.markerFile, { eventId: event.eventId });
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60000);
    return 0;
  });
  const eventIdLiteral = String(event.eventId).replaceAll("'", "''");
  core.recorder.db.exec(`
    CREATE TRIGGER ${triggerName}
    AFTER INSERT ON events
    WHEN NEW.event_id = '${eventIdLiteral}'
    BEGIN
      SELECT kavach_mp_pause();
    END;
  `);
  passBarrier();
  const result = await ingest(core, event);
  // Reaching this line means the parent did not kill the worker while it was
  // paused: the transaction went on to commit. Record that so the parent can
  // report the wrong observation instead of mistaking it for a passing crash.
  writeResult({ unexpected: true, result });
  core.recorder.close();
  throw new Error(`event ${event.eventId} committed without being killed inside the transaction`);
}

// Appends and commits a known set of events, records them, then stays alive
// until the parent SIGKILLs it. Used to prove a committed event survives an
// immediate process crash.
async function crashAfterCommitMode() {
  const core = openCore();
  try {
    passBarrier();
    const events = eventsForThisWorker();
    const results = [];
    for (const entry of events) results.push(await ingest(core, entry));
    writeResult({ results, committed: results.filter((r) => r.status === 'inserted').map((r) => r.eventId) });
    signal(config.holdFile, { results });
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60000);
  } finally {
    core.recorder.close();
  }
}

// Simulates a ledger created before schema v2: drops the v2 index and columns
// from a freshly initialized database, leaving exactly the v1 events table.
// This lets the simultaneous-upgrade scenarios exercise the additive migration
// race without the WAL-conversion race masking it.
async function downgradeV1Mode() {
  const db = new DatabaseSync(config.dbPath, { timeout: 10000 });
  db.exec('PRAGMA busy_timeout = 10000');
  try {
    db.exec('DROP INDEX IF EXISTS idx_events_session_client');
    const before = db.prepare('PRAGMA table_info(events)').all().map((column) => column.name);
    for (const name of ['schema_version', 'session_seq', 'record_json', 'client_event_id']) {
      if (before.includes(name)) db.exec(`ALTER TABLE events DROP COLUMN ${name}`);
    }
    const columns = db.prepare('PRAGMA table_info(events)').all().map((column) => column.name);
    const journalMode = db.prepare('PRAGMA journal_mode').get().journal_mode;
    const v2IndexPresent = db.prepare(
      "SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'index' AND name = 'idx_events_session_client'",
    ).get().count > 0;
    writeResult({ ok: true, columns, journalMode, v2IndexPresent });
  } finally {
    db.close();
  }
}

async function verifyMode() {
  const core = openCore();
  try {
    const sessions = {};
    for (const sessionId of config.sessions || []) {
      const count = await core.ipcServer.handler('countEvents', { sessionId });
      const events = await core.ipcServer.handler('getEvents', { sessionId, limit: 1000, offset: 0 });
      const head = await core.ipcServer.handler('getHead', { sessionId });
      // Run verification last so the state describes the database after every
      // read in this fresh process has completed.
      const verify = await core.ipcServer.handler('verifyChain', { sessionId });
      sessions[sessionId] = { count: count.count, events: events.events, head, verify };
    }
    writeResult({ sessions });
  } finally {
    core.recorder.close();
  }
}

async function main() {
  switch (config.mode) {
    case 'init': {
      const core = openCore();
      core.recorder.close();
      writeResult({ ok: true });
      return;
    }
    case 'append':
      return appendMode();
    case 'stream':
      return streamMode();
    case 'locker':
      return lockerMode();
    case 'pause-inside':
      return pauseInsideMode();
    case 'crash-after-commit':
      return crashAfterCommitMode();
    case 'verify':
      return verifyMode();
    case 'downgrade-v1':
      return downgradeV1Mode();
    default:
      throw new Error(`unknown multiprocess worker mode: ${String(config.mode)}`);
  }
}

main().catch((err) => {
  try {
    writeResult({ error: err && err.message, stack: err && err.stack });
  } catch (_) { /* the parent also sees the non-zero exit and stderr */ }
  process.stderr.write(`[mp-worker ${String(config.mode)}] ${err && err.stack ? err.stack : String(err)}\n`);
  process.exitCode = 1;
});
