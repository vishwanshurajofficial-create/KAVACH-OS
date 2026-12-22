// Session listing projection: the union across evidence rows, hash heads and
// both authoritative metadata tables. A session the Core knows about must be
// listable even when it has no events, no hash_head row, or only v2 metadata.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-projection-'));
// config.mjs snapshots the env at import; point it somewhere harmless first and
// switch config.dbPath per case below.
process.env.KAVACH_DB_PATH = path.join(dir, 'initial.db');
const { config } = await import('../bridge/config.mjs');
const { listSessions, summarise } = await import('../bridge/projection.mjs');

const EVENTS = `
  CREATE TABLE events (
    event_seq INTEGER NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  )
`;
const HASH_HEAD = `
  CREATE TABLE hash_head (
    session_id TEXT PRIMARY KEY,
    head_seq INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )
`;
const REGISTRY = `
  CREATE TABLE session_registry (
    session_id TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL DEFAULT 0,
    head_seq INTEGER,
    head_hash TEXT,
    actor_type TEXT,
    actor_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )
`;
const EVIDENCE_SESSIONS = `
  CREATE TABLE evidence_sessions (
    session_id TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL,
    v2_count INTEGER NOT NULL DEFAULT 0,
    genesis_hash TEXT NOT NULL,
    v2_genesis_hash TEXT,
    head_seq INTEGER NOT NULL,
    head_event_id TEXT NOT NULL,
    head_hash TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    terminal_event_id TEXT,
    terminal_hash TEXT,
    updated_at TEXT NOT NULL
  )
`;

function makeStore(name, { tables = [EVENTS, HASH_HEAD, REGISTRY, EVIDENCE_SESSIONS], seed = '' } = {}) {
  const file = path.join(dir, name);
  const db = new DatabaseSync(file);
  for (const table of tables) db.exec(table);
  if (seed) db.exec(seed);
  db.close();
  return file;
}

function use(file) {
  config.dbPath = file;
  return listSessions();
}

function summary() {
  return summarise();
}

function event(seq, session, type, ns, createdAt) {
  return `INSERT INTO events (event_seq, session_id, event_type, timestamp_ns, payload_json, created_at)
          VALUES (${seq}, '${session}', '${type}', ${ns}, '{"decision":"allow"}', '${createdAt}');`;
}

function registry(session, count, headSeq, headHash, actorType, actorId, createdAt, updatedAt) {
  return `INSERT INTO session_registry
          (session_id, event_count, head_seq, head_hash, actor_type, actor_id, created_at, updated_at)
          VALUES ('${session}', ${count}, ${headSeq === null ? 'NULL' : headSeq},
                  ${headHash === null ? 'NULL' : `'${headHash}'`},
                  ${actorType === null ? 'NULL' : `'${actorType}'`},
                  ${actorId === null ? 'NULL' : `'${actorId}'`},
                  '${createdAt}', '${updatedAt}');`;
}

function head(session, seq, hash, updatedAt) {
  return `INSERT INTO hash_head (session_id, head_seq, head_hash, updated_at)
          VALUES ('${session}', ${seq}, '${hash}', '${updatedAt}');`;
}

// --- mixed store -----------------------------------------------------------

const mixed = makeStore('mixed.db', {
  seed: [
    // Ordinary v1 session: events, head row, registry row.
    event(1, 's-event', 'action.requested', 1700000000000000000, '2026-12-19 09:00:00'),
    event(2, 's-event', 'action.allowed', 1700000000001000000, '2026-12-19 09:00:00'),
    head('s-event', 2, 'hash-event-2', '2026-12-19 09:00:00'),
    registry('s-event', 2, 2, 'hash-event-2', 'agent', 'claude', '2026-12-19 08:59:00', '2026-12-19 09:00:00'),

    // Registered with zero events: listable, verified as `empty`.
    registry('s-registry-only', 0, null, null, 'agent', 'kilo', '2026-12-18 23:00:00', '2026-12-19 11:00:00'),

    // Registry records a head, but no hash_head row and no events remain.
    registry('s-registry-head', 3, 3, 'registry-head-hash', 'agent', 'kilo', '2026-12-18 22:00:00', '2026-12-19 08:00:00'),

    // hash_head row with no registry and no events.
    head('s-hash-head', 5, 'hashhead-only-hash', '2026-12-19 07:00:00'),

    // v2 live session: evidence_sessions + rows + head, no v1 registry row.
    event(5, 's-v2-live', 'action.requested', 1700000000000000000, '2026-12-19 10:00:00'),
    event(6, 's-v2-live', 'action.allowed', 1700000000001000000, '2026-12-19 10:00:00'),
    head('s-v2-live', 2, 'v2head', '2026-12-19 10:00:00'),
    `INSERT INTO evidence_sessions
      (session_id, event_count, v2_count, genesis_hash, v2_genesis_hash, head_seq, head_event_id, head_hash, state, terminal_event_id, terminal_hash, updated_at)
      VALUES ('s-v2-live', 2, 2, 'gen', 'v2gen', 2, 'evt-2', 'v2head', 'active', NULL, NULL, '2026-12-19 10:00:00');`,

    // v2-only session known solely from evidence_sessions metadata.
    `INSERT INTO evidence_sessions
      (session_id, event_count, v2_count, genesis_hash, v2_genesis_hash, head_seq, head_event_id, head_hash, state, terminal_event_id, terminal_hash, updated_at)
      VALUES ('s-v2-meta', 4, 4, 'g2', 'v2g2', 4, 'evt-4', 'v2-meta-head', 'active', NULL, NULL, '2026-12-19 12:00:00');`,

    // Missing tail: one row present, metadata says three.
    event(3, 's-gap', 'action.requested', 1700000000000000000, '2026-12-19 06:00:00'),
    head('s-gap', 3, 'hash-gap-3', '2026-12-19 06:00:00'),
    registry('s-gap', 3, 3, 'hash-gap-3', 'agent', 'claude', '2026-12-19 05:59:00', '2026-12-19 06:00:00'),

    // Orphan event rows with no metadata at all.
    event(4, 's-orphan', 'action.requested', 1700000000000000000, '2026-12-19 05:00:00'),
  ].join('\n'),
});

test('the session listing is the union of events, hash_head, session_registry and evidence_sessions', () => {
  const result = use(mixed);
  assert.equal(result.available, true);
  assert.equal(result.code, null);

  // Newest activity first across every source.
  assert.deepEqual(
    result.sessions.map((session) => session.sessionId),
    ['s-v2-meta', 's-registry-only', 's-v2-live', 's-event', 's-registry-head', 's-hash-head', 's-gap', 's-orphan'],
  );

  const byId = new Map(result.sessions.map((session) => [session.sessionId, session]));

  const ordinary = byId.get('s-event');
  assert.equal(ordinary.events, 2);
  assert.equal(ordinary.registered, true);
  assert.equal(ordinary.registryEventCount, 2);
  assert.deepEqual(ordinary.actor, { type: 'agent', id: 'claude' });
  assert.equal(ordinary.headSource, 'hash_head');
  assert.deepEqual(ordinary.head, { headSeq: 2, headHash: 'hash-event-2', updatedAt: '2026-12-19 09:00:00' });
  assert.equal(ordinary.firstSeq, 1);
  assert.equal(ordinary.lastSeq, 2);
  assert.equal(ordinary.kinds, 2);
  assert.equal(ordinary.firstSeen, '2026-12-19 09:00:00');
  assert.equal(ordinary.lastSeen, '2026-12-19 09:00:00');
  assert.equal(ordinary.firstTimestamp, '2023-11-14T22:13:20.000Z');
  assert.equal(ordinary.lastTimestamp, '2023-11-14T22:13:20.001Z');

  const zeroEvents = byId.get('s-registry-only');
  assert.equal(zeroEvents.events, 0);
  assert.equal(zeroEvents.registered, true);
  assert.equal(zeroEvents.registryEventCount, 0);
  assert.equal(zeroEvents.head, null);
  assert.equal(zeroEvents.headSource, null);
  assert.equal(zeroEvents.firstSeq, null);
  assert.equal(zeroEvents.lastSeq, null);
  assert.equal(zeroEvents.kinds, 0);
  assert.equal(zeroEvents.firstSeen, '2026-12-18 23:00:00');
  assert.equal(zeroEvents.lastSeen, '2026-12-19 11:00:00');
  assert.deepEqual(zeroEvents.actor, { type: 'agent', id: 'kilo' });

  const registryHead = byId.get('s-registry-head');
  assert.equal(registryHead.events, 0);
  assert.equal(registryHead.registered, true);
  assert.equal(registryHead.registryEventCount, 3);
  assert.equal(registryHead.headSource, 'session_registry');
  assert.deepEqual(registryHead.head, { headSeq: 3, headHash: 'registry-head-hash', updatedAt: '2026-12-19 08:00:00' });
  assert.equal(registryHead.lastSeen, '2026-12-19 08:00:00');

  const headOnly = byId.get('s-hash-head');
  assert.equal(headOnly.events, 0);
  assert.equal(headOnly.registered, false);
  assert.equal(headOnly.registryEventCount, null);
  assert.equal(headOnly.headSource, 'hash_head');
  assert.deepEqual(headOnly.head, { headSeq: 5, headHash: 'hashhead-only-hash', updatedAt: '2026-12-19 07:00:00' });
  assert.equal(headOnly.lastSeen, '2026-12-19 07:00:00');
  assert.equal(headOnly.actor, null);

  const v2Live = byId.get('s-v2-live');
  assert.equal(v2Live.events, 2);
  assert.equal(v2Live.registered, true);
  assert.equal(v2Live.registryEventCount, 2);
  assert.equal(v2Live.headSource, 'hash_head');
  assert.equal(v2Live.head.headHash, 'v2head');
  assert.equal(v2Live.actor, null);

  const v2Meta = byId.get('s-v2-meta');
  assert.equal(v2Meta.events, 0);
  assert.equal(v2Meta.registered, true);
  assert.equal(v2Meta.registryEventCount, 4);
  assert.equal(v2Meta.headSource, 'evidence_sessions');
  assert.deepEqual(v2Meta.head, { headSeq: 4, headHash: 'v2-meta-head', updatedAt: '2026-12-19 12:00:00' });
  assert.equal(v2Meta.firstSeen, '2026-12-19 12:00:00');
  assert.equal(v2Meta.lastSeen, '2026-12-19 12:00:00');

  const gap = byId.get('s-gap');
  assert.equal(gap.events, 1);
  assert.equal(gap.registryEventCount, 3, 'expected count must exceed present rows');
  assert.equal(gap.headSource, 'hash_head');

  const orphan = byId.get('s-orphan');
  assert.equal(orphan.events, 1);
  assert.equal(orphan.registered, false);
  assert.equal(orphan.registryEventCount, null);
  assert.equal(orphan.head, null);
  assert.equal(orphan.headSource, null);
  assert.equal(orphan.firstSeq, 4);
  assert.equal(orphan.lastSeq, 4);
  assert.equal(orphan.actor, null);
});

test('the overview session count matches the union listing, including metadata-only sessions', () => {
  use(mixed);
  const result = summary();
  assert.equal(result.available, true);
  assert.equal(result.sessions, 8);
  assert.equal(result.total, 6, 'only real event rows are counted as events');
});

// --- schema/table tolerance -------------------------------------------------

test('a pre-migration store without session_registry or evidence_sessions still lists and counts', () => {
  const file = makeStore('pre-migration.db', {
    tables: [EVENTS, HASH_HEAD],
    seed: [
      event(10, 's-legacy', 'action.requested', 1700000000000000000, '2026-12-18 01:00:00'),
      head('s-legacy', 10, 'legacy-head', '2026-12-18 01:00:00'),
      event(11, 's-legacy-orphan', 'action.requested', 1700000000000000000, '2026-12-18 00:00:00'),
    ].join('\n'),
  });
  const result = use(file);
  assert.equal(result.available, true);
  assert.equal(result.sessions.length, 2);
  const legacy = result.sessions.find((session) => session.sessionId === 's-legacy');
  assert.equal(legacy.registered, false);
  assert.equal(legacy.registryEventCount, null);
  assert.equal(legacy.headSource, 'hash_head');
  assert.equal(legacy.events, 1);
  const orphan = result.sessions.find((session) => session.sessionId === 's-legacy-orphan');
  assert.equal(orphan.registered, false);
  assert.equal(orphan.head, null);
  assert.equal(orphan.headSource, null);

  const overview = summary();
  assert.equal(overview.available, true);
  assert.equal(overview.sessions, 2);
  assert.equal(overview.total, 2);
});

test('a store without hash_head falls back to metadata heads and still lists metadata-only sessions', () => {
  const file = makeStore('no-head-table.db', {
    tables: [EVENTS, REGISTRY],
    seed: [
      event(20, 's-no-head-row', 'action.requested', 1700000000000000000, '2026-12-17 10:00:00'),
      registry('s-no-head-row', 1, null, null, 'agent', 'claude', '2026-12-17 09:59:00', '2026-12-17 10:00:00'),
      registry('s-no-head-meta', 2, 2, 'registry-claimed-head', 'agent', 'claude', '2026-12-17 08:00:00', '2026-12-17 08:30:00'),
    ].join('\n'),
  });
  const result = use(file);
  assert.equal(result.available, true);
  assert.deepEqual(
    result.sessions.map((session) => session.sessionId),
    ['s-no-head-row', 's-no-head-meta'],
  );
  const withRows = result.sessions[0];
  assert.equal(withRows.head, null);
  assert.equal(withRows.headSource, null);
  assert.equal(withRows.registered, true);
  assert.equal(withRows.registryEventCount, 1);
  const metaOnly = result.sessions[1];
  assert.equal(metaOnly.events, 0);
  assert.equal(metaOnly.headSource, 'session_registry');
  assert.equal(metaOnly.head.headHash, 'registry-claimed-head');

  const overview = summary();
  assert.equal(overview.available, true);
  assert.equal(overview.sessions, 2);
  assert.equal(overview.total, 1);
});

test('a store with neither relevant table lists nothing instead of failing', () => {
  const file = makeStore('unrelated.db', { tables: ['CREATE TABLE unrelated (x INTEGER)'], seed: '' });
  const result = use(file);
  assert.equal(result.available, true);
  assert.deepEqual(result.sessions, []);
});

test('an empty, initialized store lists no sessions and counts zero', () => {
  const file = makeStore('empty.db');
  const result = use(file);
  assert.equal(result.available, true);
  assert.deepEqual(result.sessions, []);
  const overview = summary();
  assert.equal(overview.available, true);
  assert.equal(overview.sessions, 0);
  assert.equal(overview.total, 0);
});

test('a missing store stays unavailable rather than looking empty', () => {
  const result = use(path.join(dir, 'does-not-exist.db'));
  assert.equal(result.available, false);
  assert.equal(result.code, 'DB_MISSING');
  assert.deepEqual(result.sessions, []);
  const overview = summary();
  assert.equal(overview.available, false);
  assert.equal(overview.sessions, 0);
});

test('the listing never exceeds one hundred rows', () => {
  const seed = [];
  for (let index = 1; index <= 130; index += 1) {
    seed.push(event(index, `s-${String(index).padStart(3, '0')}`, 'action.requested', 1700000000000000000, '2026-12-16 00:00:00'));
  }
  const file = makeStore('many.db', { seed: seed.join('\n') });
  const result = use(file);
  assert.equal(result.available, true);
  assert.equal(result.sessions.length, 100);
  const overview = summary();
  assert.equal(overview.sessions, 130, 'the overview counts every session, not just the visible page');
});
