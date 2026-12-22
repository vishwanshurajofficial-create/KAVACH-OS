// Read-only projection of the evidence store.
//
// This module reads the same SQLite file the recorder writes, opened read-only
// with `PRAGMA query_only`, using bound parameters and hard row limits. It exists
// because the CLI exposes no session enumeration: without a projection the UI
// could show a session only if the operator already knew its id.
//
// A projection is not a verdict. Rows read here are labelled "recorded" in the
// interface until verifyChain — run through the live Core — says otherwise.

import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { config } from './config.mjs';

const MAX_EVENTS = 500;
const MAX_PAYLOAD_CHARS = 8192;

function exactInteger(value) {
  if (typeof value !== 'bigint') return value;
  if (value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(value);
  }
  return value.toString();
}

function open() {
  if (!fs.existsSync(config.dbPath)) {
    return { db: null, code: 'DB_MISSING', detail: `No evidence database at ${config.dbPath}` };
  }
  try {
    const db = new DatabaseSync(config.dbPath, { readOnly: true });
    db.exec('PRAGMA query_only = ON');
    return { db, code: null, detail: null };
  } catch (err) {
    const code = /EACCES|permission/i.test(err.message) ? 'DB_PERMISSION' : 'DB_UNREADABLE';
    return { db: null, code, detail: err.message };
  }
}

function withDb(fn, fallback) {
  const { db, code, detail } = open();
  if (!db) return { available: false, code, detail, ...fallback };
  try {
    return { available: true, code: null, detail: null, ...fn(db) };
  } catch (err) {
    return { available: false, code: 'DB_QUERY_FAILED', detail: err.message, ...fallback };
  } finally {
    try { db.close(); } catch { /* already closed */ }
  }
}

// Schema tolerance: an evidence store can predate session_registry or hash_head
// (the Core migrates on start), and a listing must never fail just because an
// authoritative table is absent. Names are fixed literals, never user input.
function tableNames(db) {
  return new Set(
    db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => row.name),
  );
}

function tableColumns(db, table) {
  try {
    return new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((row) => row.name));
  } catch {
    return new Set();
  }
}

function selectColumns(db, table, columns) {
  const present = tableColumns(db, table);
  return columns.map((column) => (present.has(column) ? column : `NULL AS ${column}`));
}

function readHeads(db, tables) {
  const heads = new Map();
  if (!tables.has('hash_head')) return heads;
  if (!tableColumns(db, 'hash_head').has('session_id')) return heads;
  const statement = db.prepare(
    `SELECT ${selectColumns(db, 'hash_head', ['session_id', 'head_seq', 'head_hash', 'updated_at']).join(', ')} FROM hash_head`,
  );
  statement.setReadBigInts(true);
  for (const row of statement.all()) {
    if (typeof row.session_id !== 'string' || row.session_id.length === 0) continue;
    heads.set(row.session_id, {
      headSeq: row.head_seq === null || row.head_seq === undefined ? null : exactInteger(row.head_seq),
      headHash: typeof row.head_hash === 'string' ? row.head_hash : null,
      updatedAt: row.updated_at ?? null,
    });
  }
  return heads;
}

function readRegistry(db, tables) {
  const registry = new Map();
  if (!tables.has('session_registry')) return registry;
  if (!tableColumns(db, 'session_registry').has('session_id')) return registry;
  const statement = db.prepare(
    `SELECT ${selectColumns(db, 'session_registry', [
      'session_id', 'event_count', 'head_seq', 'head_hash', 'actor_type', 'actor_id', 'created_at', 'updated_at',
    ]).join(', ')} FROM session_registry`,
  );
  statement.setReadBigInts(true);
  for (const row of statement.all()) {
    if (typeof row.session_id !== 'string' || row.session_id.length === 0) continue;
    registry.set(row.session_id, {
      eventCount: row.event_count === null || row.event_count === undefined ? null : exactInteger(row.event_count),
      headSeq: row.head_seq === null || row.head_seq === undefined ? null : exactInteger(row.head_seq),
      headHash: typeof row.head_hash === 'string' && row.head_hash.length > 0 ? row.head_hash : null,
      actor: row.actor_type || row.actor_id
        ? { type: row.actor_type ?? null, id: row.actor_id ?? null }
        : null,
      createdAt: row.created_at ?? null,
      updatedAt: row.updated_at ?? null,
    });
  }
  return registry;
}

// v2's authoritative session metadata. A v2-only session has no row in the v1
// session_registry at all, so the listing and verify path must read this table
// to see it. Columns are selected tolerantly for stores from earlier builds.
function readEvidenceSessions(db, tables) {
  const sessions = new Map();
  if (!tables.has('evidence_sessions')) return sessions;
  if (!tableColumns(db, 'evidence_sessions').has('session_id')) return sessions;
  const statement = db.prepare(
    `SELECT ${selectColumns(db, 'evidence_sessions', [
      'session_id', 'event_count', 'head_seq', 'head_hash', 'updated_at',
    ]).join(', ')} FROM evidence_sessions`,
  );
  statement.setReadBigInts(true);
  for (const row of statement.all()) {
    if (typeof row.session_id !== 'string' || row.session_id.length === 0) continue;
    sessions.set(row.session_id, {
      eventCount: row.event_count === null || row.event_count === undefined ? null : exactInteger(row.event_count),
      headSeq: row.head_seq === null || row.head_seq === undefined ? null : exactInteger(row.head_seq),
      headHash: typeof row.head_hash === 'string' && row.head_hash.length > 0 ? row.head_hash : null,
      updatedAt: row.updated_at ?? null,
    });
  }
  return sessions;
}

/**
 * Every session id the store can name: rows in events, hash_head,
 * session_registry or evidence_sessions. Used by summarise() so the overview's
 * session count agrees with the session listing, including sessions known only
 * from authoritative metadata (no events yet, or v2-only sessions).
 */
function knownSessionIds(db) {
  const tables = tableNames(db);
  const ids = new Set();
  for (const table of ['events', 'hash_head', 'session_registry', 'evidence_sessions']) {
    if (!tables.has(table) || !tableColumns(db, table).has('session_id')) continue;
    for (const row of db.prepare(`SELECT DISTINCT session_id FROM ${table}`).all()) {
      if (typeof row.session_id === 'string' && row.session_id.length > 0) ids.add(row.session_id);
    }
  }
  return ids;
}

function sequenceValue(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const numeric = Number(value);
    if (Number.isSafeInteger(numeric)) return numeric;
  }
  return -1;
}

function orderSessions(a, b) {
  // Most recent first. Registry-only sessions carry updated_at/created_at but
  // no event rows, so timestamp is the primary key and sequence breaks ties.
  const aSeen = a.lastSeen ?? '';
  const bSeen = b.lastSeen ?? '';
  if (aSeen !== bSeen) return aSeen < bSeen ? 1 : -1;
  const aSeq = sequenceValue(a.lastSeq ?? a.head?.headSeq);
  const bSeq = sequenceValue(b.lastSeq ?? b.head?.headSeq);
  if (aSeq !== bSeq) return bSeq - aSeq;
  return a.sessionId.localeCompare(b.sessionId);
}

function parsePayload(json) {
  if (typeof json !== 'string' || json.length === 0) return {};
  try {
    const value = JSON.parse(json);
    if (!value || typeof value !== 'object') return { value };
    return value;
  } catch {
    return { _malformed: true };
  }
}

function trimPayload(payload) {
  const serialised = JSON.stringify(payload);
  if (serialised.length <= MAX_PAYLOAD_CHARS) return { payload, payloadTruncated: false };
  return { payload: { _truncated: true, preview: serialised.slice(0, MAX_PAYLOAD_CHARS) }, payloadTruncated: true };
}

function isoFromNs(ns) {
  const numeric = typeof ns === 'string' ? Number(ns) : ns;
  if (!Number.isFinite(numeric)) return null;
  // The recorder writes nanoseconds. `ingestEvent` over JSON can only carry a
  // number, so a caller that passes milliseconds produces a 1e12-range value.
  // Both are decoded here rather than printing a 1970 timestamp.
  const millis = numeric > 1e15 ? numeric / 1e6 : numeric;
  return new Date(Math.floor(millis)).toISOString();
}

export function classifyEvent(type, payload) {
  const decision = typeof payload?.decision === 'string' ? payload.decision.toUpperCase() : null;
  const result = typeof payload?.result === 'string' ? payload.result.toUpperCase() : null;
  const verdict = decision || result;

  if (verdict === 'DENY' || verdict === 'DENIED' || verdict === 'FAILED') {
    return { verdict, severity: verdict === 'FAILED' ? 'failure' : 'deny' };
  }
  if (verdict === 'REQUIRE_APPROVAL' || verdict === 'NEEDS_REVIEW') {
    return { verdict, severity: 'review' };
  }
  if (verdict === 'ALLOW') return { verdict, severity: 'allow' };
  if (/verify|integrity|chain/i.test(type)) return { verdict, severity: 'audit' };
  if (/diag|doctor/i.test(type)) return { verdict, severity: 'diagnostic' };
  if (/unavailable|unsupported|refus/i.test(type)) return { verdict, severity: 'unavailable' };
  if (/mutation|workspace/i.test(type)) return { verdict, severity: 'record' };
  return { verdict, severity: 'info' };
}

export function listSessions() {
  return withDb(
    (db) => {
      const tables = tableNames(db);
      const byId = new Map();

      // Event rows: what is actually present. A session with authoritative
      // metadata but no rows still appears below, with events: 0.
      if (tables.has('events')) {
        const statement = db.prepare(`
          SELECT session_id,
                 COUNT(*)                AS events,
                 MIN(event_seq)          AS first_seq,
                 MAX(event_seq)          AS last_seq,
                 MIN(created_at)         AS first_seen,
                 MAX(created_at)         AS last_seen,
                 MIN(timestamp_ns)       AS first_ns,
                 MAX(timestamp_ns)       AS last_ns,
                 COUNT(DISTINCT event_type) AS kinds
          FROM events
          GROUP BY session_id
        `);
        statement.setReadBigInts(true);
        for (const row of statement.all()) {
          if (typeof row.session_id !== 'string' || row.session_id.length === 0) continue;
          byId.set(row.session_id, {
            events: exactInteger(row.events),
            firstSeq: exactInteger(row.first_seq),
            lastSeq: exactInteger(row.last_seq),
            firstSeen: row.first_seen,
            lastSeen: row.last_seen,
            firstTimestamp: isoFromNs(exactInteger(row.first_ns)),
            lastTimestamp: isoFromNs(exactInteger(row.last_ns)),
            kinds: exactInteger(row.kinds),
          });
        }
      }

      const heads = readHeads(db, tables);
      const registry = readRegistry(db, tables);
      const evidenceSessions = readEvidenceSessions(db, tables);

      // UNION of the four sources — events, hash_head, session_registry and
      // evidence_sessions — so a session registered by the Core (v1 or v2), or
      // one whose head survived while its rows did not, is listable and
      // verifiable instead of invisible.
      const ids = new Set([
        ...byId.keys(), ...heads.keys(), ...registry.keys(), ...evidenceSessions.keys(),
      ]);
      const sessions = [...ids].map((sessionId) => {
        const row = byId.get(sessionId);
        const v1 = registry.get(sessionId) ?? null;
        const v2 = evidenceSessions.get(sessionId) ?? null;
        // v2 metadata is authoritative when present, matching verifyChain's
        // `evidence_sessions || session_registry` choice.
        const metadata = v2 ?? v1;
        const headRow = heads.get(sessionId) ?? null;
        // Prefer the hash_head table; fall back to the authoritative metadata's
        // last recorded head when the head row is absent. The projection reports
        // what the metadata claims; verifyChain is what decides whether it holds.
        const metadataHead = metadata && metadata.headSeq !== null && metadata.headHash
          ? { headSeq: metadata.headSeq, headHash: metadata.headHash, updatedAt: metadata.updatedAt ?? metadata.createdAt ?? null }
          : null;
        const head = headRow ?? metadataHead;
        return {
          sessionId,
          events: row?.events ?? 0,
          firstSeq: row?.firstSeq ?? null,
          lastSeq: row?.lastSeq ?? null,
          firstSeen: row?.firstSeen ?? v1?.createdAt ?? v2?.updatedAt ?? null,
          lastSeen: row?.lastSeen ?? metadata?.updatedAt ?? v1?.createdAt ?? headRow?.updatedAt ?? null,
          firstTimestamp: row?.firstTimestamp ?? null,
          lastTimestamp: row?.lastTimestamp ?? null,
          kinds: row?.kinds ?? 0,
          head,
          // Distinguishes a real hash_head row from a head the metadata claims
          // but whose row is absent (the incomplete-with-missing-head case).
          headSource: headRow
            ? 'hash_head'
            : metadataHead
              ? (v2 ? 'evidence_sessions' : 'session_registry')
              : null,
          registered: Boolean(v1 || v2),
          registryEventCount: metadata?.eventCount ?? null,
          actor: v1?.actor ?? null,
        };
      });

      sessions.sort(orderSessions);
      return { sessions: sessions.slice(0, 100) };
    },
    { sessions: [] },
  );
}

export function listEvents({ sessionId = null, types = [], query = '', limit = 100, offset = 0 } = {}) {
  const safeLimit = Math.min(Math.max(Number(limit) || 0, 1), MAX_EVENTS);
  const safeOffset = Math.max(Number(offset) || 0, 0);
  return withDb(
    (db) => {
      const clauses = [];
      const params = [];
      if (sessionId) {
        clauses.push('session_id = ?');
        params.push(sessionId);
      }
      const cleanTypes = (Array.isArray(types) ? types : []).filter(
        (type) => typeof type === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(type),
      );
      if (cleanTypes.length > 0) {
        clauses.push(`event_type IN (${cleanTypes.map(() => '?').join(',')})`);
        params.push(...cleanTypes);
      }
      const trimmedQuery = typeof query === 'string' ? query.trim().slice(0, 120) : '';
      if (trimmedQuery.length > 0) {
        // Escape LIKE wildcards so a user's % cannot widen the match silently.
        const pattern = `%${trimmedQuery.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
        clauses.push("(event_id LIKE ? ESCAPE '\\' OR actor_id LIKE ? ESCAPE '\\' OR payload_json LIKE ? ESCAPE '\\' OR event_type LIKE ? ESCAPE '\\')");
        params.push(pattern, pattern, pattern, pattern);
      }
      const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';

      const statement = db.prepare(`
        SELECT event_id, event_seq, session_id, event_type, timestamp_ns,
               actor_type, actor_id, payload_json, prev_hash, event_hash, created_at
        FROM events
        ${where}
        ORDER BY event_seq DESC
        LIMIT ? OFFSET ?
      `);
      statement.setReadBigInts(true);
      const rows = statement.all(...params, safeLimit, safeOffset);

      const countStatement = db.prepare(`SELECT COUNT(*) AS total FROM events ${where}`);
      countStatement.setReadBigInts(true);
      const total = exactInteger(countStatement.get(...params).total);

      return {
        total,
        events: rows.map((row) => normaliseRow(row)),
      };
    },
    { total: 0, events: [] },
  );
}

function normaliseRow(row) {
  const parsed = parsePayload(row.payload_json);
  const { verdict, severity } = classifyEvent(row.event_type, parsed);
  const { payload, payloadTruncated } = trimPayload(parsed);
  return {
    id: row.event_id,
    seq: exactInteger(row.event_seq),
    sessionId: row.session_id,
    type: row.event_type,
    timestampNs: exactInteger(row.timestamp_ns),
    timestamp: isoFromNs(exactInteger(row.timestamp_ns)),
    recordedAt: row.created_at,
    actor: { type: row.actor_type, id: row.actor_id },
    payload,
    payloadTruncated,
    prevHash: row.prev_hash,
    hash: row.event_hash,
    verdict,
    severity,
    operation: typeof parsed?.operation === 'string' ? parsed.operation : null,
    resource: parsed?.resource ?? null,
    // What the row is about, when it carries no operation/resource (a workspace
    // mutation carries its path in `ref`, a lifecycle row its `kind`).
    reference:
      typeof parsed?.ref === 'string' ? parsed.ref
        : typeof parsed?.kind === 'string' ? parsed.kind
          : typeof parsed?.adapter === 'string' ? parsed.adapter
            : null,
    code: typeof parsed?.code === 'string' ? parsed.code : null,
    reason: typeof parsed?.reason === 'string' ? parsed.reason : null,
  };
}

export function getEvent(eventId) {
  if (typeof eventId !== 'string' || !/^[A-Za-z0-9.:_-]{1,160}$/.test(eventId)) return null;
  return withDb(
    (db) => {
      const statement = db.prepare(`
        SELECT event_id, event_seq, session_id, event_type, timestamp_ns,
               actor_type, actor_id, payload_json, prev_hash, event_hash, created_at
        FROM events WHERE event_id = ? LIMIT 1
      `);
      statement.setReadBigInts(true);
      const row = statement.get(eventId);
      return { event: row ? normaliseRow(row) : null };
    },
    { event: null },
  );
}

/** Aggregate counts for the overview: total, per-severity, per-type, per-session. */
export function summarise() {
  return withDb(
    (db) => {
      const total = exactInteger(
        (() => {
          const statement = db.prepare('SELECT COUNT(*) AS n FROM events');
          statement.setReadBigInts(true);
          return statement.get().n;
        })(),
      );

      const typeStatement = db.prepare('SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type ORDER BY n DESC LIMIT 24');
      typeStatement.setReadBigInts(true);
      const types = typeStatement.all().map((row) => ({ type: row.event_type, count: exactInteger(row.n) }));

      const sessions = knownSessionIds(db).size;

      // Severity is derived from payload semantics, so it is computed in JS over
      // a bounded window rather than guessed with LIKE patterns in SQL.
      const sampleStatement = db.prepare('SELECT event_type, payload_json FROM events ORDER BY event_seq DESC LIMIT 2000');
      const severity = { allow: 0, deny: 0, review: 0, failure: 0, audit: 0, diagnostic: 0, unavailable: 0, record: 0, info: 0 };
      for (const row of sampleStatement.all()) {
        const { severity: level } = classifyEvent(row.event_type, parsePayload(row.payload_json));
        severity[level] = (severity[level] ?? 0) + 1;
      }

      return { total, sessions, types, severity, sampled: Math.min(Number(total) || 0, 2000) };
    },
    { total: 0, sessions: 0, types: [], severity: {}, sampled: 0 },
  );
}

/** The anchored-receipt ledger, if the T3 sync has ever run on this instalment. */
export function readReceipts(limit = 50) {
  const file = `${config.evidenceRoot}/dev-sync-receipts.jsonl`;
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > 2_000_000) return { available: false, code: 'RECEIPTS_TOO_LARGE', receipts: [] };
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).slice(-limit);
    const receipts = [];
    for (const line of lines) {
      try {
        const value = JSON.parse(line);
        receipts.push({
          timestamp: typeof value.timestamp === 'string' ? value.timestamp : null,
          map: typeof value.mapTail === 'string' ? value.mapTail : null,
          tenantDid: typeof value.tenantDid === 'string' ? value.tenantDid : null,
          anchorKey: typeof value.anchorKey === 'string' ? value.anchorKey : null,
          packetDigest: typeof value.packetDigest === 'string' ? value.packetDigest : null,
          eventCount: Number(value.eventCount) || 0,
          readBackVerified: value.readBackVerified === true,
          source: typeof value.source === 'string' ? value.source : null,
        });
      } catch { /* skip a malformed ledger line rather than failing the screen */ }
    }
    return { available: true, code: null, receipts: receipts.reverse() };
  } catch (err) {
    return {
      available: false,
      code: err.code === 'ENOENT' ? 'NO_RECEIPTS' : 'RECEIPTS_UNREADABLE',
      detail: err.message,
      receipts: [],
    };
  }
}

export const PROJECTION_LIMITS = Object.freeze({ MAX_EVENTS, MAX_PAYLOAD_CHARS });
