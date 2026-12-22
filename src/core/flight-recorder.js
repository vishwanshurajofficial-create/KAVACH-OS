'use strict';

import { DatabaseSync as Database } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { guardKavachPath, ensureOwnerOnlyDir, ensureOwnerOnlyFile } from './kavach-home.js';
import { verifyRecord } from './evidence-v2.js';

const DB_PATH = process.env.KAVACH_DB_PATH || path.join(os.homedir(), '.kavach', 'events.db');
const ZERO_HASH = '0'.repeat(64);

// Canonical evidence serialisation.
//
// The previous implementation used JSON.stringify(value, Object.keys(value).sort()).
// An array replacer is a whitelist applied at EVERY nesting level, so a nested
// resource object was written as {} and two decisions about different resources
// hashed identically. This serialiser keeps arrays in order and object keys
// sorted at every depth, and refuses values whose JSON form would lose or
// ambiguously encode information (undefined, accessors, BigInt, non-finite or
// unsafe-integer numbers, cycles, non-plain objects, sparse arrays, symbols).
//
// Serialization is bounded so one adversarial payload cannot exhaust memory:
//   - canonical output is at most 2 MiB (2,097,152 bytes)
//   - at most 100,000 serialized nodes are visited (shared references expand)
//   - arrays hold at most 10,000 elements
//   - a string (or object key) is at most 1,048,576 UTF-16 code units
//   - nesting depth is at most 64
// Exceeding a bound throws CanonicalizationError before a row can be written.
//
// Unicode policy: there is NO NFC/NFD or other normalization. Strings are
// JSON-escaped as exact UTF-16 code units, and hashEvent hashes the UTF-8 bytes
// of the resulting canonical JSON. Composed and decomposed spellings, and
// lone-surrogate escapes, are therefore distinct evidence values.
const MAX_CANONICAL_DEPTH = 64;
const MAX_CANONICAL_BYTES = 2 * 1024 * 1024;
const MAX_CANONICAL_NODES = 100_000;
const MAX_CANONICAL_ARRAY_LENGTH = 10_000;
const MAX_CANONICAL_STRING_LENGTH = 1024 * 1024;
const CANONICAL_LIMITS = Object.freeze({
  depth: MAX_CANONICAL_DEPTH,
  bytes: MAX_CANONICAL_BYTES,
  nodes: MAX_CANONICAL_NODES,
  arrayLength: MAX_CANONICAL_ARRAY_LENGTH,
  stringLength: MAX_CANONICAL_STRING_LENGTH,
});
const RESOURCE_TYPES = new Set(['path', 'command', 'network']);

class CanonicalizationError extends Error {
  constructor(message, at) {
    super(`Cannot canonicalize evidence value at ${at}: ${message}`);
    this.name = 'CanonicalizationError';
    this.code = 'EVIDENCE_CANONICALIZATION';
    this.path = at;
  }
}

function canonicalPath(at, key) {
  return `${at}.${String(key)}`;
}

function chargeBytes(context, bytes, at) {
  context.bytes += bytes;
  if (context.bytes > MAX_CANONICAL_BYTES) {
    throw new CanonicalizationError(`serialized size exceeds the ${MAX_CANONICAL_BYTES}-byte limit`, at);
  }
}

function chargeNode(context, at) {
  context.nodes += 1;
  if (context.nodes > MAX_CANONICAL_NODES) {
    throw new CanonicalizationError(`serialized node count exceeds the ${MAX_CANONICAL_NODES}-node limit`, at);
  }
}

function serializeString(value, at, context) {
  if (value.length > MAX_CANONICAL_STRING_LENGTH) {
    throw new CanonicalizationError(
      `string length ${value.length} exceeds the ${MAX_CANONICAL_STRING_LENGTH}-character limit`,
      at,
    );
  }
  const json = JSON.stringify(value);
  chargeBytes(context, Buffer.byteLength(json, 'utf8'), at);
  return json;
}

// The resource field is the operation's subject. It is either absent/null or an
// object whose discriminator names a resource KAVACH evaluates. Unknown keys are
// preserved: policy adapters may carry extra resource detail, and dropping it is
// the exact defect this module fixes. An object with no valid discriminator is
// not a resource and would let a caller store an unattributable "resource".
//
// Validation reads the entries captured by serializeObject, never the object
// again, so a Proxy descriptor trap cannot validate one value and serialize
// another. This is deterministic single-read behaviour, not Proxy detection.
function validateResourceEntries(entries, at) {
  const fields = new Map(entries.map((entry) => [entry.key, entry.value]));
  const type = fields.get('type');
  if (typeof type !== 'string' || !RESOURCE_TYPES.has(type)) {
    throw new CanonicalizationError(`resource.type must be one of ${[...RESOURCE_TYPES].join(', ')}`, canonicalPath(at, 'type'));
  }
  if (type === 'path') {
    const value = fields.get('value');
    if (typeof value !== 'string' || value.length === 0) {
      throw new CanonicalizationError('path resource requires a non-empty string value', canonicalPath(at, 'value'));
    }
  } else if (type === 'command') {
    const name = fields.get('name');
    const value = fields.get('value');
    const named = typeof name === 'string' && name.length > 0;
    const valued = typeof value === 'string' && value.length > 0;
    if (!named && !valued) {
      throw new CanonicalizationError('command resource requires a non-empty string name or value', at);
    }
  } else if (type === 'network') {
    const host = fields.get('host');
    if (typeof host !== 'string' || host.length === 0) {
      throw new CanonicalizationError('network resource requires a non-empty string host', canonicalPath(at, 'host'));
    }
  }
}

function serializeArray(value, at, depth, ancestors, context) {
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw new CanonicalizationError('only plain arrays are supported', at);
  }
  const length = value.length;
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new CanonicalizationError('array length must be a non-negative safe integer', at);
  }
  if (length > MAX_CANONICAL_ARRAY_LENGTH) {
    throw new CanonicalizationError(
      `array length ${length} exceeds the ${MAX_CANONICAL_ARRAY_LENGTH}-element limit`,
      at,
    );
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalizationError('symbol properties are not supported', at);
  }
  const ownKeys = Reflect.ownKeys(value);
  if (ownKeys.length > length + 1) {
    throw new CanonicalizationError('array has unsupported properties beyond its length', at);
  }
  for (const key of ownKeys) {
    if (key === 'length') continue;
    if (typeof key === 'symbol') {
      throw new CanonicalizationError('symbol properties are not supported', at);
    }
    if (!/^(0|[1-9]\d*)$/.test(key) || !Number.isSafeInteger(Number(key)) || Number(key) >= length) {
      throw new CanonicalizationError(`array has unsupported property ${key}`, canonicalPath(at, key));
    }
  }
  chargeBytes(context, 2, at);
  const parts = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor) {
      throw new CanonicalizationError('sparse arrays are not supported', canonicalPath(at, index));
    }
    if (!('value' in descriptor)) {
      throw new CanonicalizationError('accessor array element is not supported', canonicalPath(at, index));
    }
    if (index > 0) chargeBytes(context, 1, at);
    parts.push(serialize(descriptor.value, canonicalPath(at, index), depth + 1, ancestors, context));
  }
  return `[${parts.join(',')}]`;
}

function serializeObject(value, at, depth, ancestors, context) {
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new CanonicalizationError(
      at === '$.resource' ? 'resource must be a plain object or null' : 'only plain objects are supported',
      at,
    );
  }
  const ownKeys = Reflect.ownKeys(value);
  if (ownKeys.length > MAX_CANONICAL_NODES) {
    throw new CanonicalizationError(`object has more than ${MAX_CANONICAL_NODES} properties`, at);
  }
  // Read each property descriptor exactly once, then validate, sort and
  // serialize from these captured entries. No second descriptor read is made.
  const entries = [];
  for (const key of ownKeys) {
    if (typeof key === 'symbol') {
      throw new CanonicalizationError('symbol properties are not supported', at);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor) {
      throw new CanonicalizationError(`own property disappeared during serialization: ${key}`, canonicalPath(at, key));
    }
    if (!('value' in descriptor)) {
      throw new CanonicalizationError(`accessor property is not supported: ${key}`, canonicalPath(at, key));
    }
    if (!descriptor.enumerable) {
      throw new CanonicalizationError(`non-enumerable property is not supported: ${key}`, canonicalPath(at, key));
    }
    entries.push({ key, value: descriptor.value });
  }
  entries.sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0));
  if (at === '$.resource') validateResourceEntries(entries, at);
  chargeBytes(context, 2, at);
  const parts = [];
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    const childAt = canonicalPath(at, entry.key);
    if (at === '$' && entry.key === 'resource'
      && entry.value !== null
      && (typeof entry.value !== 'object' || Array.isArray(entry.value))) {
      throw new CanonicalizationError('resource must be a plain object or null', childAt);
    }
    if (index > 0) chargeBytes(context, 1, at);
    chargeBytes(context, 1, at); // `:`
    parts.push(`${serializeString(entry.key, childAt, context)}:${serialize(entry.value, childAt, depth + 1, ancestors, context)}`);
  }
  return `{${parts.join(',')}}`;
}

function serialize(value, at, depth, ancestors, context) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new CanonicalizationError(`maximum nesting depth of ${MAX_CANONICAL_DEPTH} exceeded`, at);
  }
  chargeNode(context, at);
  if (value === null) {
    chargeBytes(context, 4, at);
    return 'null';
  }
  const type = typeof value;
  if (type === 'string') return serializeString(value, at, context);
  if (type === 'boolean') {
    const json = value ? 'true' : 'false';
    chargeBytes(context, Buffer.byteLength(json, 'utf8'), at);
    return json;
  }
  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new CanonicalizationError('non-finite numbers are not supported', at);
    }
    if (Object.is(value, -0)) {
      throw new CanonicalizationError('negative zero is ambiguous in JSON and is not supported', at);
    }
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new CanonicalizationError(
        'integers outside the safe integer range are ambiguous in JSON and are not supported',
        at,
      );
    }
    const json = JSON.stringify(value);
    chargeBytes(context, Buffer.byteLength(json, 'utf8'), at);
    return json;
  }
  if (type === 'bigint') throw new CanonicalizationError('BigInt values are not supported', at);
  if (type === 'undefined') throw new CanonicalizationError('undefined is not a JSON value', at);
  if (type === 'function') throw new CanonicalizationError('functions are not JSON values', at);
  if (type === 'symbol') throw new CanonicalizationError('symbols are not JSON values', at);
  if (type !== 'object') throw new CanonicalizationError(`unsupported type: ${type}`, at);
  if (ancestors.has(value)) throw new CanonicalizationError('cyclic references are not supported', at);
  ancestors.add(value);
  try {
    if (Array.isArray(value)) return serializeArray(value, at, depth, ancestors, context);
    return serializeObject(value, at, depth, ancestors, context);
  } finally {
    ancestors.delete(value);
  }
}

function canonicalize(value) {
  return serialize(value, '$', 0, new Set(), { bytes: 0, nodes: 0 });
}

function hashEvent(prevHash, payloadJson) {
  return crypto.createHash('sha256').update(prevHash + payloadJson).digest('hex');
}

// SQLite INTEGER is 64-bit; a JavaScript number is not. `timestamp_ns` carries
// nanoseconds since the epoch (~1.79e18), which is past Number.MAX_SAFE_INTEGER,
// so reading it as a number either throws (node:sqlite refuses the coercion) or
// silently rounds it.
//
// Representation rule, applied per value:
//   - exactly representable  -> number   (unchanged for every existing consumer)
//   - not exactly representable -> exact decimal string
// A string cannot be precision-lost by JSON.stringify and cannot make serialisation
// throw the way a BigInt would. Consumers that need arithmetic on the string form
// must convert deliberately: BigInt(value).
function exactInteger(value) {
  if (typeof value !== 'bigint') return value;
  if (value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(value);
  }
  return value.toString();
}

function isBusyError(err) {
  if (!err) return false;
  if (err.errcode === 5 || err.errcode === 6) return true;
  return /SQLITE_BUSY|SQLITE_LOCKED|database is locked|database table is locked/i.test(String(err.message || ''));
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Retry an open-time statement that SQLite reports as BUSY/LOCKED. The WAL
// switch is the important case: SQLite does not reliably invoke the busy
// handler for `PRAGMA journal_mode = WAL` while another connection holds a
// RESERVED lock, so waiting only via busy_timeout is not enough. Open uses the
// same knobs as the write path: the window is at least busyTimeout (the wait
// SQLite was asked for) and at least 100ms of backoff per busyRetry. A
// non-busy error is never retried.
function runOpenBusyRetry(operation, busyTimeout, busyRetries) {
  const deadline = Date.now() + Math.max(busyTimeout, busyRetries * 100);
  let attempt = 0;
  for (;;) {
    try {
      return operation();
    } catch (err) {
      if (!isBusyError(err) || Date.now() >= deadline) throw err;
      const remaining = deadline - Date.now();
      sleepSync(Math.max(1, Math.min(100, 10 * (attempt + 1), remaining)));
      attempt += 1;
    }
  }
}

// Serial write queue: SQLite allows only one writer at a time. This only
// serialises writers inside this process; cross-process serialisation comes from
// BEGIN IMMEDIATE plus busy_timeout/retry inside the transaction.
const writeQueue = [];
let writeQueueProcessing = false;

function processWriteQueue() {
  if (writeQueueProcessing || writeQueue.length === 0) return;
  writeQueueProcessing = true;
  const { resolve, reject, fn } = writeQueue.shift();
  Promise.resolve()
    .then(fn)
    .then(resolve)
    .catch(reject)
    .finally(() => {
      writeQueueProcessing = false;
      processWriteQueue();
    });
}

function enqueueWrite(fn) {
  return new Promise((resolve, reject) => {
    writeQueue.push({ resolve, reject, fn });
    processWriteQueue();
  });
}

function stateResult(state, extra = {}) {
  return {
    valid: state === 'verified',
    state,
    known: false,
    events: 0,
    lastValidSeq: 0,
    corruptedSeq: null,
    schemaVersions: [],
    ...extra,
  };
}

export class FlightRecorder {
  constructor(dbPath = DB_PATH, options = {}) {
    this.dbPath = dbPath;
    this.db = null;
    this.busyTimeout = Number.isFinite(options.busyTimeout) && options.busyTimeout >= 0
      ? Math.floor(options.busyTimeout)
      : 5000;
    this.busyRetries = Number.isFinite(options.busyRetries) && options.busyRetries >= 0
      ? Math.floor(options.busyRetries)
      : 3;
  }

  open() {
    // Guarded before anything touches the filesystem, and unconditionally: the
    // earlier version only checked when the directory was missing, so a test that
    // resolved the production database found the directory already there and went
    // straight to opening it.
    guardKavachPath(this.dbPath, 'flight recorder database');
    const dir = path.dirname(this.dbPath);
    // The default ~/.kavach is tightened in place; a custom directory must
    // already be owner-only (KAVACH refuses rather than chmodding a directory
    // the operator may have pointed at for another purpose).
    const harden = dir === path.join(os.homedir(), '.kavach');
    ensureOwnerOnlyDir(dir, 'flight recorder directory', { harden });
    // Refuse a symlinked database before SQLite follows it.
    ensureOwnerOnlyFile(this.dbPath, 'flight recorder database');

    // The busy timeout is installed before any schema work, but it is not
    // sufficient for the WAL switch: PRAGMA journal_mode=WAL can return
    // SQLITE_BUSY immediately while another cold starter holds a RESERVED
    // lock. Retry that switch with bounded backoff, and skip it entirely when
    // another connection has already switched the file to WAL.
    this.db = new Database(this.dbPath, { timeout: this.busyTimeout });
    this.db.exec(`PRAGMA busy_timeout = ${this.busyTimeout}`);
    // SQLite creates the database 0644 under the default umask. Restrict it
    // before the WAL switch; the sidecars then inherit the restricted mode.
    ensureOwnerOnlyFile(this.dbPath, 'flight recorder database');
    runOpenBusyRetry(() => {
      const row = this.db.prepare('PRAGMA journal_mode').get();
      if (String(row?.journal_mode || '').toLowerCase() === 'wal') return;
      this.db.exec('PRAGMA journal_mode = WAL');
    }, this.busyTimeout, this.busyRetries);
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        ensureOwnerOnlyFile(`${this.dbPath}${suffix}`, 'flight recorder database');
      } catch (err) {
        try { this.db.close(); } catch (_) {}
        this.db = null;
        throw err;
      }
    }
    this.db.exec('PRAGMA synchronous = NORMAL');

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS events (
        event_id        TEXT PRIMARY KEY,
        event_seq       INTEGER NOT NULL UNIQUE,
        session_id      TEXT NOT NULL,
        event_type      TEXT NOT NULL,
        timestamp_ns    INTEGER NOT NULL,
        actor_type      TEXT NOT NULL,
        actor_id        TEXT NOT NULL,
        payload_json    TEXT NOT NULL,
        prev_hash       TEXT NOT NULL,
        event_hash      TEXT NOT NULL,
        created_at      TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_events_session_seq ON events(session_id, event_seq);

      CREATE TABLE IF NOT EXISTS hash_head (
        session_id      TEXT PRIMARY KEY,
        head_seq        INTEGER NOT NULL,
        head_hash       TEXT NOT NULL,
        updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS session_registry (
        session_id      TEXT PRIMARY KEY,
        event_count     INTEGER NOT NULL DEFAULT 0,
        head_seq        INTEGER,
        head_hash       TEXT,
        actor_type      TEXT,
        actor_id        TEXT,
        created_at      TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS evidence_sessions (
        session_id        TEXT PRIMARY KEY,
        event_count       INTEGER NOT NULL,
        v2_count          INTEGER NOT NULL DEFAULT 0,
        genesis_hash      TEXT NOT NULL,
        v2_genesis_hash   TEXT,
        head_seq          INTEGER NOT NULL,
        head_event_id     TEXT NOT NULL,
        head_hash         TEXT NOT NULL,
        state             TEXT NOT NULL DEFAULT 'active',
        terminal_event_id TEXT,
        terminal_hash     TEXT,
        updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS idempotent_requests (
        method          TEXT NOT NULL,
        request_id      TEXT NOT NULL,
        params_hash     TEXT NOT NULL,
        state           TEXT NOT NULL CHECK (state IN ('pending', 'completed')),
        result_json     TEXT,
        created_at      TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at      TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (method, request_id)
      );
    `);

    this._migrateSchema();
  }

  // Additive migration. Existing rows stay schema v1 and keep their original
  // hash rule; only records written by a v2 producer carry the v2 envelope.
  // Concurrent cold starters must not race the ALTER TABLE statements: take
  // the write lock first, then read table_info again while holding it. A
  // process that waited for a concurrent winner sees all columns present and
  // simply creates the (already existing) unique index. BUSY/LOCKED is retried
  // with the same bounded backoff as the WAL switch.
  _migrateSchema() {
    const additions = [
      ['schema_version', 'INTEGER NOT NULL DEFAULT 1'],
      ['session_seq', 'INTEGER'],
      ['record_json', 'TEXT'],
      ['client_event_id', 'TEXT'],
    ];
    runOpenBusyRetry(() => {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        const columns = new Set(
          this.db.prepare('PRAGMA table_info(events)').all().map((column) => column.name)
        );
        for (const [name, definition] of additions) {
          if (!columns.has(name)) {
            this.db.exec(`ALTER TABLE events ADD COLUMN ${name} ${definition}`);
          }
        }
        this.db.exec(`
          CREATE UNIQUE INDEX IF NOT EXISTS idx_events_session_client
            ON events(session_id, client_event_id)
            WHERE client_event_id IS NOT NULL AND schema_version = 2;
        `);
        this.db.exec('COMMIT');
      } catch (err) {
        try { this.db.exec('ROLLBACK'); } catch (_) { /* transaction may already be closed */ }
        throw err;
      }
    }, this.busyTimeout, this.busyRetries);
  }

  close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  isOpen() {
    return this.db !== null;
  }

  async appendEvent(sessionId, event) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    // Canonicalisation failures stay rejected promises: callers already treat
    // malformed payloads as a programming error. A database failure, by contrast,
    // is a runtime condition returned as an explicit non-inserted status.
    //
    // Evidence payloads are JSON objects at the recorder boundary. Core's
    // ingestEvent fills an omitted payload with {} but rejects an explicit
    // non-object; direct recorder callers get the same root-shape rule here.
    // canonicalize() itself keeps accepting standalone values (for example the
    // object of idempotency parameters), so this check is deliberately here.
    const payload = event.payload;
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new CanonicalizationError('evidence payload must be a plain object', '$');
    }
    const payloadJson = canonicalize(payload);

    return await enqueueWrite(() => this._appendEvent(sessionId, event, payloadJson));
  }

  _appendEvent(sessionId, event, payloadJson) {
    for (let attempt = 0; attempt <= this.busyRetries; attempt += 1) {
      if (!this.db) {
        return { status: 'unavailable', error: 'FlightRecorder closed before the write executed' };
      }
      try {
        this.db.exec('BEGIN IMMEDIATE');

        // Duplicate identity is global: an eventId names exactly one stored row.
        const existing = this.db.prepare(
          'SELECT session_id, event_seq, prev_hash, payload_json, event_hash FROM events WHERE event_id = ?'
        ).get(event.eventId);
        if (existing) {
          this.db.exec('ROLLBACK');
          // v1 event IDs are globally unique (event_id is the PRIMARY KEY); this
          // check does not make them session-scoped. Another session reusing the
          // ID must never receive this row as an idempotent duplicate or get its
          // sequence/hash: that would be a false success and a cross-session
          // metadata leak. Reject before the same-session payload comparison.
          if (existing.session_id !== sessionId) {
            return {
              status: 'corrupted',
              eventId: event.eventId,
              error: 'event id already belongs to another session',
            };
          }
          return existing.payload_json === payloadJson
            ? {
                status: 'duplicate',
                eventId: event.eventId,
                eventSeq: existing.event_seq,
                eventHash: existing.event_hash,
              }
            : {
                status: 'corrupted',
                eventId: event.eventId,
                eventSeq: existing.event_seq,
                error: 'event id was reused with different content',
              };
        }

        // A v2 chain belongs to the v2 writer. Appending a v1 row to it would
        // make the v2 registry (and per-session v2 sequence) disagree with the
        // table, so refuse before changing anything.
        const v2 = this.db.prepare(`
          SELECT 1 AS present FROM evidence_sessions WHERE session_id = ?
          UNION ALL
          SELECT 1 AS present FROM events WHERE session_id = ? AND schema_version = 2
          LIMIT 1
        `).get(sessionId, sessionId);
        if (v2) {
          this.db.exec('ROLLBACK');
          return { status: 'unsupported', error: 'session carries v2 evidence; this writer only appends v1' };
        }

        const registry = this.db.prepare(
          'SELECT event_count, head_seq, head_hash FROM session_registry WHERE session_id = ?'
        ).get(sessionId);
        const head = this.db.prepare(
          'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
        ).get(sessionId);
        const last = this.db.prepare(
          'SELECT event_seq, event_hash FROM events WHERE session_id = ? ORDER BY event_seq DESC LIMIT 1'
        ).get(sessionId);
        const count = Number(this.db.prepare(
          'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
        ).get(sessionId).count);

        // Refuse to extend a chain whose authoritative metadata or tail already
        // disagrees. Without this check an append after a lost tail silently
        // starts a second chain from stale metadata.
        if (registry) {
          // A registered-but-empty session is valid: it has an event_count of
          // zero and no head or tail. Anything else (a head without rows, a
          // count that disagrees with the tail) is corruption.
          const emptyMismatch = count === 0
            && (head || last || registry.head_seq != null || registry.head_hash != null);
          const chainMismatch = count > 0 && (!head || !last
            || Number(registry.head_seq) !== Number(head.head_seq)
            || Number(registry.head_seq) !== Number(last.event_seq)
            || registry.head_hash !== head.head_hash
            || head.head_hash !== last.event_hash);
          if (Number(registry.event_count) !== count || emptyMismatch || chainMismatch) {
            this.db.exec('ROLLBACK');
            return { status: 'corrupted', error: 'session head or registry does not match its chain' };
          }
        } else if ((head && !last) || (!head && last)
          || (head && last && (Number(head.head_seq) !== Number(last.event_seq)
            || head.head_hash !== last.event_hash))) {
          this.db.exec('ROLLBACK');
          return { status: 'corrupted', error: 'session head does not match its chain' };
        }

        const newSeq = Number(this.db.prepare(
          'SELECT COALESCE(MAX(event_seq), 0) + 1 AS seq FROM events'
        ).get().seq);
        const prevHash = head ? head.head_hash : ZERO_HASH;
        const eventHash = hashEvent(prevHash, payloadJson);
        this.db.prepare(`
          INSERT INTO events (event_id, event_seq, session_id, event_type, timestamp_ns,
                              actor_type, actor_id, payload_json, prev_hash, event_hash)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          event.eventId, newSeq, sessionId, event.eventType, event.timestampNs,
          event.actorType, event.actorId, payloadJson, prevHash, eventHash
        );
        this.db.prepare(`
          INSERT INTO hash_head (session_id, head_seq, head_hash)
          VALUES (?, ?, ?)
          ON CONFLICT(session_id) DO UPDATE SET
            head_seq = excluded.head_seq,
            head_hash = excluded.head_hash,
            updated_at = datetime('now')
        `).run(sessionId, newSeq, eventHash);
        this.db.prepare(`
          INSERT INTO session_registry (session_id, event_count, head_seq, head_hash, actor_type, actor_id)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(session_id) DO UPDATE SET
            event_count = excluded.event_count,
            head_seq = excluded.head_seq,
            head_hash = excluded.head_hash,
            actor_type = COALESCE(session_registry.actor_type, excluded.actor_type),
            actor_id = COALESCE(session_registry.actor_id, excluded.actor_id),
            updated_at = datetime('now')
        `).run(sessionId, count + 1, newSeq, eventHash, event.actorType, event.actorId);
        this.db.exec('COMMIT');
        return {
          status: 'inserted',
          eventId: event.eventId,
          eventSeq: newSeq,
          eventHash,
        };
      } catch (err) {
        try { this.db.exec('ROLLBACK'); } catch (_) { /* transaction may not be open */ }
        if (isBusyError(err) && attempt < this.busyRetries) {
          sleepSync(Math.min(100, 10 * (attempt + 1)));
          continue;
        }
        return {
          status: isBusyError(err) ? 'unavailable' : 'corrupted',
          error: err.message || String(err),
        };
      }
    }
    return { status: 'unavailable', error: 'append retries exhausted' };
  }

  // Durable, request-bound idempotency for legacy bearer requests. A pending
  // row means a previous identical request may already have produced a side
  // effect; it is refused rather than replayed. A completed row returns the
  // original result without running the handler again.
  claimIdempotentRequest(method, requestId, params) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    if (typeof method !== 'string' || !method || typeof requestId !== 'string' || !requestId) {
      throw new Error('idempotency requires method and requestId');
    }
    let paramsHash;
    try {
      paramsHash = crypto.createHash('sha256').update(canonicalize(params ?? {})).digest('hex');
    } catch (err) {
      throw new Error(`cannot hash request parameters for replay protection: ${err.message}`);
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare(
        'SELECT params_hash, state, result_json FROM idempotent_requests WHERE method = ? AND request_id = ?'
      ).get(method, requestId);
      if (row) {
        this.db.exec('ROLLBACK');
        if (row.params_hash !== paramsHash) {
          throw new Error('KAVACH_REPLAY_CONFLICT: requestId was reused with different parameters');
        }
        if (row.state === 'completed') {
          return { replayed: true, result: JSON.parse(row.result_json) };
        }
        throw new Error('KAVACH_REPLAY_PENDING: duplicate request while the original is still in flight');
      }
      this.db.prepare(`
        INSERT INTO idempotent_requests (method, request_id, params_hash, state)
        VALUES (?, ?, ?, 'pending')
      `).run(method, requestId, paramsHash);
      this.db.exec('COMMIT');
      return { replayed: false };
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch (_) { /* already rolled back above */ }
      throw err;
    }
  }

  completeIdempotentRequest(method, requestId, result) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    const serialized = JSON.stringify(result);
    const updated = this.db.prepare(`
      UPDATE idempotent_requests
      SET state = 'completed', result_json = ?, updated_at = datetime('now')
      WHERE method = ? AND request_id = ? AND state = 'pending'
    `).run(serialized, method, requestId);
    if (Number(updated.changes) !== 1) {
      throw new Error('KAVACH_REPLAY_STATE_LOST: pending request record disappeared before completion');
    }
  }

  releaseIdempotentRequest(method, requestId) {
    if (!this.db) return;
    this.db.prepare(
      "DELETE FROM idempotent_requests WHERE method = ? AND request_id = ? AND state = 'pending'"
    ).run(method, requestId);
  }

  /**
   * Events for one session, oldest first.
   *
   * `event_seq` and `timestamp_ns` come back as a number when the value is
   * exactly representable and as an exact decimal string when it is not, so a
   * 64-bit nanosecond timestamp survives the read without loss. Nothing else
   * about the row changes.
   */
  getEvents(sessionId, limit = 1000, offset = 0) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    const statement = this.db.prepare(`
      SELECT
        event_id AS event_id,
        event_seq,
        session_id,
        event_type,
        timestamp_ns,
        actor_type,
        actor_id,
        payload_json,
        prev_hash,
        event_hash,
        created_at
      FROM events WHERE session_id = ?
      ORDER BY event_seq ASC
      LIMIT ? OFFSET ?
    `);
    // Read integers as BigInt so the 64-bit value is not coerced before we
    // decide how to represent it. The events table has exactly two INTEGER
    // columns (event_seq, timestamp_ns); both are converted below, so no BigInt
    // can reach a caller or a JSON serialiser.
    statement.setReadBigInts(true);
    return statement.all(sessionId, limit, offset).map((row) => ({
      ...row,
      event_seq: exactInteger(row.event_seq),
      timestamp_ns: exactInteger(row.timestamp_ns),
    }));
  }

  getHead(sessionId) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    const statement = this.db.prepare(
      'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
    );
    // Same rule as getEvents, so head_seq and event_seq stay comparable even if
    // a sequence ever grows past the safe integer range.
    statement.setReadBigInts(true);
    const row = statement.get(sessionId);
    return row ? { ...row, head_seq: exactInteger(row.head_seq) } : row;
  }

  // Register a session before it has evidence. This is what lets a genuinely
  // new empty session be distinguished from a session whose rows were deleted.
  registerSession(sessionId, { actorType = 'agent', actorId = 'unknown' } = {}) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    if (typeof sessionId !== 'string' || !sessionId) throw new Error('sessionId required');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare(`
        INSERT INTO session_registry (session_id, event_count, head_seq, head_hash, actor_type, actor_id)
        VALUES (?, 0, NULL, NULL, ?, ?)
        ON CONFLICT(session_id) DO NOTHING
      `).run(sessionId, actorType, actorId);
      this.db.exec('COMMIT');
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch (_) {}
      throw err;
    }
  }

  verifyChain(sessionId) {
    if (!this.db) {
      return stateResult('unavailable', { known: false, reason: 'FlightRecorder not opened' });
    }
    try {
      return this._verifyChain(sessionId);
    } catch (err) {
      return stateResult('unavailable', {
        known: false,
        reason: `verification failed: ${err.message || String(err)}`,
      });
    }
  }

  _verifyChain(sessionId) {
    const head = this.db.prepare(
      'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
    ).get(sessionId);
    const v1Registry = this.db.prepare(
      'SELECT session_id, event_count, head_seq, head_hash FROM session_registry WHERE session_id = ?'
    ).get(sessionId);
    const v2Registry = this.db.prepare(
      'SELECT * FROM evidence_sessions WHERE session_id = ?'
    ).get(sessionId);
    const chainStatement = this.db.prepare(`
      SELECT event_id, event_seq, event_hash, prev_hash, payload_json,
             schema_version, session_seq, record_json, client_event_id,
             session_id, event_type, timestamp_ns, actor_type, actor_id
      FROM events WHERE session_id = ? ORDER BY event_seq ASC
    `);
    chainStatement.setReadBigInts(true);
    const events = chainStatement.all(sessionId).map((ev) => ({
      ...ev,
      event_seq: exactInteger(ev.event_seq),
      session_seq: ev.session_seq === null ? null : exactInteger(ev.session_seq),
      schema_version: Number(ev.schema_version),
    }));
    const schemaVersions = [...new Set(events.map((ev) => ev.schema_version))].sort((a, b) => a - b);
    const registry = v2Registry || v1Registry;
    const known = Boolean(registry || head || events.length > 0);

    if (!head && events.length === 0) {
      if (registry && Number(registry.event_count) > 0) {
        return stateResult('incomplete', {
          known: true,
          events: 0,
          reason: 'session is registered with evidence but no events or head remain',
        });
      }
      return stateResult('empty', {
        known,
        events: 0,
        ...(registry ? { reason: 'session is registered but has no evidence yet' } : {}),
      });
    }
    if (!head) {
      return stateResult('incomplete', {
        known: true,
        events: events.length,
        corruptedSeq: events[0].event_seq,
        schemaVersions,
        reason: 'events exist but the hash head is missing',
      });
    }
    if (events.length === 0) {
      return stateResult('incomplete', {
        known: true,
        events: 0,
        corruptedSeq: head.head_seq,
        headSeq: head.head_seq,
        headHash: head.head_hash,
        reason: 'hash head exists but all session events are missing',
      });
    }

    // The authoritative metadata is v2's registry when the v2 writer created
    // the session, otherwise the v1 registry added by this version.
    const metadataCount = registry ? Number(registry.event_count) : null;
    const metadataV2Count = v2Registry ? Number(v2Registry.v2_count) : null;

    let prevHash = ZERO_HASH;
    let lastValidSeq = 0;
    let valid = true;
    let corruptedSeq = null;
    let reason = null;
    let v2Seen = 0;
    let v2Genesis = null;

    for (const ev of events) {
      if (ev.prev_hash !== prevHash) {
        valid = false;
        corruptedSeq = ev.event_seq;
        reason = 'stored previous hash does not match the chain';
        break;
      }

      if (ev.schema_version === 2) {
        if (!v2Registry) {
          valid = false;
          corruptedSeq = ev.event_seq;
          reason = 'v2 record has no session registry';
          break;
        }
        v2Seen += 1;
        if (v2Genesis === null) v2Genesis = ev.event_hash;
        const checked = verifyRecord(ev.record_json, {
          sessionId: ev.session_id,
          eventId: ev.event_id,
          seq: v2Seen,
          ledgerSeq: ev.event_seq,
          prevHash,
          timestampNs: String(ev.timestamp_ns),
          eventType: ev.event_type,
          actorType: ev.actor_type,
          actorId: ev.actor_id,
          eventHash: ev.event_hash,
          clientEventId: ev.client_event_id,
          payloadJson: ev.payload_json,
        });
        if (!checked.ok) {
          valid = false;
          corruptedSeq = ev.event_seq;
          reason = checked.reason;
          break;
        }
        if (Number(ev.session_seq) !== v2Seen) {
          valid = false;
          corruptedSeq = ev.event_seq;
          reason = 'session sequence gap';
          break;
        }
      } else if (ev.schema_version === 1) {
        const expectedHash = hashEvent(prevHash, ev.payload_json);
        if (ev.event_hash !== expectedHash) {
          valid = false;
          corruptedSeq = ev.event_seq;
          reason = 'legacy record hash mismatch';
          break;
        }
      } else {
        return stateResult('unsupported', {
          known: true,
          events: events.length,
          lastValidSeq,
          corruptedSeq: ev.event_seq,
          schemaVersions,
          reason: `unsupported evidence schema version ${String(ev.schema_version)}`,
        });
      }
      prevHash = ev.event_hash;
      lastValidSeq = ev.event_seq;
    }

    if (valid && metadataCount !== null && events.length < metadataCount) {
      // The links that survive are intact, but registered evidence is absent
      // (a deleted tail or intermediate row). This is incomplete, not tampered.
      return stateResult('incomplete', {
        known: true,
        events: events.length,
        lastValidSeq,
        corruptedSeq: lastValidSeq + 1,
        schemaVersions,
        reason: 'registered evidence is missing from the chain',
        ...(head ? { headSeq: head.head_seq, headHash: head.head_hash } : {}),
      });
    }

    // A truncated tail still verifies link-by-link, so compare against the
    // recorded head: the last surviving event must be the recorded head event.
    if (valid && (Number(lastValidSeq) !== Number(head.head_seq) || prevHash !== head.head_hash)) {
      valid = false;
      corruptedSeq = lastValidSeq + 1;
      reason = 'recorded head does not match the surviving tail';
    }

    if (valid && registry) {
      const last = events[events.length - 1];
      if (metadataCount !== events.length
        || (v2Registry && metadataV2Count !== v2Seen)) {
        valid = false;
        corruptedSeq = lastValidSeq + 1;
        reason = 'session registry count does not match the chain';
      } else if (v2Registry) {
        if (Number(v2Registry.head_seq) !== Number(last.event_seq)
          || v2Registry.head_event_id !== last.event_id
          || v2Registry.head_hash !== last.event_hash) {
          valid = false;
          corruptedSeq = lastValidSeq;
          reason = 'session registry head does not match the chain';
        } else if (v2Registry.genesis_hash !== v2Genesis
          || v2Registry.v2_genesis_hash !== v2Genesis) {
          valid = false;
          corruptedSeq = events[0].event_seq;
          reason = 'session registry genesis does not match the chain';
        } else if (v2Registry.state === 'retired') {
          const retired = last.event_type === 'evidence.session.retired' &&
            v2Registry.terminal_event_id === last.event_id &&
            v2Registry.terminal_hash === last.event_hash;
          if (!retired) {
            valid = false;
            corruptedSeq = lastValidSeq;
            reason = 'retired session terminal record is missing or changed';
          }
        } else if (v2Registry.terminal_event_id !== null || v2Registry.terminal_hash !== null) {
          valid = false;
          corruptedSeq = lastValidSeq;
          reason = 'session is active but has a terminal record';
        } else if (last.event_type === 'evidence.session.retired') {
          valid = false;
          corruptedSeq = lastValidSeq;
          reason = 'terminal event exists but the registry is still active';
        }
      } else {
        if (Number(v1Registry.head_seq) !== Number(last.event_seq)
          || v1Registry.head_hash !== last.event_hash) {
          valid = false;
          corruptedSeq = lastValidSeq;
          reason = 'session registry head does not match the chain';
        }
      }
    }

    if (!valid) {
      return stateResult('corrupted', {
        known: true,
        events: events.length,
        lastValidSeq,
        corruptedSeq,
        schemaVersions,
        reason,
        headSeq: head.head_seq,
        headHash: head.head_hash,
      });
    }

    return stateResult('verified', {
      known: true,
      events: events.length,
      lastValidSeq,
      corruptedSeq: null,
      schemaVersions,
      headSeq: head.head_seq,
      headHash: head.head_hash,
    });
  }

  countEvents(sessionId) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    return this.db.prepare(
      'SELECT COUNT(*) as count FROM events WHERE session_id = ?'
    ).get(sessionId).count;
  }
}

export { canonicalize, hashEvent, CanonicalizationError, CANONICAL_LIMITS };
