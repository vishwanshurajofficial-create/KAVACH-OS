'use strict';

import { DatabaseSync as Database } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { guardKavachPath } from './kavach-home.js';
import {
  EVIDENCE_SCHEMA,
  EvidenceEncodingError,
  canonicalizeV2,
  createRecord,
  parseRecord,
  recordHash,
  verifyRecord,
  ZERO_HASH,
} from './evidence-v2.js';

const DB_PATH = process.env.KAVACH_DB_PATH || path.join(os.homedir(), '.kavach', 'events.db');

function canonicalize(obj) {
  return JSON.stringify(obj, Object.keys(obj).sort());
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

// Caller clocks are untrusted. They are retained only as an observation next
// to the Core timestamp; they never order or authorise a record.
function normalizeClientObservedAt(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string' && value.length <= 128 && /^-?[0-9]+$/.test(value)) return value;
  return null;
}

// Serial write queue: SQLite allows only one writer at a time.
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

export class FlightRecorder {
  constructor(dbPath = DB_PATH, options = {}) {
    this.dbPath = dbPath;
    this.db = null;
    this.nowNs = options.nowNs || (() => BigInt(Date.now()) * 1_000_000n);
  }

  open() {
    // Guarded before anything touches the filesystem, and unconditionally: the
    // earlier version only checked when the directory was missing, so a test that
    // resolved the production database found the directory already there and went
    // straight to opening it.
    guardKavachPath(this.dbPath, 'flight recorder database');
    const dir = path.dirname(this.dbPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    this.db = new Database(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL');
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
    `);

    // Additive migration. Existing rows stay schema v1 and keep their original
    // hash rule; only new Core writes use the v2 envelope.
    const columns = new Set(
      this.db.prepare('PRAGMA table_info(events)').all().map((column) => column.name)
    );
    const additions = [
      ['schema_version', 'INTEGER NOT NULL DEFAULT 1'],
      ['session_seq', 'INTEGER'],
      ['record_json', 'TEXT'],
      ['client_event_id', 'TEXT'],
    ];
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

    return await enqueueWrite(() => {
      // The queue outlives this call: a stop() between enqueue and execution
      // used to dereference a closed database, and the rejection surfaces as an
      // unhandled one because security-event writes are fire-and-forget. A closed
      // recorder is an evidence failure, which callers already handle as a denial.
      if (!this.db) throw new Error('FlightRecorder closed before the write executed');
      const prevHead = this.db.prepare(
        'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
      ).get(sessionId);
      const prevHash = prevHead ? prevHead.head_hash : '0'.repeat(64);
      const payloadJson = canonicalize(event.payload);
      const eventHash = hashEvent(prevHash, payloadJson);

      const existing = this.db.prepare(
        'SELECT event_seq, prev_hash, payload_json FROM events WHERE event_id = ?'
      ).get(event.eventId);
      if (existing) {
        return existing.payload_json === payloadJson
          ? { status: 'duplicate', eventSeq: existing.event_seq }
          : { status: 'corrupted', eventSeq: existing.event_seq };
      }

      // event_seq is globally UNIQUE, so it must be allocated from the global
      // maximum. Numbering it per session collides as soon as a second session
      // is written to the same database.
      const insertEvent = this.db.prepare(`
        INSERT INTO events (event_id, event_seq, session_id, event_type, timestamp_ns,
                            actor_type, actor_id, payload_json, prev_hash, event_hash)
        VALUES (?, (SELECT COALESCE(MAX(event_seq), 0) + 1 FROM events),
                ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      const upsertHead = this.db.prepare(`
        INSERT INTO hash_head (session_id, head_seq, head_hash)
        VALUES (?, (SELECT COALESCE(MAX(event_seq), 0) FROM events WHERE session_id = ?), ?)
        ON CONFLICT(session_id) DO UPDATE SET
          head_seq = excluded.head_seq,
          head_hash = excluded.head_hash,
          updated_at = datetime('now')
      `);

      const updateRegisteredSession = this.db.prepare(`
        UPDATE evidence_sessions SET
          event_count = event_count + 1,
          head_seq = (SELECT MAX(event_seq) FROM events WHERE session_id = ?),
          head_event_id = ?,
          head_hash = ?,
          updated_at = datetime('now')
        WHERE session_id = ? AND state = 'active'
      `);

      try {
        this.db.exec('BEGIN IMMEDIATE');
        const registered = this.db.prepare(
          'SELECT state FROM evidence_sessions WHERE session_id = ?'
        ).get(sessionId);
        if (registered && registered.state !== 'active') {
          throw new Error('evidence session is retired');
        }
        insertEvent.run(
          event.eventId, sessionId, event.eventType, event.timestampNs,
          event.actorType, event.actorId, payloadJson, prevHash, eventHash
        );
        upsertHead.run(sessionId, sessionId, eventHash);
        if (registered) {
          updateRegisteredSession.run(sessionId, event.eventId, eventHash, sessionId);
        }
        this.db.exec('COMMIT');
        const newSeq = this.db.prepare(
          'SELECT MAX(event_seq) as seq FROM events WHERE session_id = ?'
        ).get(sessionId).seq;
        return { status: 'inserted', eventSeq: newSeq, eventHash };
      } catch (err) {
        try { this.db.exec('ROLLBACK'); } catch (_) {}
        return { status: 'corrupted', error: err.message };
      }
    });
  }

  /**
   * Append one Core-authored v2 record. Client-supplied identity, sequence and
   * timestamp are not inputs here: only the Core chooses them.
   */
  async appendEventV2(sessionId, input = {}) {
    if (!this.db) throw new Error('FlightRecorder not opened');

    return await enqueueWrite(() => {
      if (!this.db) throw new Error('FlightRecorder closed before the write executed');
      try {
        const clientEventId = typeof input.clientEventId === 'string' &&
          input.clientEventId.length > 0 && input.clientEventId.length <= 256
          ? input.clientEventId
          : null;
        const clientObservedAt = normalizeClientObservedAt(input.clientObservedAt);

        if (clientEventId) {
          const prior = this.db.prepare(`
            SELECT event_seq, event_hash, record_json, payload_json, event_type
            FROM events WHERE session_id = ? AND client_event_id = ?
              AND schema_version = 2
          `).get(sessionId, clientEventId);
          if (prior) {
            const samePayload = Object.prototype.hasOwnProperty.call(input, 'payload')
              ? input.payload
              : null;
            const same = prior.event_type === input.eventType &&
              prior.payload_json === canonicalizeV2(samePayload);
            return same
              ? {
                  status: 'duplicate',
                  eventSeq: prior.event_seq,
                  eventHash: prior.event_hash,
                  eventId: JSON.parse(prior.record_json).eventId,
                  schemaVersion: 2,
                }
              : { status: 'corrupted', error: 'client event id was reused with different content' };
          }
        }

        const registry = this.db.prepare(
          'SELECT event_count, v2_count, state, head_seq, head_hash FROM evidence_sessions WHERE session_id = ?'
        ).get(sessionId);
        if (registry && registry.state !== 'active' && !input.retire) {
          return { status: 'corrupted', error: 'evidence session is retired' };
        }
        const head = this.db.prepare(
          'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
        ).get(sessionId);
        const last = this.db.prepare(
          'SELECT event_seq, event_hash FROM events WHERE session_id = ? ORDER BY event_seq DESC LIMIT 1'
        ).get(sessionId);
        if (registry) {
          if (!head || !last
            || Number(registry.event_count) !== Number(this.db.prepare(
              'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
            ).get(sessionId).count)
            || Number(registry.head_seq) !== Number(head.head_seq)
            || registry.head_hash !== head.head_hash
            || last.event_hash !== head.head_hash) {
            return { status: 'corrupted', error: 'session head or registry does not match its chain' };
          }
          if (Number(registry.v2_count) !== Number(this.db.prepare(
            "SELECT COUNT(*) AS count FROM events WHERE session_id = ? AND schema_version = 2"
          ).get(sessionId).count)) {
            return { status: 'corrupted', error: 'session v2 count does not match its chain' };
          }
        } else {
          const v2Rows = this.db.prepare(
            'SELECT COUNT(*) AS count FROM events WHERE session_id = ? AND schema_version = 2'
          ).get(sessionId).count;
          if (v2Rows !== 0 || (head && !last) || (head && last.event_hash !== head.head_hash)) {
            return { status: 'corrupted', error: 'session has no registry for its recorded chain' };
          }
        }
        const prevHash = head ? head.head_hash : ZERO_HASH;
        const seq = registry ? Number(registry.v2_count) + 1 : 1;
        const nextLedgerSeq = this.db.prepare(
          'SELECT COALESCE(MAX(event_seq), 0) + 1 AS seq FROM events'
        ).get().seq;
        const timestampNs = this.nowNs();
        if (typeof timestampNs !== 'bigint' && typeof timestampNs !== 'number' &&
            typeof timestampNs !== 'string') {
          throw new Error('clock returned an unsupported timestamp');
        }
        const eventId = crypto.randomUUID();
        const built = createRecord({
          sessionId,
          eventId,
          seq,
          ledgerSeq: Number(nextLedgerSeq),
          prevHash,
          timestampNs: String(timestampNs),
          actorType: input.actorType,
          actorId: input.actorId,
          eventType: input.eventType,
          clientEventId,
          clientObservedAt,
          policy: input.policy,
          payload: Object.prototype.hasOwnProperty.call(input, 'payload') ? input.payload : null,
        });

        const insertEvent = this.db.prepare(`
          INSERT INTO events (event_id, event_seq, session_id, event_type, timestamp_ns,
                              actor_type, actor_id, payload_json, prev_hash, event_hash,
                              schema_version, session_seq, record_json, client_event_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?)
        `);
        const upsertHead = this.db.prepare(`
          INSERT INTO hash_head (session_id, head_seq, head_hash)
          VALUES (?, ?, ?)
          ON CONFLICT(session_id) DO UPDATE SET
            head_seq = excluded.head_seq,
            head_hash = excluded.head_hash,
            updated_at = datetime('now')
        `);
        const priorRows = registry ? 0 : this.db.prepare(
          'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
        ).get(sessionId).count;
        const upsertSession = this.db.prepare(`
          INSERT INTO evidence_sessions
            (session_id, event_count, v2_count, genesis_hash, v2_genesis_hash,
             head_seq, head_event_id, head_hash, state)
          VALUES (?, ?, 1, ?, ?, ?, ?, ?, 'active')
          ON CONFLICT(session_id) DO UPDATE SET
            event_count = event_count + 1,
            v2_count = v2_count + 1,
            v2_genesis_hash = COALESCE(v2_genesis_hash, excluded.v2_genesis_hash),
            head_seq = excluded.head_seq,
            head_event_id = excluded.head_event_id,
            head_hash = excluded.head_hash,
            updated_at = datetime('now')
        `);

        const retireSessionRow = input.retire ? this.db.prepare(`
          UPDATE evidence_sessions SET
            state = 'retired',
            terminal_event_id = ?,
            terminal_hash = ?,
            updated_at = datetime('now')
          WHERE session_id = ? AND head_event_id = ?
        `) : null;
        this.db.exec('BEGIN IMMEDIATE');
        insertEvent.run(
          eventId, Number(nextLedgerSeq), sessionId, input.eventType,
          BigInt(built.record.timestampNs), input.actorType, input.actorId,
          canonicalizeV2(built.record.payload), prevHash, built.eventHash,
          seq, built.recordJson, clientEventId
        );
        upsertHead.run(sessionId, Number(nextLedgerSeq), built.eventHash);
        upsertSession.run(
          sessionId, priorRows + 1, built.eventHash, built.eventHash,
          Number(nextLedgerSeq), eventId, built.eventHash
        );
        if (retireSessionRow) {
          const retired = retireSessionRow.run(eventId, built.eventHash, sessionId, eventId);
          if (retired.changes !== 1) throw new Error('terminal record could not be committed');
        }
        this.db.exec('COMMIT');
        return {
          status: 'inserted',
          eventSeq: Number(nextLedgerSeq),
          eventHash: built.eventHash,
          eventId,
          timestampNs: built.record.timestampNs,
          schemaVersion: 2,
        };
      } catch (err) {
        try { this.db.exec('ROLLBACK'); } catch (_) {}
        return {
          status: 'corrupted',
          error: err instanceof EvidenceEncodingError ? err.message : err.message,
        };
      }
    });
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
        created_at,
        schema_version,
        session_seq,
        record_json,
        client_event_id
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
      schema_version: Number(row.schema_version),
      session_seq: row.session_seq === null ? null : exactInteger(row.session_seq),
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

  verifyChain(sessionId) {
    if (!this.db) throw new Error('FlightRecorder not opened');

    const head = this.db.prepare(
      'SELECT head_seq, head_hash FROM hash_head WHERE session_id = ?'
    ).get(sessionId);
    const registry = this.db.prepare(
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

    // An unknown session is explicitly unknown rather than silently "valid".
    // A session that was registered or headed and has lost its rows is invalid.
    if (!head && events.length === 0) {
      return registry
        ? {
            valid: false, known: true, lastValidSeq: 0, events: 0,
            corruptedSeq: null, reason: 'registered session has no events',
          }
        : { valid: true, known: false, lastValidSeq: 0, events: 0 };
    }
    if (!head) {
      return {
        valid: false, known: true, lastValidSeq: 0, events: events.length,
        corruptedSeq: events[0].event_seq, reason: 'missing hash head',
      };
    }
    if (events.length === 0) {
      return {
        valid: false, known: true, lastValidSeq: 0, events: 0,
        corruptedSeq: head.head_seq, reason: 'all session events are missing',
        headSeq: head.head_seq, headHash: head.head_hash,
      };
    }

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

      if (Number(ev.schema_version) === 2) {
        if (!registry) {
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
      } else {
        const expectedHash = hashEvent(prevHash, ev.payload_json);
        if (ev.event_hash !== expectedHash) {
          valid = false;
          corruptedSeq = ev.event_seq;
          reason = 'legacy record hash mismatch';
          break;
        }
      }
      prevHash = ev.event_hash;
      lastValidSeq = ev.event_seq;
    }

    // A truncated tail still verifies link-by-link, so compare against the
    // recorded head: the last surviving event must be the recorded head event.
    if (valid && (lastValidSeq !== head.head_seq || prevHash !== head.head_hash)) {
      valid = false;
      corruptedSeq = lastValidSeq + 1;
      reason = 'recorded head does not match the surviving tail';
    }

    if (valid && registry) {
      const last = events[events.length - 1];
      if (registry.event_count !== events.length || registry.v2_count !== v2Seen) {
        valid = false;
        corruptedSeq = lastValidSeq + 1;
        reason = 'session registry count does not match the chain';
      } else if (registry.head_seq !== last.event_seq ||
                 registry.head_event_id !== last.event_id ||
                 registry.head_hash !== last.event_hash) {
        valid = false;
        corruptedSeq = lastValidSeq;
        reason = 'session registry head does not match the chain';
      } else if (registry.genesis_hash !== v2Genesis ||
                 registry.v2_genesis_hash !== v2Genesis) {
        valid = false;
        corruptedSeq = events[0].event_seq;
        reason = 'session registry genesis does not match the chain';
      } else if (registry.state === 'retired') {
        const retired = last.event_type === 'evidence.session.retired' &&
          registry.terminal_event_id === last.event_id &&
          registry.terminal_hash === last.event_hash;
        if (!retired) {
          valid = false;
          corruptedSeq = lastValidSeq;
          reason = 'retired session terminal record is missing or changed';
        }
      } else if (registry.terminal_event_id !== null ||
                 registry.terminal_hash !== null) {
        valid = false;
        corruptedSeq = lastValidSeq;
        reason = 'session is active but has a terminal record';
      } else if (last.event_type === 'evidence.session.retired') {
        valid = false;
        corruptedSeq = lastValidSeq;
        reason = 'terminal event exists but the registry is still active';
      }
    }

    return {
      valid,
      known: true,
      lastValidSeq,
      events: events.length,
      corruptedSeq,
      ...(reason ? { reason } : {}),
      headSeq: head.head_seq,
      headHash: head.head_hash,
    };
  }

  async retireSession(sessionId, reason = 'session closed') {
    if (!this.db) throw new Error('FlightRecorder not opened');
    const existing = this.db.prepare(
      'SELECT state FROM evidence_sessions WHERE session_id = ?'
    ).get(sessionId);
    if (existing && existing.state === 'retired') return { status: 'retired' };

    // The terminal event, the head and the retired state commit in one
    // transaction, so a crash cannot leave an "active" session with a terminal.
    const appended = await this.appendEventV2(sessionId, {
      eventType: 'evidence.session.retired',
      actorType: 'system',
      actorId: 'core',
      payload: { reason: String(reason).slice(0, 512) },
      retire: true,
    });
    return appended.status === 'inserted' ? { ...appended, status: 'retired' } : appended;
  }

  verifyAll() {
    if (!this.db) throw new Error('FlightRecorder not opened');
    const sessions = new Set();
    for (const row of this.db.prepare(
      'SELECT DISTINCT session_id FROM events UNION SELECT session_id FROM hash_head UNION SELECT session_id FROM evidence_sessions'
    ).all()) sessions.add(row.session_id);
    const results = [];
    for (const sessionId of sessions) {
      results.push({ sessionId, ...this.verifyChain(sessionId) });
    }
    return {
      valid: results.every((result) => result.valid),
      sessions: results.length,
      invalid: results.filter((result) => !result.valid),
    };
  }

  countEvents(sessionId) {
    if (!this.db) throw new Error('FlightRecorder not opened');
    return this.db.prepare(
      'SELECT COUNT(*) as count FROM events WHERE session_id = ?'
    ).get(sessionId).count;
  }
}

export { canonicalize, hashEvent };
