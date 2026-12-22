'use strict';

// Flight Recorder 64-bit timestamp correctness.
//
// `timestamp_ns` is a SQLite INTEGER carrying nanoseconds since the epoch
// (~1.79e18), which is past Number.MAX_SAFE_INTEGER. Before this suite, reading
// any such event threw ERR_OUT_OF_RANGE from node:sqlite, and coercing it by hand
// would have rounded it. These tests pin the representation rule and prove the
// hash chain is untouched by it.
//
// Everything runs on synthetic databases in a temporary directory.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

import { FlightRecorder } from '../../src/core/flight-recorder.js';

const HUGE = '1795249557145999872'; // > Number.MAX_SAFE_INTEGER (9007199254740991)
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

function withRecorder(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-fr-ts-'));
  const recorder = new FlightRecorder(path.join(dir, 'events.db'));
  recorder.open();
  return Promise.resolve(fn(recorder, dir, path.join(dir, 'events.db')))
    .finally(() => {
      try { recorder.close(); } catch {}
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

function event(eventId, timestampNs, eventType = 'tool.start') {
  return {
    eventId,
    eventType,
    timestampNs,
    actorType: 'agent',
    actorId: 'synthetic-agent',
    payload: { tool: 'fs.read', operation: 'read', decision: 'ALLOW' },
  };
}

describe('FlightRecorder 64-bit timestamps', () => {
  it('reads a timestamp above Number.MAX_SAFE_INTEGER as an exact decimal string', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-huge';
      await recorder.appendEvent(sessionId, event('e1', BigInt(HUGE)));

      const rows = recorder.getEvents(sessionId);

      assert.equal(rows.length, 1);
      assert.equal(typeof rows[0].timestamp_ns, 'string', 'must not be a lossy number');
      assert.equal(rows[0].timestamp_ns, HUGE);
      assert.ok(BigInt(rows[0].timestamp_ns) > BigInt(MAX_SAFE));
      // The safe column in the same row is still a number.
      assert.equal(typeof rows[0].event_seq, 'number');
    });
  });

  it('round-trips 1795249557145999872 without changing a single digit', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-roundtrip';
      await recorder.appendEvent(sessionId, event('e1', BigInt(HUGE)));

      const [row] = recorder.getEvents(sessionId);
      assert.equal(String(row.timestamp_ns), HUGE);
      assert.equal(BigInt(row.timestamp_ns).toString(), HUGE);

      // Second read from a fresh recorder instance, i.e. a real reopen.
      recorder.close();
      const again = new FlightRecorder(recorder.dbPath);
      again.open();
      try {
        const [row2] = again.getEvents(sessionId);
        assert.equal(row2.timestamp_ns, HUGE);
      } finally {
        again.close();
      }
    });
  });

  it('keeps ordinary timestamps as numbers, exactly as before', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-ordinary';
      const ordinary = [1000, 1795249557145, MAX_SAFE];
      for (let i = 0; i < ordinary.length; i += 1) {
        await recorder.appendEvent(sessionId, event(`e${i}`, ordinary[i]));
      }

      const rows = recorder.getEvents(sessionId);
      assert.deepEqual(rows.map((r) => r.timestamp_ns), ordinary);
      for (const row of rows) {
        assert.equal(typeof row.timestamp_ns, 'number');
        assert.equal(typeof row.event_seq, 'number');
      }
    });
  });

  it('reads a complete multi-event chain in order, with per-row representation', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-chain';
      const stamps = [1700000000000, BigInt(HUGE), 1700000000002];
      for (let i = 0; i < stamps.length; i += 1) {
        const result = await recorder.appendEvent(sessionId, event(`e${i}`, stamps[i]));
        assert.equal(result.status, 'inserted');
      }

      const rows = recorder.getEvents(sessionId);
      assert.equal(rows.length, 3);
      assert.deepEqual(rows.map((r) => r.event_id), ['e0', 'e1', 'e2']);
      assert.deepEqual(rows.map((r) => r.event_seq), rows.map((r) => r.event_seq).slice().sort((a, b) => a - b));
      assert.equal(typeof rows[0].timestamp_ns, 'number');
      assert.equal(rows[1].timestamp_ns, HUGE);
      assert.equal(typeof rows[2].timestamp_ns, 'number');
      // The chain is still valid with a mixed representation.
      assert.equal(recorder.verifyChain(sessionId).valid, true);
    });
  });

  it('leaves the recorded chain head identical across a read', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-head';
      await recorder.appendEvent(sessionId, event('e1', 1700000000000));
      await recorder.appendEvent(sessionId, event('e2', BigInt(HUGE)));

      const before = recorder.verifyChain(sessionId);
      const headBefore = recorder.getHead(sessionId);
      const rows = recorder.getEvents(sessionId);
      const after = recorder.verifyChain(sessionId);
      const headAfter = recorder.getHead(sessionId);

      assert.deepEqual(after, before, 'verification must not change after a read');
      assert.deepEqual(headAfter, headBefore, 'head must not change after a read');
      assert.equal(before.valid, true);
      assert.equal(before.events, rows.length);
      assert.equal(headBefore.head_seq, rows[rows.length - 1].event_seq);
    });
  });

  it('produces the same head hash regardless of the timestamp', async () => {
    await withRecorder(async (recorder) => {
      // Timestamps are not hashed: only the canonicalised payload is. Two very
      // different timestamps must therefore produce the same chain head.
      // Distinct event ids: appendEvent de-duplicates on event_id, so reusing one
      // would make the second write a no-op and leave no head to compare.
      await recorder.appendEvent('s-a', event('e1', 1000));
      await recorder.appendEvent('s-b', event('e2', BigInt(HUGE)));

      const a = recorder.getHead('s-a');
      const b = recorder.getHead('s-b');
      assert.equal(a.head_hash, b.head_hash);
    });
  });

  it('exports through JSON without precision loss or a BigInt throw', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-json';
      await recorder.appendEvent(sessionId, event('e1', BigInt(HUGE)));

      const rows = recorder.getEvents(sessionId);
      const serialised = JSON.stringify(rows); // would throw on a BigInt
      const parsed = JSON.parse(serialised);

      assert.equal(parsed[0].timestamp_ns, HUGE);
      assert.equal(BigInt(parsed[0].timestamp_ns).toString(), HUGE);
      assert.ok(!serialised.includes('n,'), 'no BigInt marker in the payload');
    });
  });

  it('an unknown session is explicitly empty, never verified', async () => {
    await withRecorder(async (recorder) => {
      assert.deepEqual(recorder.getEvents('no-such-session'), []);
      assert.deepEqual(recorder.getEvents('no-such-session', 10, 0), []);
      assert.equal(recorder.getHead('no-such-session'), undefined);
      const chain = recorder.verifyChain('no-such-session');
      assert.equal(chain.valid, false);
      assert.equal(chain.state, 'empty');
      assert.equal(chain.known, false);
      assert.equal(chain.events, 0);
    });
  });

  it('surfaces a malformed timestamp verbatim instead of throwing', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 's-malformed';
      await recorder.appendEvent(sessionId, event('e1', 1000));

      // A TEXT value that SQLite's integer affinity leaves as text, plus a REAL.
      // Neither can be produced through appendEvent; both must still be readable.
      const db = new DatabaseSync(recorder.dbPath);
      try {
        db.prepare(`
          INSERT INTO events (event_id, event_seq, session_id, event_type, timestamp_ns,
                              actor_type, actor_id, payload_json, prev_hash, event_hash)
          VALUES (?, (SELECT COALESCE(MAX(event_seq), 0) + 1 FROM events), ?, ?, ?,
                  'agent', 'raw', '{}', ?, ?)
        `).run('raw-text', sessionId, 'tool.start', 'not-a-timestamp', 'p', 'h');
        db.prepare(`
          INSERT INTO events (event_id, event_seq, session_id, event_type, timestamp_ns,
                              actor_type, actor_id, payload_json, prev_hash, event_hash)
          VALUES (?, (SELECT COALESCE(MAX(event_seq), 0) + 1 FROM events), ?, ?, ?,
                  'agent', 'raw', '{}', ?, ?)
        `).run('raw-real', sessionId, 'tool.start', 1.5, 'p', 'h');
      } finally {
        db.close();
      }

      const rows = recorder.getEvents(sessionId);
      assert.equal(rows.length, 3);
      assert.equal(rows[1].timestamp_ns, 'not-a-timestamp', 'text passes through unaltered');
      assert.equal(rows[2].timestamp_ns, 1.5, 'a REAL stays a number');
      assert.doesNotThrow(() => JSON.stringify(rows));
    });
  });

  it('does not write to a production database', async () => {
    // The suite only ever opens what withRecorder created.
    await withRecorder(async (recorder) => {
      assert.ok(recorder.dbPath.includes(os.tmpdir()), recorder.dbPath);
      assert.ok(!recorder.dbPath.includes(path.join(os.homedir(), '.kavach')));
    });
  });
});
