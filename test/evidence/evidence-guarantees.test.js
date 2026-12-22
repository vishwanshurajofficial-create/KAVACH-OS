'use strict';

// What the local hash chain does and does not establish. These tests are the
// executable half of desktop/SECURITY-CLAIMS.md's evidence-guarantee matrix.
// They deliberately pin the limits: metadata outside the payload hash, global
// ordering across sessions, provenance, process attribution, and rewrite of
// rows+head are not established by verify-chain.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

import { FlightRecorder, hashEvent } from '../../src/core/flight-recorder.js';

async function withRecorder(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-guarantees-'));
  const dbPath = path.join(dir, 'events.db');
  const recorder = new FlightRecorder(dbPath);
  recorder.open();
  try {
    await fn(recorder, dir, dbPath);
  } finally {
    try { recorder.close(); } catch (_) {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function event(eventId, payload, timestampNs = 1000) {
  return {
    eventId,
    eventType: 'runtime.capability',
    timestampNs,
    actorType: 'agent',
    actorId: 'agent-1',
    payload,
  };
}

function direct(dbPath, fn) {
  const db = new DatabaseSync(dbPath);
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

describe('Evidence guarantees and limits', () => {
  it('establishes payload integrity and ordering within a session', async () => {
    await withRecorder(async (recorder, dir, dbPath) => {
      const sessionId = 'ordered';
      for (const [index, value] of ['/a', '/b', '/c'].entries()) {
        await recorder.appendEvent(sessionId, event(`e-${index}`, {
          operation: 'fs.read',
          resource: { type: 'path', value },
        }, 1000 + index));
      }
      const rows = recorder.getEvents(sessionId);
      assert.equal(rows.length, 3);
      assert.equal(rows[0].event_hash, hashEvent('0'.repeat(64), rows[0].payload_json));
      assert.equal(rows[1].event_hash, hashEvent(rows[0].event_hash, rows[1].payload_json));
      assert.equal(rows[2].event_hash, hashEvent(rows[1].event_hash, rows[2].payload_json));
      assert.equal(recorder.verifyChain(sessionId).valid, true);

      // Changing the order of rows changes the order of payloads, which breaks
      // the predecessor links: order inside a session is part of the chain.
      direct(dbPath, (db) => {
        db.prepare('UPDATE events SET event_seq = ? WHERE event_id = ?').run(100, 'e-1');
      });
      assert.deepEqual(recorder.getEvents(sessionId).map((row) => row.event_id), ['e-0', 'e-2', 'e-1']);
      assert.equal(recorder.verifyChain(sessionId).valid, false);
    });
  });

  it('does not cover event metadata stored outside the payload hash', async () => {
    await withRecorder(async (recorder, dir, dbPath) => {
      const sessionId = 'metadata';
      await recorder.appendEvent(sessionId, event('e-0', { operation: 'fs.read', decision: 'ALLOW' }, 1000));
      await recorder.appendEvent(sessionId, event('e-1', { operation: 'fs.read', decision: 'ALLOW' }, 2000));
      assert.equal(recorder.verifyChain(sessionId).valid, true);

      // Same-UID writer changes the event type, actor, timestamp, and event id.
      // These columns are not inputs to the hash; verify-chain still passes.
      direct(dbPath, (db) => {
        db.prepare(`UPDATE events
          SET event_type = ?, actor_type = ?, actor_id = ?, timestamp_ns = ?, event_id = ?
          WHERE event_seq = 1`).run('runtime.denied', 'system', 'forged-actor', 999999999999, 'forged-id');
      });

      const [changed] = recorder.getEvents(sessionId);
      assert.equal(changed.event_type, 'runtime.denied');
      assert.equal(changed.actor_id, 'forged-actor');
      assert.equal(changed.timestamp_ns, 999999999999);
      assert.equal(changed.event_id, 'forged-id');
      assert.equal(
        recorder.verifyChain(sessionId).valid,
        true,
        'the chain is documented as covering payload bytes, not row metadata',
      );
    });
  });

  it('does not bind a global order across sessions', async () => {
    await withRecorder(async (recorder) => {
      const payload = { operation: 'fs.read', resource: { type: 'path', value: '/same' } };
      const a = await recorder.appendEvent('session-a', event('a-1', payload, 1000));
      const b = await recorder.appendEvent('session-b', event('b-1', payload, 2000));

      assert.equal(a.status, 'inserted');
      assert.equal(b.status, 'inserted');
      // Global event_seq differs (1 vs 2), but each session's chain starts at
      // zero; the identical payload hashes identically. Session interleaving is
      // stored in event_seq, not attested by either chain.
      assert.notEqual(a.eventSeq, b.eventSeq);
      assert.equal(a.eventHash, b.eventHash);
      assert.equal(recorder.verifyChain('session-a').valid, true);
      assert.equal(recorder.verifyChain('session-b').valid, true);
    });
  });

  it('records writer-supplied claims; verification is not provenance or attribution', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 'claims';
      // A direct recorder write can claim any operation, resource, peer and
      // outcome. verifyChain confirms the bytes and links, not that the
      // operation happened or that the peer fields came from the OS.
      const appended = await recorder.appendEvent(sessionId, {
        ...event('fabricated', {
          operation: 'fs.read',
          decision: 'ALLOW',
          resource: { type: 'path', value: '/etc/passwd' },
          peerUid: 0,
          peerPid: 1,
          peerStart: 'not-a-real-process',
          actorId: 'root',
        }),
        actorType: 'agent',
        actorId: 'root',
      });
      assert.equal(appended.status, 'inserted');
      assert.equal(recorder.verifyChain(sessionId).valid, true);
    });
  });

  it('a same-UID writer can rebuild rows and head; there is no external anchor', async () => {
    await withRecorder(async (recorder, dir, dbPath) => {
      const sessionId = 'rewrite';
      await recorder.appendEvent(sessionId, event('e-0', {
        operation: 'fs.read',
        decision: 'ALLOW',
        resource: { type: 'path', value: '/workspace/original.txt' },
      }));
      assert.equal(recorder.verifyChain(sessionId).valid, true);

      // Rewrite the stored payload by removing the session's rows, head and
      // registry entry, then re-appending a different claim. Because all three
      // are erased, the chain and head are recomputed consistently and
      // verification passes. This is the documented A3 limit: the chain is not
      // an external anchor and does not resist a same-UID writer who controls
      // rows, head and registry metadata together. Deleting only some of them
      // leaves an incomplete/corrupted state, which is asserted separately.
      direct(dbPath, (db) => {
        db.prepare('DELETE FROM events WHERE session_id = ?').run(sessionId);
        db.prepare('DELETE FROM hash_head WHERE session_id = ?').run(sessionId);
        db.prepare('DELETE FROM session_registry WHERE session_id = ?').run(sessionId);
      });
      await recorder.appendEvent(sessionId, event('e-0', {
        operation: 'fs.read',
        decision: 'ALLOW',
        resource: { type: 'path', value: '/workspace/rewritten.txt' },
      }));

      const [row] = recorder.getEvents(sessionId);
      assert.equal(JSON.parse(row.payload_json).resource.value, '/workspace/rewritten.txt');
      assert.equal(recorder.verifyChain(sessionId).valid, true);
      assert.equal(row.event_hash, crypto.createHash('sha256').update('0'.repeat(64) + row.payload_json).digest('hex'));
    });
  });
});
