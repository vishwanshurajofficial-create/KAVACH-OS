'use strict';

// P1-2 adversarial tests: verification returns an explicit state, not a
// "valid" boolean that conflates an empty session, deleted evidence and a
// tampered chain. Authentic v1 and v2 rows in the fixtures were produced by the
// local v0.2.0 candidate writer at commit e3db2b7 (v2 code from fe9ad7a); the
// fixture is read and verified here, never rewritten.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { FlightRecorder } from '../../src/core/flight-recorder.js';

const ZERO_HASH = '0'.repeat(64);
const FIXTURE = fileURLToPath(new URL('../fixtures/evidence-v2/candidate-v2.db', import.meta.url));
const FIXTURE_SHA256 = 'cf526d1f954f248e49aa053368371e6190ee5f5902dc2955fde9f06d2c31408d';

function withRecorder(fn) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-states-')));
  const dbPath = path.join(dir, 'events.db');
  const recorder = new FlightRecorder(dbPath, { busyTimeout: 1000, busyRetries: 100 });
  recorder.open();
  return Promise.resolve(fn(recorder, dir)).finally(() => {
    try { recorder.close(); } catch (_) {}
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
  });
}

function append(recorder, sessionId, eventId, timestampNs = Date.now()) {
  return recorder.appendEvent(sessionId, {
    eventId,
    eventType: 'fs.read.result',
    timestampNs,
    actorType: 'agent',
    actorId: 'agent:1',
    payload: { eventId },
  });
}

// The property the Mission 2 review specifically asked for: these states were
// previously reported as valid:true. A regression to that behavior fails here.
function assertNotValid(chain, state) {
  assert.equal(chain.valid, false, `${state} must never be presented as valid`);
  assert.equal(chain.state, state);
}

function assertNoInvalidAssumption(chain) {
  assert.equal(chain.valid, chain.state === 'verified');
}

describe('P1-2 verification states', () => {
  test('a populated, intact chain is verified and reports the computed head', () => withRecorder(async (recorder) => {
    await append(recorder, 's-ok', 'e1', 1000);
    await append(recorder, 's-ok', 'e2', 2000);
    const chain = recorder.verifyChain('s-ok');
    assert.equal(chain.state, 'verified');
    assert.equal(chain.valid, true);
    assert.equal(chain.known, true);
    assert.equal(chain.events, 2);
    assert.equal(chain.lastValidSeq, 2);
    assert.equal(chain.corruptedSeq, null);
    assert.deepEqual(chain.schemaVersions, [1]);
    assert.equal(chain.headSeq, 2);
    assert.equal(chain.headHash, recorder.getHead('s-ok').head_hash);
    assertNoInvalidAssumption(chain);
  }));

  test('an uninitialized session is empty and explicitly unknown', () => withRecorder(async (recorder) => {
    const chain = recorder.verifyChain('never-seen');
    assertNotValid(chain, 'empty');
    assert.equal(chain.known, false, 'no registry, head or rows means no evidence was ever recorded');
    assert.equal(chain.events, 0);
    assert.equal(chain.lastValidSeq, 0);
    assertNoInvalidAssumption(chain);
  }));

  test('a registered empty session is empty but known, distinct from uninitialized', () => withRecorder(async (recorder) => {
    recorder.registerSession('s-empty', { actorType: 'agent', actorId: 'agent:2' });
    const empty = recorder.verifyChain('s-empty');
    assertNotValid(empty, 'empty');
    assert.equal(empty.known, true, 'authoritative metadata proves the session exists');
    assert.equal(empty.events, 0);
    assert.equal(recorder.getEvents('s-empty').length, 0);
    assert.equal(recorder.verifyChain('still-unseen').known, false);
  }));

  test('events without a head are incomplete, not valid', () => withRecorder(async (recorder) => {
    await append(recorder, 's-no-head', 'e1', 1000);
    await append(recorder, 's-no-head', 'e2', 2000);
    recorder.db.prepare('DELETE FROM hash_head WHERE session_id = ?').run('s-no-head');

    const chain = recorder.verifyChain('s-no-head');
    assertNotValid(chain, 'incomplete');
    assert.equal(chain.known, true);
    assert.equal(chain.events, 2);
    assert.equal(chain.corruptedSeq, 1, 'the first surviving event has no head to anchor it');
    assert.match(chain.reason, /hash head is missing/);
    assertNoInvalidAssumption(chain);
  }));

  test('a head without its events is incomplete, not valid', () => withRecorder(async (recorder) => {
    await append(recorder, 's-no-events', 'e1', 1000);
    await append(recorder, 's-no-events', 'e2', 2000);
    recorder.db.prepare('DELETE FROM events WHERE session_id = ?').run('s-no-events');

    const chain = recorder.verifyChain('s-no-events');
    assertNotValid(chain, 'incomplete');
    assert.equal(chain.known, true);
    assert.equal(chain.events, 0);
    assert.equal(chain.corruptedSeq, 2);
    assert.equal(chain.headSeq, 2);
    assert.match(chain.reason, /all session events are missing/);
    assertNoInvalidAssumption(chain);
  }));

  test('deleting every event and the head is still incomplete via the session registry', () => withRecorder(async (recorder) => {
    await append(recorder, 's-deleted', 'e1', 1000);
    await append(recorder, 's-deleted', 'e2', 2000);
    recorder.db.prepare('DELETE FROM events WHERE session_id = ?').run('s-deleted');
    recorder.db.prepare('DELETE FROM hash_head WHERE session_id = ?').run('s-deleted');

    const chain = recorder.verifyChain('s-deleted');
    assertNotValid(chain, 'incomplete');
    assert.equal(chain.known, true);
    assert.equal(chain.events, 0);
    assert.equal(chain.corruptedSeq, null, 'there is no surviving row to locate');
    assert.match(chain.reason, /registered with evidence/);
    assertNoInvalidAssumption(chain);
  }));

  test('a deleted tail is incomplete (registered evidence is missing), not verified', () => withRecorder(async (recorder) => {
    await append(recorder, 's-truncated', 'e1', 1000);
    await append(recorder, 's-truncated', 'e2', 2000);
    await append(recorder, 's-truncated', 'e3', 3000);
    recorder.db.prepare('DELETE FROM events WHERE session_id = ? AND event_seq = 3').run('s-truncated');

    const chain = recorder.verifyChain('s-truncated');
    assertNotValid(chain, 'incomplete');
    assert.equal(chain.events, 2);
    assert.equal(chain.lastValidSeq, 2);
    assert.equal(chain.corruptedSeq, 3);
    assert.match(chain.reason, /registered evidence is missing/);
    assertNoInvalidAssumption(chain);
  }));

  test('a missing intermediate row breaks the chain and is corrupted', () => withRecorder(async (recorder) => {
    await append(recorder, 's-gap', 'e1', 1000);
    await append(recorder, 's-gap', 'e2', 2000);
    await append(recorder, 's-gap', 'e3', 3000);
    recorder.db.prepare('DELETE FROM events WHERE session_id = ? AND event_seq = 2').run('s-gap');

    const chain = recorder.verifyChain('s-gap');
    assertNotValid(chain, 'corrupted');
    assert.equal(chain.events, 2);
    assert.equal(chain.lastValidSeq, 1);
    assert.equal(chain.corruptedSeq, 3);
    assert.match(chain.reason, /stored previous hash/);
    assertNoInvalidAssumption(chain);
  }));

  test('a wrong previous hash is corrupted', () => withRecorder(async (recorder) => {
    await append(recorder, 's-prev', 'e1', 1000);
    await append(recorder, 's-prev', 'e2', 2000);
    recorder.db.prepare('UPDATE events SET prev_hash = ? WHERE session_id = ? AND event_seq = 2')
      .run('f'.repeat(64), 's-prev');

    const chain = recorder.verifyChain('s-prev');
    assertNotValid(chain, 'corrupted');
    assert.equal(chain.corruptedSeq, 2);
    assert.match(chain.reason, /stored previous hash/);
    assertNoInvalidAssumption(chain);
  }));

  test('a changed legacy payload hash is corrupted', () => withRecorder(async (recorder) => {
    await append(recorder, 's-hash', 'e1', 1000);
    await append(recorder, 's-hash', 'e2', 2000);
    recorder.db.prepare('UPDATE events SET event_hash = ? WHERE session_id = ? AND event_seq = 2')
      .run(ZERO_HASH, 's-hash');

    const chain = recorder.verifyChain('s-hash');
    assertNotValid(chain, 'corrupted');
    assert.equal(chain.corruptedSeq, 2);
    assert.match(chain.reason, /legacy record hash mismatch/);
    assertNoInvalidAssumption(chain);
  }));

  test('a rewritten sequence number is corrupted', () => withRecorder(async (recorder) => {
    await append(recorder, 's-seq', 'e1', 1000);
    await append(recorder, 's-seq', 'e2', 2000);
    recorder.db.prepare('UPDATE events SET event_seq = 99 WHERE session_id = ? AND event_seq = 2')
      .run('s-seq');

    const chain = recorder.verifyChain('s-seq');
    assertNotValid(chain, 'corrupted');
    assert.match(chain.reason, /recorded head does not match the surviving tail/);
    assertNoInvalidAssumption(chain);
  }));

  test('an unsupported schema is unsupported, not tampered', () => withRecorder(async (recorder) => {
    await append(recorder, 's-unknown', 'e1', 1000);
    await append(recorder, 's-unknown', 'e2', 2000);
    recorder.db.prepare('UPDATE events SET schema_version = 3 WHERE session_id = ? AND event_seq = 2')
      .run('s-unknown');

    const chain = recorder.verifyChain('s-unknown');
    assertNotValid(chain, 'unsupported');
    assert.equal(chain.known, true);
    assert.equal(chain.corruptedSeq, 2);
    assert.deepEqual(chain.schemaVersions, [1, 3]);
    assert.match(chain.reason, /unsupported evidence schema version 3/);
    assertNoInvalidAssumption(chain);
  }));

  test('a verification query error is unavailable, never valid', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-states-dberr-')));
    const recorder = new FlightRecorder(path.join(dir, 'events.db'), { busyTimeout: 1000, busyRetries: 100 });
    try {
      recorder.open();
      await append(recorder, 's-db', 'e1', 1000);
      recorder.db.exec('DROP TABLE hash_head');
      const chain = recorder.verifyChain('s-db');
      assertNotValid(chain, 'unavailable');
      assert.equal(chain.known, false);
      assert.match(chain.reason, /verification failed/);
      assertNoInvalidAssumption(chain);

      recorder.close();
      const closed = recorder.verifyChain('s-db');
      assertNotValid(closed, 'unavailable');
      assert.equal(closed.known, false);
      assert.match(closed.reason, /not opened/);
    } finally {
      try { recorder.close(); } catch (_) {}
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
    }
  });

  test('the authentic candidate fixture verifies v1 and v2 records without rewriting them', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-v2-fixture-')));
    const dbPath = path.join(dir, 'candidate-v2.db');
    fs.copyFileSync(FIXTURE, dbPath);

    // Snapshot the candidate's existing rows with a separate connection before
    // this reader opens the copy. Opening may add the newer bookkeeping tables,
    // but it must not rewrite the candidate's evidence records.
    const snapshot = (db) => {
      const rows = (sql) => {
        const stmt = db.prepare(sql);
        stmt.setReadBigInts(true);
        return stmt.all();
      };
      return {
        events: rows('SELECT * FROM events ORDER BY event_seq'),
        heads: rows('SELECT * FROM hash_head ORDER BY session_id'),
        sessions: rows('SELECT * FROM evidence_sessions ORDER BY session_id'),
      };
    };
    const beforeDb = new DatabaseSync(dbPath, { readOnly: true });
    const before = snapshot(beforeDb);
    beforeDb.close();
    assert.equal(before.events.length, 7);
    assert.deepEqual(before.events.map((row) => Number(row.schema_version)), [1, 1, 2, 2, 2, 2, 2]);

    const recorder = new FlightRecorder(dbPath, { busyTimeout: 1000, busyRetries: 100 });
    try {
      recorder.open();

      const legacy = recorder.verifyChain('legacy-candidate');
      assert.equal(legacy.state, 'verified');
      assert.equal(legacy.valid, true);
      assert.equal(legacy.events, 2);
      assert.deepEqual(legacy.schemaVersions, [1]);
      assert.equal(legacy.lastValidSeq, 2);

      const v2 = recorder.verifyChain('v2-candidate');
      assert.equal(v2.state, 'verified');
      assert.equal(v2.valid, true);
      assert.equal(v2.events, 4);
      assert.deepEqual(v2.schemaVersions, [2]);
      assert.equal(v2.lastValidSeq, 7, 'v2 ledger sequence is the global event sequence');
      assert.equal(v2.headSeq, 7);

      const other = recorder.verifyChain('v2-other');
      assert.equal(other.state, 'verified');
      assert.equal(other.valid, true);
      assert.equal(other.events, 1);
      assert.equal(other.lastValidSeq, 6);

      const after = snapshot(recorder.db);
      assert.deepEqual(after.events, before.events, 'no evidence row was rewritten');
      assert.deepEqual(after.heads, before.heads, 'no head was rewritten');
      assert.deepEqual(after.sessions, before.sessions, 'no v2 session metadata was rewritten');

      // The v1 writer refuses a v2 session rather than appending an unverifiable row.
      const refusal = await recorder.appendEvent('v2-candidate', {
        eventId: 'v1-into-v2', eventType: 'x', timestampNs: Date.now(),
        actorType: 'agent', actorId: 'agent:1', payload: {},
      });
      assert.equal(refusal.status, 'unsupported');
      assert.match(refusal.error, /v2 evidence/);
      assert.equal(recorder.verifyChain('v2-candidate').state, 'verified');
    } finally {
      try { recorder.close(); } catch (_) {}
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
    }
  });

  test('tampering with an authentic v2 record is detected, and an unknown schema is unsupported', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-v2-tamper-')));
    const dbPath = path.join(dir, 'candidate-v2.db');
    fs.copyFileSync(FIXTURE, dbPath);
    const recorder = new FlightRecorder(dbPath, { busyTimeout: 1000, busyRetries: 100 });
    try {
      recorder.open();
      // Change the signed v2 envelope while leaving the v1 hash columns alone.
      const row = recorder.db.prepare(
        "SELECT record_json FROM events WHERE session_id = 'v2-other' AND event_seq = 6"
      ).get();
      const record = JSON.parse(row.record_json);
      record.payload = { label: 'tampered after the fact' };
      recorder.db.prepare(
        "UPDATE events SET record_json = ? WHERE session_id = 'v2-other' AND event_seq = 6"
      ).run(JSON.stringify(record));

      const tampered = recorder.verifyChain('v2-other');
      assertNotValid(tampered, 'corrupted');
      assert.equal(tampered.corruptedSeq, 6);
      assertNoInvalidAssumption(tampered);

      // A schema this reader does not know is reported as unsupported, not as
      // evidence of tampering.
      recorder.db.prepare(
        "UPDATE events SET schema_version = 9 WHERE session_id = 'legacy-candidate' AND event_seq = 1"
      ).run();
      const unsupported = recorder.verifyChain('legacy-candidate');
      assertNotValid(unsupported, 'unsupported');
      assert.deepEqual(unsupported.schemaVersions, [1, 9]);
      assert.match(unsupported.reason, /unsupported evidence schema version 9/);
      assertNoInvalidAssumption(unsupported);
    } finally {
      try { recorder.close(); } catch (_) {}
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
    }
  });

  test('the fixture bytes match the recorded candidate artifact digest', () => {
    const digest = fs.readFileSync(FIXTURE);
    assert.equal(digest.length > 0, true);
    // Digest is recorded in test/fixtures/evidence-v2/README.md and asserts the
    // fixture itself was not edited.
    assert.equal(createHash('sha256').update(digest).digest('hex'), FIXTURE_SHA256);
  });
});
