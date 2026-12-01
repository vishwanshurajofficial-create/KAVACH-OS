'use strict';

// SR-2 Stage 2D: the evidence envelope is a versioned, deterministic record;
// Core owns identity, sequence and time; a session registry detects deletion of
// the entire chain. Legacy v1 rows remain verifiable under their old rule.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { FlightRecorder } from '../src/core/flight-recorder.js';
import { KavachCore } from '../src/core/kavach-core.js';
import {
  canonicalizeV2,
  createRecord,
  recordHash,
  ZERO_HASH,
} from '../src/core/evidence-v2.js';

function scratch(label = '2d') {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-' + label + '-'));
}

function open(label = '2d') {
  const dir = scratch(label);
  const recorder = new FlightRecorder(path.join(dir, 'events.db'));
  recorder.open();
  return { dir, recorder };
}

function close(recorder, dir) {
  recorder.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

function v2(recorder, sessionId, eventType, payload, overrides = {}) {
  return recorder.appendEventV2(sessionId, {
    eventType,
    actorType: 'agent',
    actorId: 'agent:1',
    payload,
    ...overrides,
  });
}

describe('SR-2 Stage 2D-A canonical evidence envelope', () => {
  test('nested payloads canonicalize deterministically and survive verbatim', async () => {
    const { dir, recorder } = open('2d-a');
    try {
      const left = { z: 1, a: { y: [2, { b: true, a: null }], x: 'x' } };
      const right = { a: { x: 'x', y: [2, { a: null, b: true }] }, z: 1 };
      assert.equal(canonicalizeV2(left), canonicalizeV2(right));

      const first = await v2(recorder, 'nested', 'agent.tool.read', left);
      const second = await v2(recorder, 'nested', 'agent.tool.write', right);
      assert.equal(first.status, 'inserted');
      assert.equal(second.status, 'inserted');
      const rows = recorder.getEvents('nested');
      assert.deepEqual(JSON.parse(rows[0].payload_json), left);
      assert.equal(rows[0].payload_json, canonicalizeV2(left));
      assert.equal(rows[1].payload_json, canonicalizeV2(left));
      assert.equal(recorder.verifyChain('nested').valid, true);
    } finally { close(recorder, dir); }
  });

  test('a transaction that cannot commit leaves no append or retirement behind', async () => {
    const { dir, recorder } = open('2d-d');
    try {
      assert.equal((await v2(recorder, 'crash', 'agent.tool.read', { phase: 'first' })).status, 'inserted');
      const originalExec = recorder.db.exec.bind(recorder.db);
      let failCommit = true;
      recorder.db.exec = (sql) => {
        if (failCommit && sql === 'COMMIT') {
          failCommit = false;
          throw new Error('simulated crash before commit');
        }
        return originalExec(sql);
      };

      const failed = await recorder.retireSession('crash');
      assert.equal(failed.status, 'corrupted');
      recorder.db.exec = originalExec;

      assert.equal(recorder.countEvents('crash'), 1);
      const registry = recorder.db.prepare(
        'SELECT state, terminal_event_id FROM evidence_sessions WHERE session_id = ?'
      ).get('crash');
      assert.equal(registry.state, 'active');
      assert.equal(registry.terminal_event_id, null);
      assert.equal(recorder.verifyChain('crash').valid, true);

      const retired = await recorder.retireSession('crash');
      assert.equal(retired.status, 'retired');
      assert.equal(recorder.verifyChain('crash').valid, true);
    } finally { close(recorder, dir); }
  });

  test('non-JSON values are rejected without writing a record', async () => {
    const { dir, recorder } = open('2d-a');
    try {
      const cyclic = { a: 1 };
      cyclic.self = cyclic;
      const bad = [
        NaN, Infinity, -Infinity, 1n, undefined, Symbol('x'), () => {},
        new Date(), Buffer.from('x'), /x/, { toJSON() { return 1; } },
        { a: undefined }, { a: () => {} }, [1, , 2], cyclic,
        Object.create({ inherited: 1 }),
      ];
      for (const value of bad) {
        const result = await v2(recorder, 'bad', 'agent.tool.read', value);
        assert.equal(result.status, 'corrupted', 'accepted ' + String(value));
      }
      assert.equal(recorder.countEvents('bad'), 0);
      assert.equal(recorder.verifyChain('bad').known, false);
    } finally { close(recorder, dir); }
  });

  test('the hash commits to every security-relevant envelope field', () => {
    const base = {
      sessionId: 's', eventId: 'e', seq: 1, ledgerSeq: 1, prevHash: ZERO_HASH,
      timestampNs: '1700000000000000000', actorType: 'agent', actorId: 'a',
      eventType: 'agent.tool.read', payload: { nested: { b: 2, a: 1 } },
      clientEventId: null, clientObservedAt: null, policy: null,
    };
    const variants = [
      { sessionId: 's2' }, { eventId: 'e2' }, { seq: 2 }, { ledgerSeq: 2 },
      { timestampNs: '1700000000000000001' }, { actorType: 'system' },
      { actorId: 'b' }, { eventType: 'agent.tool.write' }, { payload: { nested: { a: 1, b: 3 } } },
      { clientEventId: 'c' }, { clientObservedAt: '1' },
      { policy: { schema: 'kavach.policy/v1', version: 1, digest: 'd', status: 'valid', mode: 'configured' } },
    ];
    const original = createRecord(base);
    for (const change of variants) {
      const changed = createRecord({ ...base, ...change });
      assert.notEqual(changed.eventHash, original.eventHash, 'hash ignored ' + Object.keys(change)[0]);
    }
  });

  test('tampering with stored metadata is detected', async () => {
    const { dir, recorder } = open('2d-a');
    try {
      await v2(recorder, 'tamper', 'agent.tool.read', { a: 1 });
      await v2(recorder, 'tamper', 'agent.tool.write', { b: 2 });
      const updates = [
        ['event_type', 'agent.tool.exec'],
        ['actor_id', 'agent:other'],
        ['actor_type', 'system'],
        ['timestamp_ns', 1],
        ['event_hash', '0'.repeat(64)],
        ['record_json', recorder.db.prepare('SELECT record_json FROM events WHERE session_id=? ORDER BY event_seq LIMIT 1').get('tamper').record_json.replace('"actorId":"agent:1"', '"actorId":"agent:2"')],
      ];
      for (const [column, value] of updates) {
        const copy = recorder.db.prepare("SELECT event_id, event_type, actor_id, actor_type, CAST(timestamp_ns AS TEXT) AS timestamp_ns, event_hash, record_json FROM events WHERE session_id=? ORDER BY event_seq LIMIT 1").get('tamper');
        recorder.db.prepare('UPDATE events SET ' + column + '=? WHERE event_id=?').run(value, copy.event_id);
        assert.equal(recorder.verifyChain('tamper').valid, false, 'tampering ' + column + ' passed');
        recorder.db.prepare('UPDATE events SET ' + column + '=? WHERE event_id=?').run(copy[column], copy.event_id);
      }
      assert.equal(recorder.verifyChain('tamper').valid, true);
    } finally { close(recorder, dir); }
  });
});

describe('SR-2 Stage 2D-B Core-owned identity and time', () => {
  test('Core mints event ids and timestamps and retains caller ids only as observation', async () => {
    const dir = scratch('2d-b');
    const core = new KavachCore({
      workspaceRoot: dir, authorizedRoot: dir, dbPath: path.join(dir, 'events.db'),
      psk: 'stage2d-test-psk', isolatedTestDb: true,
    });
    core.recorder.open();
    try {
      const reply = await core._handle('ingestEvent', {
        sessionId: 'owned', eventType: 'agent.tool.read',
        eventId: 'caller-chosen', timestampNs: 1,
        actorType: 'system', actorId: 'caller-admin', payload: { tool: 'read' },
      }, { internal: true, managed: false, peer: null, session: null });
      assert.equal(reply.status, 'inserted');
      assert.notEqual(reply.eventId, 'caller-chosen');
      assert.notEqual(reply.timestampNs, '1');
      const row = core.recorder.db.prepare(
        'SELECT event_id, CAST(timestamp_ns AS TEXT) AS timestamp_ns, actor_type, actor_id, client_event_id, session_seq, schema_version FROM events WHERE event_id=?'
      ).get(reply.eventId);
      assert.equal(row.event_id, reply.eventId);
      assert.equal(row.client_event_id, 'caller-chosen');
      assert.equal(row.actor_type, 'system');
      assert.equal(row.actor_id, 'caller-admin');
      assert.equal(Number(row.schema_version), 2);
      assert.equal(Number(row.session_seq), 1);
      assert.equal(BigInt(row.timestamp_ns), BigInt(reply.timestampNs));
      assert.equal(core.recorder.verifyChain('owned').valid, true);
    } finally { core.recorder.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('duplicate submissions are idempotent; reused ids cannot overwrite', async () => {
    const { dir, recorder } = open('2d-b');
    try {
      const first = await v2(recorder, 'dedupe', 'agent.tool.read', { a: 1 }, { clientEventId: 'same' });
      const replay = await v2(recorder, 'dedupe', 'agent.tool.read', { a: 1 }, { clientEventId: 'same' });
      assert.equal(first.status, 'inserted');
      assert.equal(replay.status, 'duplicate');
      assert.equal(replay.eventId, first.eventId);
      assert.equal(recorder.countEvents('dedupe'), 1);
      const attack = await v2(recorder, 'dedupe', 'agent.tool.write', { a: 2 }, { clientEventId: 'same' });
      assert.equal(attack.status, 'corrupted');
      assert.equal(recorder.countEvents('dedupe'), 1);
      assert.deepEqual(JSON.parse(recorder.getEvents('dedupe')[0].payload_json), { a: 1 });
      assert.equal(recorder.verifyChain('dedupe').valid, true);
    } finally { close(recorder, dir); }
  });

  test('managed identity cannot be replaced by event parameters', async () => {
    const dir = scratch('2d-b');
    const core = new KavachCore({
      workspaceRoot: dir, authorizedRoot: dir, dbPath: path.join(dir, 'events.db'),
      psk: 'stage2d-test-psk', isolatedTestDb: true,
    });
    core.recorder.open();
    const session = { sessionId: 'bound', actorId: 'agent:bound' };
    try {
      await assert.rejects(
        core._handle('ingestEvent', {
          eventId: 'x', eventType: 'agent.tool.read', actorId: 'agent:other', payload: {},
        }, { internal: false, managed: true, peer: { pid: 1, uid: 1 }, session }),
        /KAVACH_IDENTITY_MISMATCH: actorId/
      );
      const reply = await core._handle('ingestEvent', {
        eventId: 'x', eventType: 'agent.tool.read', timestampNs: 5, payload: {},
      }, { internal: false, managed: true, peer: { pid: 1, uid: 1 }, session });
      assert.equal(reply.status, 'inserted');
      assert.equal(core.recorder.countEvents('bound'), 1);
      const row = core.recorder.getEvents('bound')[0];
      assert.equal(row.actor_id, 'agent:bound');
      assert.equal(row.client_event_id, 'x');
      assert.notEqual(row.event_id, 'x');
    } finally { core.recorder.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('policy provenance is bound into the capability record', async () => {
    const dir = scratch('2d-b');
    const core = new KavachCore({
      workspaceRoot: dir, authorizedRoot: dir, dbPath: path.join(dir, 'events.db'),
      psk: 'stage2d-test-psk', isolatedTestDb: true,
    });
    core.recorder.open();
    core.policyEngine.policies = [{ capabilities: ['tool.exec'], allow: [{ pattern: 'Read' }], deny: [] }];
    try {
      const reply = await core.capability({
        requestId: 'r', operation: 'tool.exec', resource: { type: 'command', value: 'Read' },
      });
      assert.equal(reply.status, 'ALLOW');
      const rows = core.recorder.getEvents('core').filter((row) => row.event_type === 'runtime.capability');
      assert.equal(rows.length, 1);
      const record = JSON.parse(rows[0].record_json);
      assert.equal(record.policy.status, 'missing');
      assert.equal(record.policy.mode, 'configured');
      assert.equal(record.payload.policyDigest, record.policy.digest);
      const before = core.recorder.verifyChain('core');
      assert.equal(before.valid, true);
      const tampered = JSON.parse(rows[0].record_json);
      tampered.policy.digest = 'forged';
      core.recorder.db.prepare('UPDATE events SET record_json=? WHERE event_id=?')
        .run(canonicalizeV2(tampered), rows[0].event_id);
      assert.equal(core.recorder.verifyChain('core').valid, false);
    } finally { core.recorder.close(); fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('SR-2 Stage 2D-C chain completeness and deletion', () => {
  test('deleting a whole session does not verify clean', async () => {
    const { dir, recorder } = open('2d-c');
    try {
      await v2(recorder, 'keep', 'agent.tool.read', { a: 1 });
      await v2(recorder, 'gone', 'agent.tool.read', { a: 2 });
      await v2(recorder, 'gone', 'agent.tool.write', { b: 3 });
      recorder.db.prepare('DELETE FROM events WHERE session_id=?').run('gone');
      const gone = recorder.verifyChain('gone');
      assert.equal(gone.valid, false);
      assert.equal(gone.known, true);
      assert.match(gone.reason, /missing/);
      assert.equal(recorder.verifyChain('keep').valid, true);
      assert.equal(recorder.verifyAll().valid, false);
      assert.equal(recorder.verifyAll().invalid.some((row) => row.sessionId === 'gone'), true);
    } finally { close(recorder, dir); }
  });

  test('deleting the head, registry, genesis, middle or tail is detected', async () => {
    const { dir, recorder } = open('2d-c');
    try {
      for (let i = 1; i <= 4; i += 1) await v2(recorder, 's', 'agent.tool.read', { i });
      const rows = recorder.getEvents('s');
      const original = recorder.db.prepare('SELECT record_json FROM events WHERE session_id=? ORDER BY event_seq LIMIT 1').get('s').record_json;
      assert.equal(recorder.verifyChain('s').valid, true);

      recorder.db.prepare('DELETE FROM hash_head WHERE session_id=?').run('s');
      assert.equal(recorder.verifyChain('s').valid, false);
      recorder.db.prepare('INSERT INTO hash_head (session_id, head_seq, head_hash) VALUES (?,?,?)')
        .run('s', rows.at(-1).event_seq, rows.at(-1).event_hash);
      assert.equal(recorder.verifyChain('s').valid, true);

      recorder.db.prepare('DELETE FROM evidence_sessions WHERE session_id=?').run('s');
      assert.equal(recorder.verifyChain('s').valid, false);
      assert.match(recorder.verifyChain('s').reason, /registry/);

      const metadata = {};
      metadata.hash = rows[0].event_hash;
      metadata.seq = rows[0].event_seq;
      metadata.count = rows.length;
      metadata.genesis = rows[0].event_hash;
      metadata.head = rows.at(-1);
      metadata.record = original;
      recorder.db.prepare("INSERT INTO evidence_sessions (session_id,event_count,v2_count,genesis_hash,v2_genesis_hash,head_seq,head_event_id,head_hash,state) VALUES (?,?,?,?,?,?,?,?,'active')")
        .run('s', metadata.count, metadata.count, metadata.genesis, metadata.genesis, metadata.head.event_seq, metadata.head.event_id, metadata.head.event_hash);
      assert.equal(recorder.verifyChain('s').valid, true);

      recorder.db.prepare('DELETE FROM events WHERE event_id=?').run(rows[1].event_id);
      assert.equal(recorder.verifyChain('s').valid, false);
      const beforeAppend = recorder.countEvents('s');
      const refused = await v2(recorder, 's', 'agent.tool.read', { after: 'deletion' });
      assert.equal(refused.status, 'corrupted');
      assert.equal(recorder.countEvents('s'), beforeAppend, 'append healed a broken chain');
    } finally { close(recorder, dir); }
  });

  test('a retired session has a terminal record; losing it fails closed', async () => {
    const { dir, recorder } = open('2d-c');
    try {
      await v2(recorder, 'retired', 'agent.tool.read', { a: 1 });
      const retired = await recorder.retireSession('retired', 'done');
      assert.equal(retired.status, 'retired');
      assert.equal(recorder.verifyChain('retired').valid, true);
      const terminal = recorder.db.prepare("SELECT event_id FROM events WHERE session_id=? AND event_type='evidence.session.retired'").get('retired');
      recorder.db.prepare('DELETE FROM events WHERE event_id=?').run(terminal.event_id);
      const result = recorder.verifyChain('retired');
      assert.equal(result.valid, false);
      assert.match(result.reason, /head|registry|terminal/);
    } finally { close(recorder, dir); }
  });

  test('unknown remains explicitly unknown, not silently known', () => {
    const { dir, recorder } = open('2d-c');
    try {
      const unknown = recorder.verifyChain('never-registered');
      assert.equal(unknown.valid, true);
      assert.equal(unknown.known, false);
      assert.equal(recorder.verifyAll().valid, true);
    } finally { close(recorder, dir); }
  });
});

describe('SR-2 Stage 2D-E historical compatibility', () => {
  test('legacy v1 rows still verify, and v2 can follow them', async () => {
    const { dir, recorder } = open('2d-e');
    try {
      const legacy = await recorder.appendEvent('legacy', {
        eventId: 'legacy-1', eventType: 'tool.start', timestampNs: 1000,
        actorType: 'agent', actorId: 'a', payload: { nested: { b: 2, a: 1 } },
      });
      assert.equal(legacy.status, 'inserted');
      assert.equal(recorder.verifyChain('legacy').valid, true);

      const next = await v2(recorder, 'legacy', 'agent.tool.read', { nested: { z: 3, y: 4 } });
      assert.equal(next.status, 'inserted');
      const result = recorder.verifyChain('legacy');
      assert.equal(result.valid, true);
      const rows = recorder.getEvents('legacy');
      assert.equal(rows[0].schema_version, 1);
      assert.equal(rows[1].schema_version, 2);
      assert.equal(rows[0].event_hash, legacy.eventHash, 'legacy row was re-signed');

      const legacyAfter = await recorder.appendEvent('legacy', {
        eventId: 'legacy-2', eventType: 'tool.stop', timestampNs: 2000,
        actorType: 'agent', actorId: 'a', payload: { done: true },
      });
      assert.equal(legacyAfter.status, 'inserted');
      assert.equal(recorder.verifyChain('legacy').valid, true);
      assert.equal(recorder.getEvents('legacy').length, 3);

      recorder.db.prepare('DELETE FROM events WHERE event_id=?').run('legacy-1');
      assert.equal(recorder.verifyChain('legacy').valid, false);
    } finally { close(recorder, dir); }
  });

  test('legacy canonicalization remains available for old artifacts', async () => {
    const { canonicalize } = await import('../src/core/flight-recorder.js');
    // The historical canonicalizer kept top-level keys only; that is exactly
    // why v2 does not reuse it. Old artifacts must still reproduce this value.
    assert.equal(canonicalize({ b: 1, a: { d: 2, c: 3 } }), '{"a":{},"b":1}');
  });
});
