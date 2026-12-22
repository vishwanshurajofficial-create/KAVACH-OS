'use strict';

// P3-2 ingest-boundary tests: callers may omit a payload or timestamp, but
// anything they do supply must be a valid evidence value. Invalid input is
// rejected before a row is written; the recorder never coerces it. Also pins
// the v1 cross-session event-id rule: IDs are still globally unique in the
// schema, but one session must never receive another session's row as a
// successful duplicate.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { KavachCore } from '../../src/core/kavach-core.js';

const PSK = 'synthetic-ingest-contract-key-0123456789';
let root;
let core;

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-ingest-contract-')));
  core = new KavachCore({
    workspaceRoot: root,
    authorizedRoot: root,
    dbPath: path.join(root, 'events.db'),
    psk: PSK,
    busyTimeout: 1000,
    busyRetries: 100,
  });
  core.recorder.open();
});

after(() => {
  try { core.recorder.close(); } catch (_) {}
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {}
});

function legacy(requestId = `req-${Math.random()}`) {
  return {
    managed: false,
    peer: { pid: process.pid, uid: typeof process.getuid === 'function' ? process.getuid() : 0 },
    session: null,
    internal: false,
    requestId,
    notify() {},
  };
}

function ingest(params) {
  return core.ipcServer.handler('ingestEvent', params, legacy());
}

function eventParams(overrides = {}) {
  return {
    sessionId: 'ingest-session',
    eventType: 'plugin.loaded',
    eventId: `event-${Math.random()}-${Date.now()}`,
    timestampNs: 1000,
    payload: { plugin: 'kilo' },
    ...overrides,
  };
}

function rows(sessionId = 'ingest-session') {
  return core.recorder.getEvents(sessionId, 1000);
}

describe('P3-2 ingest payload and timestamp contract', () => {
  test('omitted payload, timestamp and attribution become explicit safe defaults', async () => {
    const before = Date.now();
    const eventId = `defaults-${Date.now()}`;
    const result = await ingest({
      sessionId: 'ingest-defaults',
      eventType: 'plugin.loaded',
      eventId,
    });
    const after = Date.now();

    assert.equal(result.status, 'inserted');
    const [row] = rows('ingest-defaults');
    assert.equal(row.event_id, eventId);
    assert.deepEqual(JSON.parse(row.payload_json), {});
    assert.equal(row.actor_type, 'agent');
    assert.equal(row.actor_id, 'unknown');
    assert.ok(row.timestamp_ns >= before && row.timestamp_ns <= after,
      'default timestamp is the current v1 millisecond clock');
  });

  test('an explicit payload object is stored unchanged at the root', async () => {
    const payload = { items: [3, 1, 2], nested: { b: 2, a: 1 }, flag: true, nothing: null };
    const result = await ingest(eventParams({ eventId: 'payload-object', payload }));
    assert.equal(result.status, 'inserted');
    const [row] = rows();
    assert.deepEqual(JSON.parse(row.payload_json), payload);
  });

  test('explicit non-object payloads are rejected without a row', async () => {
    for (const payload of [null, [], ['x'], 'text', 42, true]) {
      const params = eventParams({ payload });
      await assert.rejects(() => ingest(params), /payload must be an object/,
        `payload ${JSON.stringify(payload)} must be rejected`);
      assert.equal(core.recorder.getEvents('ingest-session', 1000).filter((e) => e.event_id === params.eventId).length, 0);
    }
    assert.equal(rows().filter((e) => e.event_id.startsWith('event-')).length, 0,
      'none of the rejected payloads wrote a row');
  });

  test('payload values the canonicalizer cannot encode are rejected, not stringified or dropped', async () => {
    const cases = [
      [{ at: new Date(0) }, /only plain objects are supported/],
      [{ big: 10n }, /BigInt|bigint/i],
      [{ accessor: Object.defineProperty({}, 'x', { get: () => 1, enumerable: true }) }, /accessor property is not supported/],
      [{ unsafe: Number.MAX_SAFE_INTEGER + 1 }, /safe integer|unsafe/i],
    ];
    for (const [payload, pattern] of cases) {
      const params = eventParams({ payload });
      await assert.rejects(() => ingest(params), pattern);
      assert.equal(core.recorder.getEvents('ingest-session', 1000).some((e) => e.event_id === params.eventId), false);
    }
  });

  test('timestampNs accepts non-negative safe integers (0 through MAX_SAFE_INTEGER) exactly', async () => {
    for (const [index, timestampNs] of [0, 1, Number.MAX_SAFE_INTEGER].entries()) {
      const eventId = `timestamp-ok-${index}`;
      const result = await ingest(eventParams({ eventId, timestampNs }));
      assert.equal(result.status, 'inserted');
      const row = core.recorder.getEvents('ingest-session', 1000).find((e) => e.event_id === eventId);
      assert.equal(row.timestamp_ns, timestampNs);
    }
  });

  test('invalid timestamps are rejected rather than rounded, coerced or defaulted', async () => {
    for (const timestampNs of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '1000', null]) {
      const params = eventParams({ timestampNs });
      await assert.rejects(() => ingest(params), /timestampNs must be a non-negative safe integer/,
        `timestamp ${String(timestampNs)} must be rejected`);
      assert.equal(core.recorder.getEvents('ingest-session', 1000).some((e) => e.event_id === params.eventId), false);
    }
  });

  test('missing or non-string required identity fields are rejected before any write', async () => {
    const eventId = 'identity-bad';
    for (const overrides of [
      { sessionId: undefined },
      { eventType: undefined },
      { eventId: undefined },
      { eventId: '' },
      { eventType: '' },
      { eventType: 7 },
      { eventId: { toString: () => eventId } },
      { sessionId: 9 },
    ]) {
      await assert.rejects(
        () => ingest({ ...eventParams({ eventId }), ...overrides }),
        /required|must be (a )?string|must be strings/
      );
      assert.equal(core.recorder.getEvents('ingest-session', 1000).some((e) => e.event_id === eventId), false);
    }
  });

  test('actor attribution may be omitted but not supplied as a non-string or empty value', async () => {
    const ok = await ingest(eventParams({ eventId: 'actor-ok', actorType: 'plugin', actorId: 'kilo-plugin' }));
    assert.equal(ok.status, 'inserted');
    const row = core.recorder.getEvents('ingest-session', 1000).find((e) => e.event_id === 'actor-ok');
    assert.equal(row.actor_type, 'plugin');
    assert.equal(row.actor_id, 'kilo-plugin');

    for (const overrides of [{ actorType: 5 }, { actorId: {} }, { actorType: '' }, { actorId: '' }]) {
      const params = eventParams({ eventId: `actor-bad-${Math.random()}`, ...overrides });
      await assert.rejects(() => ingest(params), /actorType and actorId must be non-empty strings/);
      assert.equal(core.recorder.getEvents('ingest-session', 1000).some((e) => e.event_id === params.eventId), false);
    }
  });
});

describe('P3-2 v1 event-id uniqueness across sessions', () => {
  test('an event id reused in another session is refused explicitly, never returned as that session\'s duplicate', async () => {
    const eventId = `cross-session-${Date.now()}`;
    const first = await ingest(eventParams({ sessionId: 'session-a', eventId, payload: { owner: 'a' } }));
    assert.equal(first.status, 'inserted');
    const firstRow = core.recorder.getEvents('session-a', 1000).find((e) => e.event_id === eventId);

    const second = await ingest(eventParams({ sessionId: 'session-b', eventId, payload: { owner: 'a' } }));
    assert.equal(second.status, 'corrupted');
    assert.match(second.error, /belongs to another session/);
    assert.equal(second.eventSeq, undefined, 'the other session\'s sequence is not disclosed');
    assert.equal(second.eventHash, undefined, 'the other session\'s hash is not disclosed');
    assert.equal(core.recorder.getEvents('session-b', 1000).some((e) => e.event_id === eventId), false);
    assert.equal(core.recorder.getEvents('session-a', 1000).filter((e) => e.event_id === eventId).length, 1);

    const third = await ingest(eventParams({ sessionId: 'session-b', eventId, payload: { owner: 'b' } }));
    assert.equal(third.status, 'corrupted');
    assert.match(third.error, /belongs to another session/);
    const unchanged = core.recorder.getEvents('session-a', 1000).find((e) => e.event_id === eventId);
    assert.equal(unchanged.payload_json, firstRow.payload_json, 'existing evidence is not rewritten');
  });

  test('same-session retries stay idempotent and same-session conflicts stay explicit', async () => {
    const eventId = `same-session-${Date.now()}`;
    const first = await ingest(eventParams({ sessionId: 'session-a', eventId, payload: { n: 1 } }));
    const repeat = await ingest(eventParams({ sessionId: 'session-a', eventId, payload: { n: 1 } }));
    assert.equal(first.status, 'inserted');
    assert.equal(repeat.status, 'duplicate');
    assert.equal(repeat.eventSeq, first.eventSeq);

    const conflict = await ingest(eventParams({ sessionId: 'session-a', eventId, payload: { n: 2 } }));
    assert.equal(conflict.status, 'corrupted');
    assert.match(conflict.error, /reused with different content/);
    assert.equal(core.recorder.getEvents('session-a', 1000).filter((e) => e.event_id === eventId).length, 1);
  });
});
