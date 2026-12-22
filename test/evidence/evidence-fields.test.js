'use strict';

// EVIDENCE-FIELDS regression: the Flight Recorder's canonicaliser used an array
// replacer, which is a whitelist applied at every nesting level. A nested
// resource object was therefore stored as {} and two decisions about different
// resources produced the same payload and hash. These tests pin the fix:
// nested objects survive, key order does not matter, malformed values are
// refused, and hashes cover the complete canonical payload.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

import { canonicalize, hashEvent, FlightRecorder } from '../../src/core/flight-recorder.js';
import { KavachCore } from '../../src/core/kavach-core.js';

const PSK = 'synthetic-evidence-fields-psk';
const HASH = (prev, payloadJson) => crypto.createHash('sha256').update(prev + payloadJson).digest('hex');

async function withRecorder(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-fields-'));
  const recorder = new FlightRecorder(path.join(dir, 'events.db'));
  recorder.open();
  try {
    await fn(recorder, dir);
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

describe('EVIDENCE-FIELDS — nested payload canonicalisation', () => {
  it('preserves a nested resource object and multiple resource properties', () => {
    const payload = {
      operation: 'fs.read',
      decision: 'ALLOW',
      resource: {
        type: 'path',
        value: '/workspace/secret.txt',
        resolved: '/private/workspace/secret.txt',
        realm: 'workspace',
        mode: 'read',
        flags: ['no-follow', 'must-exist'],
        metadata: { inodeHint: 42, tags: ['a', 'b'], optional: null, note: '' },
      },
    };
    const canonical = canonicalize(payload);
    assert.match(canonical, /"resource":\{/);
    assert.match(canonical, /"value":"\/workspace\/secret\.txt"/);
    assert.match(canonical, /"resolved":"\/private\/workspace\/secret\.txt"/);
    assert.match(canonical, /"flags":\["no-follow","must-exist"\]/);
    assert.match(canonical, /"metadata":\{/);
    assert.match(canonical, /"optional":null/);
    assert.match(canonical, /"note":""/);
    // It is still valid JSON and round-trips without losing any field.
    assert.deepEqual(JSON.parse(canonical), payload);
  });

  it('is deterministic across nested key order, but preserves array order', () => {
    const left = {
      z: 1,
      resource: {
        flags: ['b', 'a'],
        value: '/x',
        type: 'path',
        meta: { second: 2, first: 1 },
      },
      a: { tail: true, head: false },
    };
    const right = {
      a: { head: false, tail: true },
      resource: {
        meta: { first: 1, second: 2 },
        type: 'path',
        value: '/x',
        flags: ['b', 'a'],
      },
      z: 1,
    };
    assert.equal(canonicalize(left), canonicalize(right));
    const reorderedArray = {
      ...right,
      resource: { ...right.resource, flags: ['a', 'b'] },
    };
    assert.notEqual(canonicalize(left), canonicalize(reorderedArray));
  });

  it('preserves optional, null, empty-string and absent fields distinctly', () => {
    const absent = canonicalize({ resource: { type: 'path', value: '/x' } });
    const empty = canonicalize({ resource: { type: 'path', value: '/x', note: '' } });
    const nulled = canonicalize({ resource: { type: 'path', value: '/x', note: null } });
    const zero = canonicalize({ resource: { type: 'path', value: '/x', count: 0 } });
    assert.notEqual(absent, empty);
    assert.notEqual(empty, nulled);
    assert.notEqual(absent, zero);
    assert.doesNotMatch(absent, /"note"/);
    assert.match(canonicalize({ resource: null }), /"resource":null/);
    assert.match(canonicalize({}), /^\{\}$/);
  });

  it('accepts a null resource and a payload with no resource', () => {
    assert.equal(canonicalize({ resource: null, operation: 'health' }), '{"operation":"health","resource":null}');
    assert.equal(canonicalize({ operation: 'health', resource: null }), '{"operation":"health","resource":null}');
    assert.equal(canonicalize({ operation: 'health' }), '{"operation":"health"}');
  });

  it('accepts command and network resource shapes and preserves extra fields', () => {
    const command = canonicalize({ resource: { type: 'command', name: 'Read', value: 'Read', argv: ['a'] } });
    assert.match(command, /"name":"Read"/);
    assert.match(command, /"argv":\["a"\]/);
    const network = canonicalize({ resource: { type: 'network', host: 'example.test', port: 443 } });
    assert.match(network, /"host":"example\.test"/);
    assert.match(network, /"port":443/);
  });

  it('stores the actual resource payload and distinct hashes for two decisions', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 'fields-session';
      const first = await recorder.appendEvent(sessionId, event('e-1', {
        operation: 'fs.read',
        decision: 'ALLOW',
        resource: { type: 'path', value: '/workspace/one.txt' },
      }));
      const second = await recorder.appendEvent(sessionId, event('e-2', {
        operation: 'fs.read',
        decision: 'ALLOW',
        resource: { type: 'path', value: '/workspace/two.txt' },
      }));

      assert.equal(first.status, 'inserted');
      assert.equal(second.status, 'inserted');
      assert.notEqual(first.eventHash, second.eventHash);

      const rows = recorder.getEvents(sessionId);
      assert.equal(rows.length, 2);
      assert.equal(JSON.parse(rows[0].payload_json).resource.value, '/workspace/one.txt');
      assert.equal(JSON.parse(rows[1].payload_json).resource.value, '/workspace/two.txt');
      assert.notEqual(rows[0].payload_json, rows[1].payload_json);

      // Each row's hash is over the complete canonical payload, with the chain
      // linkage carried from the prior row exactly as before.
      assert.equal(rows[0].event_hash, HASH('0'.repeat(64), rows[0].payload_json));
      assert.equal(rows[1].event_hash, HASH(rows[0].event_hash, rows[1].payload_json));
      assert.equal(rows[0].event_hash, hashEvent('0'.repeat(64), canonicalize(JSON.parse(rows[0].payload_json))));
      assert.equal(rows[0].prev_hash, '0'.repeat(64));
      assert.equal(rows[1].prev_hash, rows[0].event_hash);
      assert.equal(recorder.verifyChain(sessionId).valid, true);
    });
  });

  it('hashes a nested tamper differently and verification rejects it', async () => {
    await withRecorder(async (recorder, dir) => {
      const sessionId = 'tamper-session';
      await recorder.appendEvent(sessionId, event('e-1', {
        operation: 'fs.read',
        decision: 'ALLOW',
        resource: { type: 'path', value: '/workspace/original.txt' },
      }));
      assert.equal(recorder.verifyChain(sessionId).valid, true);

      // Simulate a same-UID attacker editing only a nested field and leaving
      // the stored hash alone. The old whitelist could not distinguish this
      // because the field was already gone; the fixed canonicaliser changes
      // the payload, so verification must fail.
      const db = new (await import('node:sqlite')).DatabaseSync(path.join(dir, 'events.db'));
      try {
        const row = db.prepare('SELECT payload_json FROM events WHERE event_id = ?').get('e-1');
        assert.ok(row);
        const tampered = JSON.parse(row.payload_json);
        tampered.resource.value = '/workspace/attacker.txt';
        db.prepare('UPDATE events SET payload_json = ? WHERE event_id = ?').run(JSON.stringify(tampered), 'e-1');
      } finally {
        db.close();
      }
      const check = recorder.verifyChain(sessionId);
      assert.equal(check.valid, false);
    });
  });

  it('refuses malformed and lossy payload structures instead of silently dropping them', async () => {
    const cyclic = {};
    cyclic.self = cyclic;
    const withAccessor = {};
    Object.defineProperty(withAccessor, 'hidden', { enumerable: true, get: () => 'value' });
    const withSymbol = { [Symbol('k')]: 'v' };
    const withNonEnumerable = {};
    Object.defineProperty(withNonEnumerable, 'hidden', { enumerable: false, value: 'v' });
    class Box { constructor() { this.value = 'v'; } }

    const badValues = [
      ['undefined', undefined],
      ['NaN', NaN],
      ['Infinity', Infinity],
      ['bigint', 1n],
      ['function', () => {}],
      ['symbol', Symbol('s')],
      ['date', new Date(0)],
      ['map', new Map()],
      ['set', new Set()],
      ['boxed instance', new Box()],
      ['cyclic object', cyclic],
      ['accessor', withAccessor],
      ['symbol property', withSymbol],
      ['non-enumerable property', withNonEnumerable],
      ['sparse array', [1, , 3]],
    ];
    for (const [name, value] of badValues) {
      assert.throws(() => canonicalize({ nested: { value } }), /Cannot canonicalize evidence value/, name);
    }
    assert.throws(() => canonicalize({ nested: { list: [1, , 3] } }), /sparse arrays/i);
    assert.throws(() => canonicalize({ nested: { value: undefined } }), /undefined is not a JSON value/);
    assert.throws(() => canonicalize({ value: -0 }), /negative zero/i);

    const deep = {};
    let cursor = deep;
    for (let i = 0; i < 70; i += 1) {
      cursor.next = {};
      cursor = cursor.next;
    }
    assert.throws(() => canonicalize(deep), /maximum nesting depth/);
    // A shared (non-cyclic) DAG is not a cycle and is accepted.
    const shared = { a: 1 };
    assert.equal(canonicalize({ first: shared, second: shared }), '{"first":{"a":1},"second":{"a":1}}');
  });

  it('rejects malformed resource representations and leaves the chain untouched', async () => {
    await withRecorder(async (recorder) => {
      const sessionId = 'reject-session';
      const good = await recorder.appendEvent(sessionId, event('good', {
        operation: 'fs.read',
        resource: { type: 'path', value: '/workspace/ok.txt' },
      }));
      assert.equal(good.status, 'inserted');

      const malformed = [
        { resource: 'path:/workspace/ok.txt' },
        { resource: ['path', '/workspace/ok.txt'] },
        { resource: {} },
        { resource: { type: 'url', value: 'https://example.test' } },
        { resource: { type: 'path' } },
        { resource: { type: 'path', value: '' } },
        { resource: { type: 'path', value: 42 } },
        { resource: { type: 'path', value: '/x', extra: undefined } },
        { resource: { type: 'path', value: '/x', extra: () => {} } },
        { resource: { type: 'command' } },
        { resource: { type: 'network' } },
        { resource: new (class Resource { constructor() { this.type = 'path'; this.value = '/x'; } })() },
      ];
      for (const [index, payload] of malformed.entries()) {
        await assert.rejects(
          recorder.appendEvent(sessionId, event(`bad-${index}`, payload)),
          /Cannot canonicalize evidence value|resource|undefined|functions/i,
          `accepted malformed payload ${index}`,
        );
      }

      const rows = recorder.getEvents(sessionId);
      assert.equal(rows.length, 1, 'a rejected payload must not create a row');
      assert.equal(recorder.verifyChain(sessionId).valid, true);
    });
  });

  it('records capability evidence with the real path and distinct hashes end-to-end', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-fields-core-')));
    const allowed = path.join(dir, 'allowed');
    fs.mkdirSync(allowed);
    const firstPath = path.join(allowed, 'one.txt');
    const secondPath = path.join(allowed, 'two.txt');
    fs.writeFileSync(firstPath, 'one');
    fs.writeFileSync(secondPath, 'two');
    const socketPath = path.join(dir, 'core.sock');
    const core = new KavachCore({
      workspaceRoot: dir,
      authorizedRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      psk: PSK,
    });
    core.ipcServer.socketPath = socketPath;
    await core.start();
    core.policyEngine.policies = [{
      capabilities: ['fs.read'],
      allow: [{ pattern: path.join(dir, '**') }],
      deny: [],
    }];
    try {
      const one = await core.capability({
        requestId: 'req-one',
        operation: 'fs.read',
        resource: { type: 'path', value: firstPath },
      });
      const two = await core.capability({
        requestId: 'req-two',
        operation: 'fs.read',
        resource: { type: 'path', value: secondPath },
      });
      assert.equal(one.status, 'ALLOW');
      assert.equal(two.status, 'ALLOW');

      const rows = core.recorder.getEvents('core').filter((row) => row.event_type === 'runtime.capability');
      assert.equal(rows.length, 2);
      const payloads = rows.map((row) => JSON.parse(row.payload_json));
      assert.deepEqual(payloads.map((p) => p.resource), [
        { type: 'path', value: firstPath },
        { type: 'path', value: secondPath },
      ]);
      // Flattened fields remain for existing consumers.
      assert.deepEqual(payloads.map((p) => p.resourceType), ['path', 'path']);
      assert.deepEqual(payloads.map((p) => p.resourceValue), [firstPath, secondPath]);
      assert.notEqual(rows[0].event_hash, rows[1].event_hash);
      assert.equal(core.recorder.verifyChain('core').valid, true);
    } finally {
      core.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('records an ALLOW tool decision without inventing a byte count', async () => {
    // Regression: a tool grant has no file content and therefore no read.bytes.
    // Spreading `bytes: undefined` into the payload used to be silently dropped
    // by JSON.stringify; the strict canonicaliser refuses it, which turned the
    // decision into EVIDENCE_UNAVAILABLE/FAILED.
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-fields-tool-')));
    const core = new KavachCore({
      workspaceRoot: dir,
      authorizedRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      psk: PSK,
    });
    core.ipcServer.socketPath = path.join(dir, 'core.sock');
    await core.start();
    core.policyEngine.policies = [{
      capabilities: ['tool.exec'],
      allow: [{ pattern: 'mcp__kavach__kavach_fs_read' }],
      deny: [],
    }];
    try {
      const allow = await core.capability({
        requestId: 'tool-allow',
        operation: 'tool.exec',
        resource: { type: 'command', value: 'mcp__kavach__kavach_fs_read' },
      });
      assert.equal(allow.status, 'ALLOW');
      assert.equal(Object.prototype.hasOwnProperty.call(allow, 'content'), false, 'a tool grant carried content');
      assert.equal(allow.bytes, null);
      const rows = core.recorder.getEvents('core').filter((row) => row.event_type === 'runtime.capability');
      assert.equal(rows.length, 1);
      const payload = JSON.parse(rows[0].payload_json);
      assert.equal(payload.resource.type, 'command');
      assert.equal(payload.resource.value, 'mcp__kavach__kavach_fs_read');
      assert.equal(Object.prototype.hasOwnProperty.call(payload, 'bytes'), false);
      assert.equal(core.recorder.verifyChain('core').valid, true);
    } finally {
      core.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
