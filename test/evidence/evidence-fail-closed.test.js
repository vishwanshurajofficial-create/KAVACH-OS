'use strict';

// P1-1 adversarial tests: protected content is released only after a specific
// evidence row is durably inserted. A blocked INSERT, a returned non-inserted
// status, a rejected append and a corrupted result must all withhold the bytes
// and leave an observable failure, including when the failure concerns the
// security event that was supposed to record the first failure.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { KavachCore } from '../../src/core/kavach-core.js';
import { CONTRACT_VERSION } from '../../src/runtime/contract.js';

const PSK = 'synthetic-fail-closed-p1-key-0123456789';
const SECRET = 'TOP-SECRET-CONTENT-P1-1-DO-NOT-RELEASE';

function fixture() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-fail-closed-')));
  const authorized = path.join(root, 'authorized');
  fs.mkdirSync(authorized);
  fs.writeFileSync(path.join(authorized, 'secret.txt'), SECRET);
  fs.writeFileSync(path.join(authorized, 'ok.txt'), 'HEALTHY-CONTENT-789');
  return {
    root,
    authorized,
    dbPath: path.join(root, 'events.db'),
    socketPath: path.join(root, 'core.sock'),
    cleanup() { try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {} },
  };
}

async function startCore(f) {
  const core = new KavachCore({
    workspaceRoot: f.authorized,
    authorizedRoot: f.authorized,
    dbPath: f.dbPath,
    psk: PSK,
    busyTimeout: 1000,
    busyRetries: 100,
  });
  core.ipcServer.socketPath = f.socketPath;
  await core.start();
  core.policyEngine.policies = [{
    capabilities: ['fs.read'],
    allow: [{ pattern: path.join(f.authorized, '**') }],
    deny: [],
  }];
  return core;
}

function managed(session, extra = {}) {
  return {
    managed: true,
    internal: false,
    peer: { pid: process.pid, uid: typeof process.getuid === 'function' ? process.getuid() : 0 },
    session,
    notify() {},
    ...extra,
  };
}

function session(sessionId, actorId = 'agent:4242') {
  return { sessionId, actorId, actorType: 'agent', runtime: null };
}

function readRequest(requestId, file = 'secret.txt') {
  return {
    contractVersion: CONTRACT_VERSION,
    requestId,
    operation: 'fs.read',
    resource: { type: 'path', value: file },
  };
}

// A trigger is the clearest way to make SQLite refuse the INSERT while leaving
// the process, the connection and the rest of the database healthy.
function blockSession(core, sessionId) {
  core.recorder.db.exec(`
    CREATE TRIGGER block_session_evidence
    BEFORE INSERT ON events
    WHEN NEW.session_id = '${sessionId}'
    BEGIN SELECT RAISE(ABORT, 'evidence write blocked by adversarial test'); END;
  `);
}

function blockAllEvents(core) {
  core.recorder.db.exec(`
    CREATE TRIGGER block_all_evidence
    BEFORE INSERT ON events
    BEGIN SELECT RAISE(ABORT, 'all evidence writes blocked by adversarial test'); END;
  `);
}

function dropTriggers(core) {
  core.recorder.db.exec('DROP TRIGGER IF EXISTS block_session_evidence');
  core.recorder.db.exec('DROP TRIGGER IF EXISTS block_all_evidence');
}

function securityEvents(core) {
  return core.recorder.getEvents('core', 1000).filter((event) => event.event_type === 'security.event');
}

describe('P1-1 evidence write failure withholds protected content', () => {
  test('a blocked INSERT yields FAILED, no bytes, no forged evidence and a recorded security failure', async () => {
    const f = fixture();
    const core = await startCore(f);
    const blocked = session('s-blocked');
    const healthy = session('s-healthy');
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      blockSession(core, blocked.sessionId);

      // The write returns an explicit corrupted status; it does not throw. The
      // capability path must treat that returned status as a failed proof.
      const direct = await core.recorder.appendEvent(blocked.sessionId, {
        eventId: 'blocked-direct-1',
        eventType: 'runtime.capability',
        timestampNs: Date.now(),
        actorType: 'agent',
        actorId: blocked.actorId,
        payload: { decision: 'ALLOW' },
      });
      assert.equal(direct.status, 'corrupted');
      assert.match(direct.error, /evidence write blocked/);

      const result = await core.ipcServer.handler(
        'capability', readRequest('req-blocked'), managed(blocked)
      );
      await new Promise((resolve) => setImmediate(resolve));

      assert.equal(result.status, 'FAILED');
      assert.equal(result.code, 'EVIDENCE_UNAVAILABLE');
      assert.equal(result.content, undefined, 'no content field on a failed capability');
      assert.equal(result.bytes, null, 'no byte count is claimed on a failed capability');
      assert.equal(result.evidence, null, 'no evidence success is reported');
      assert.ok(!JSON.stringify(result).includes(SECRET), 'the secret never appears in the response');
      assert.equal(core.recorder.countEvents(blocked.sessionId), 0, 'no partial capability row');
      assert.equal(unhandled.length, 0, 'the rejected proof must not become an unhandled rejection');

      const recorded = securityEvents(core);
      assert.ok(recorded.some((event) => {
        const payload = JSON.parse(event.payload_json);
        return payload.type === 'capability_evidence_failed'
          && payload.sessionId === blocked.sessionId;
      }), 'the failed proof is itself recorded as a security event');
      assert.equal(core.securityEventFailures, 0,
        'the security event was recorded, so no security-event failure should be counted');

      // A healthy session still reads and records while the other session is blocked.
      const healthyResult = await core.ipcServer.handler(
        'capability', readRequest('req-healthy', 'ok.txt'), managed(healthy)
      );
      assert.equal(healthyResult.status, 'ALLOW');
      assert.equal(healthyResult.content, 'HEALTHY-CONTENT-789');
      assert.equal(healthyResult.evidence.eventId.startsWith('capability-'), true);
      assert.equal(core.recorder.countEvents(healthy.sessionId), 1);
      assert.equal(core.recorder.verifyChain(healthy.sessionId).valid, true);

      // Once the write succeeds, the same read is released with the evidence proof.
      dropTriggers(core);
      const after = await core.ipcServer.handler(
        'capability', readRequest('req-after-block'), managed(blocked)
      );
      assert.equal(after.status, 'ALLOW');
      assert.equal(after.content, SECRET);
      assert.equal(after.evidence.eventId.startsWith('capability-'), true);
      assert.equal(after.evidence.sessionId, blocked.sessionId);
      const blockedEvents = core.recorder.getEvents(blocked.sessionId);
      assert.equal(blockedEvents.length, 1);
      assert.equal(blockedEvents[0].event_id, after.evidence.eventId);
      assert.equal(blockedEvents[0].event_type, 'runtime.capability');
      assert.equal(core.recorder.verifyChain(blocked.sessionId).valid, true);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      dropTriggers(core);
      core.stop();
      f.cleanup();
    }
  });

  test('a blocked security-event write is counted, warned about and never silently lost', async () => {
    const f = fixture();
    const core = await startCore(f);
    const blocked = session('s-blocked');
    const observed = [];
    core.onSecurityEventFailure = (failure) => { observed.push(failure); };
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      blockAllEvents(core);

      const result = await core.ipcServer.handler(
        'capability', readRequest('req-all-blocked'), managed(blocked)
      );
      await new Promise((resolve) => setImmediate(resolve));

      assert.equal(result.status, 'FAILED');
      assert.equal(result.code, 'EVIDENCE_UNAVAILABLE');
      assert.equal(result.content, undefined);
      assert.ok(!JSON.stringify(result).includes(SECRET));
      assert.equal(unhandled.length, 0, 'no unhandled rejection escapes the failed proof');
      assert.equal(core.securityEventFailures, 1,
        'the failed security event is counted, not swallowed');
      assert.equal(core.lastSecurityEventFailure.type, 'capability_evidence_failed');
      assert.match(core.lastSecurityEventFailure.error, /blocked by adversarial test/);
      assert.equal(observed.length, 1);
      assert.equal(observed[0].type, 'capability_evidence_failed');
      assert.equal(core.recorder.countEvents('core'), 0);
      assert.equal(core.recorder.countEvents(blocked.sessionId), 0);

      // Observer failures must not break the channel either.
      core.onSecurityEventFailure = () => { throw new Error('observer exploded'); };
      const alsoFailed = await core._recordSecurityEvent({ type: 'observer_test', reason: 'x' });
      assert.equal(alsoFailed, false);
      assert.equal(core.securityEventFailures, 2);
      assert.equal(unhandled.length, 0);

      dropTriggers(core);
      const after = await core.ipcServer.handler(
        'capability', readRequest('req-after-all-block'), managed(blocked)
      );
      assert.equal(after.status, 'ALLOW');
      assert.equal(after.content, SECRET);
      assert.equal(core.recorder.countEvents(blocked.sessionId), 1);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      dropTriggers(core);
      core.stop();
      f.cleanup();
    }
  });

  test('a blocked direct readProtected write withholds bytes instead of returning ALLOW', async () => {
    const f = fixture();
    const core = await startCore(f);
    const blocked = session('s-direct-blocked');
    try {
      blockSession(core, blocked.sessionId);
      const result = await core.ipcServer.handler('readProtected', {
        capability: 'fs.read',
        resource: { type: 'path', value: 'secret.txt' },
      }, managed(blocked));

      assert.equal(result.decision, 'DENY');
      assert.equal(result.code, 'EVIDENCE_UNAVAILABLE');
      assert.equal(result.content, undefined, 'a denial can never carry bytes');
      assert.ok(!JSON.stringify(result).includes(SECRET));
      assert.equal(core.recorder.countEvents(blocked.sessionId), 0);
      assert.equal(securityEvents(core).some((event) =>
        JSON.parse(event.payload_json).type === 'read_evidence_failed'), true);

      dropTriggers(core);
      const ok = await core.ipcServer.handler('readProtected', {
        capability: 'fs.read',
        resource: { type: 'path', value: 'secret.txt' },
      }, managed(blocked));
      assert.equal(ok.decision, 'ALLOW');
      assert.equal(ok.content, SECRET);
      assert.equal(ok.evidence.eventId.startsWith('read-'), true);
    } finally {
      dropTriggers(core);
      core.stop();
      f.cleanup();
    }
  });

  test('_recordSecurityEvent reports rejected promises and returned corruption separately', async () => {
    const f = fixture();
    const core = await startCore(f);
    const original = core.recorder.appendEvent.bind(core.recorder);
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    const observed = [];
    core.onSecurityEventFailure = (failure) => { observed.push(failure); };
    process.on('unhandledRejection', onUnhandled);
    try {
      // 1. A rejected append promise.
      core.recorder.appendEvent = () => Promise.reject(new Error('append rejected'));
      assert.equal(await core._recordSecurityEvent({ type: 'rejected', reason: 'r1' }), false);
      assert.equal(core.securityEventFailures, 1);
      assert.equal(core.lastSecurityEventFailure.error, 'append rejected');
      assert.equal(core.lastSecurityEventFailure.type, 'rejected');

      // 2. A returned corrupted status (the insert did not happen).
      core.recorder.appendEvent = async () => ({ status: 'corrupted', error: 'disk full' });
      assert.equal(await core._recordSecurityEvent({ type: 'corrupted', reason: 'r2' }), false);
      assert.equal(core.securityEventFailures, 2);
      assert.equal(core.lastSecurityEventFailure.error, 'disk full');
      assert.equal(core.lastSecurityEventFailure.type, 'corrupted');

      // 3. A returned unavailable status (the database is locked or closed).
      core.recorder.appendEvent = async () => ({ status: 'unavailable', error: 'database is locked' });
      assert.equal(await core._recordSecurityEvent({ type: 'unavailable', reason: 'r3' }), false);
      assert.equal(core.securityEventFailures, 3);
      assert.equal(core.lastSecurityEventFailure.type, 'unavailable');

      // 4. A claimed insert that identifies a different row is not proof.
      core.recorder.appendEvent = async () => ({
        status: 'inserted', eventId: 'some-other-event', eventSeq: 1, eventHash: 'a'.repeat(64),
      });
      assert.equal(await core._recordSecurityEvent({ type: 'wrong-id', reason: 'r4' }), false);
      assert.equal(core.securityEventFailures, 4);
      assert.equal(core.lastSecurityEventFailure.type, 'wrong-id');
      assert.match(core.lastSecurityEventFailure.error, /append returned status inserted/);

      // 5. A synchronous throw is caught and reported like a rejection.
      core.recorder.appendEvent = () => { throw new Error('sync append throw'); };
      assert.equal(await core._recordSecurityEvent({ type: 'sync', reason: 'r5' }), false);
      assert.equal(core.securityEventFailures, 5);
      assert.equal(core.lastSecurityEventFailure.error, 'sync append throw');

      assert.equal(observed.length, 5, 'every failure reaches the observer');
      assert.equal(unhandled.length, 0, 'none of these failures becomes unhandled');

      // 6. A real inserted row is the only success, and it does not increment the counter.
      core.recorder.appendEvent = original;
      assert.equal(await core._recordSecurityEvent({ type: 'real', reason: 'r6' }), true);
      assert.equal(core.securityEventFailures, 5);
      assert.equal(securityEvents(core).some((event) =>
        JSON.parse(event.payload_json).type === 'real'), true);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      core.recorder.appendEvent = original;
      core.stop();
      f.cleanup();
    }
  });
});
