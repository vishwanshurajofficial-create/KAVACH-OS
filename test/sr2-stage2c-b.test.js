'use strict';

// SR-2 Stage 2C-B: evidence APIs answer for the authenticated Core connection,
// never for a session id supplied by a managed caller. The legacy PSK call is
// the separate administrative path.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';

const FIXTURE = fileURLToPath(new URL('./fixtures/raw-managed-client.mjs', import.meta.url));
const PSK = 'sr2-stage2c-b-test-psk-not-a-secret';
const SECRET_A = 'SECRET-A-EVIDENCE';
const SECRET_B = 'SECRET-B-EVIDENCE';

describe('SR-2 Stage 2C-B evidence isolation', () => {
  let dir;
  let core;
  const spawned = [];

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2c-b-'));
    core = new KavachCore({
      workspaceRoot: dir,
      authorizedRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: PSK,
      isolatedTestDb: true,
      admissionTimeout: 500,
    });
    await core.start();
  });

  after(() => {
    for (const child of spawned) {
      try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function makeRoot(label) {
    return fs.realpathSync(fs.mkdtempSync(path.join(dir, `${label}-`)));
  }

  function client(scenario, options = {}) {
    const child = spawn(process.execPath, [FIXTURE, core.ipcServer.getSocketPath(), scenario, JSON.stringify(options)], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    spawned.push(child);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    const done = new Promise((resolve) => child.on('close', (code) => resolve({ code, stdout, stderr })));
    return { child, pid: child.pid, done };
  }

  function lines(stdout) {
    return stdout.split('\n').filter((line) => line.trim().startsWith('{')).map((line) => JSON.parse(line));
  }

  function response(stdout) {
    const entries = lines(stdout).filter((entry) => entry.received
      && (entry.received.result !== undefined || entry.received.error !== undefined));
    return entries.length ? entries[entries.length - 1].received : null;
  }

  async function register(c, roots) {
    return core.registerManagedSession({ pid: c.pid, roots });
  }

  async function requestAs(roots, method, params = {}) {
    const c = client('request', { method, params });
    const session = await register(c, roots);
    const { stdout } = await c.done;
    return { session, reply: response(stdout) };
  }

  async function sequenceAs(roots, requests) {
    const c = client('sequence', { requests });
    const session = await register(c, roots);
    const { stdout } = await c.done;
    const final = lines(stdout).find((entry) => entry.result && Array.isArray(entry.result.responses));
    assert.ok(final, 'sequence responses missing');
    return { session, responses: final.result.responses };
  }

  function ownRun(label, secret, extra = []) {
    const root = makeRoot(label);
    return sequenceAs([root], [
      {
        method: 'ingestEvent',
        params: { eventType: 'agent.tool.read', eventId: `e-${label}`, payload: { secret } },
      },
      ...extra,
    ]).then((run) => ({ ...run, root }));
  }

  async function seed(label, secret) {
    const root = makeRoot(label);
    const { session, reply } = await requestAs([root], 'ingestEvent', {
      eventType: 'agent.tool.read',
      eventId: `e-${label}`,
      payload: { secret },
    });
    assert.equal(reply.error, undefined, `seed failed: ${reply.error}`);
    return { session, root, reply };
  }

  function assertBoundRefusal(reply, forbidden = []) {
    assert.ok(reply && reply.error, 'expected an evidence refusal');
    assert.match(reply.error, /KAVACH_IDENTITY_MISMATCH: sessionId/);
    for (const value of forbidden) {
      assert.equal(reply.error.includes(value), false, `refusal leaked ${value}`);
    }
  }

  test('A reads A evidence; B reads B evidence; neither sees the other', async () => {
    const a = await ownRun('own-a', SECRET_A, [{ method: 'getEvents', params: { sessionId: '$OWN' } }]);
    const b = await ownRun('own-b', SECRET_B, [{ method: 'getEvents', params: { sessionId: '$OWN' } }]);

    const readA = a.responses[1];
    assert.equal(readA.error, undefined);
    const aText = JSON.stringify(readA.result);
    assert.ok(aText.includes(SECRET_A));
    assert.equal(aText.includes(SECRET_B), false);
    assert.ok(readA.result.events.every((event) => event.session_id === a.session.sessionId));

    const readB = b.responses[1];
    assert.equal(readB.error, undefined);
    const bText = JSON.stringify(readB.result);
    assert.ok(bText.includes(SECRET_B));
    assert.equal(bText.includes(SECRET_A), false);
    assert.ok(readB.result.events.every((event) => event.session_id === b.session.sessionId));
  });

  test('A cannot read B and B cannot read A, by name or by forged id', async () => {
    const a = await seed('cross-a', SECRET_A);
    const b = await seed('cross-b', SECRET_B);

    for (const [roots, target] of [[[a.root], b], [[b.root], a]]) {
      const reply = await requestAs(roots, 'getEvents', {
        sessionId: target.session.sessionId,
        // These are request fields an implementation might accidentally honour.
        admin: true,
        internal: true,
        allSessions: true,
      });
      assertBoundRefusal(reply.reply, [SECRET_A, SECRET_B, target.session.sessionId]);
    }
  });

  test('global and wildcard session ids do not become all-session reads', async () => {
    const a = await ownRun('global-a', SECRET_A, [{ method: 'getEvents', params: {} }]);
    const b = await seed('global-b', SECRET_B);

    for (const sessionId of ['*', 'all', 'core', b.session.sessionId]) {
      const reply = await requestAs([a.root], 'getEvents', { sessionId });
      assertBoundRefusal(reply.reply, [SECRET_A, SECRET_B]);
    }

    // Omitting the id is not a global read either: it is A's own session.
    const omitted = a.responses[1];
    assert.equal(omitted.error, undefined);
    const text = JSON.stringify(omitted.result);
    assert.ok(text.includes(SECRET_A));
    assert.equal(text.includes(SECRET_B), false);
  });

  test('pagination, count, head, and verification are bound at every entry point', async () => {
    const a = await ownRun('paging-a', SECRET_A, [
      { method: 'getEvents', params: { sessionId: '$OWN', limit: 1, offset: 0 } },
      { method: 'countEvents', params: { sessionId: '$OWN' } },
      { method: 'getHead', params: { sessionId: '$OWN' } },
      { method: 'verifyChain', params: { sessionId: '$OWN' } },
    ]);
    const b = await seed('paging-b', SECRET_B);

    for (const [method, params] of [
      ['getEvents', { sessionId: b.session.sessionId, limit: 1, offset: 0 }],
      ['countEvents', { sessionId: b.session.sessionId }],
      ['getHead', { sessionId: b.session.sessionId }],
      ['verifyChain', { sessionId: b.session.sessionId }],
    ]) {
      const reply = await requestAs([a.root], method, params);
      assertBoundRefusal(reply.reply, [SECRET_A, SECRET_B, b.session.sessionId]);
    }

    const ownEvents = a.responses[1];
    assert.equal(ownEvents.error, undefined);
    assert.ok(ownEvents.result.events.length >= 1);
    assert.ok(ownEvents.result.events.every((event) => event.session_id === a.session.sessionId));

    const ownCount = a.responses[2];
    assert.equal(ownCount.error, undefined);
    assert.ok(ownCount.result.count >= 1);

    const ownHead = a.responses[3];
    assert.equal(ownHead.error, undefined);
    assert.ok(ownHead.result.head_seq >= 1);

    const ownVerify = a.responses[4];
    assert.equal(ownVerify.error, undefined);
    assert.equal(ownVerify.result.valid, true);
    assert.ok(ownVerify.result.events >= 1);
  });

  test('denials do not leak counts, heads, timestamps, or evidence existence', async () => {
    const a = await seed('leak-a', SECRET_A);
    const b = await seed('leak-b', SECRET_B);
    const beforeB = core.recorder.countEvents(b.session.sessionId);
    const headB = core.recorder.getHead(b.session.sessionId);

    for (const method of ['getEvents', 'countEvents', 'getHead', 'verifyChain']) {
      const reply = await requestAs([a.root], method, { sessionId: b.session.sessionId });
      assertBoundRefusal(reply.reply, [
        SECRET_A, SECRET_B, b.session.sessionId,
        String(beforeB), String(headB.head_seq), headB.head_hash,
      ]);
    }

    // A denial is not an evidence write in the target session.
    assert.equal(core.recorder.countEvents(b.session.sessionId), beforeB);
    assert.deepEqual(core.recorder.getHead(b.session.sessionId), headB);
    assert.equal(core.recorder.verifyChain(b.session.sessionId).valid, true);
  });

  test('allowed and denied evidence attempts are audited in the core session', async () => {
    const a = await ownRun('audit-own', SECRET_A, [
      { method: 'getEvents', params: { sessionId: '$OWN' } },
    ]);
    assert.equal(a.responses[1].error, undefined);
    const b = await seed('audit-b', SECRET_B);
    const beforeB = core.recorder.countEvents(b.session.sessionId);

    const denied = await requestAs([a.root], 'getEvents', { sessionId: b.session.sessionId });
    assertBoundRefusal(denied.reply, [SECRET_A, SECRET_B]);
    assert.equal(core.recorder.countEvents(b.session.sessionId), beforeB);

    const audit = core.recorder.getEvents('core', 1000)
      .filter((event) => event.event_type === 'evidence.access')
      .map((event) => JSON.parse(event.payload_json));
    assert.ok(audit.some((event) => event.method === 'getEvents'
      && event.outcome === 'ALLOW' && event.targetSessionId === a.session.sessionId));
    assert.ok(audit.some((event) => event.method === 'getEvents'
      && event.outcome === 'DENY' && event.targetSessionId === b.session.sessionId));
  });

  test('the explicit administrative path still works and is separate from managed IPC', async () => {
    const a = await seed('admin-a', SECRET_A);
    const b = await seed('admin-b', SECRET_B);

    // In-process handler invocation is the local CLI/administrator path.
    const admin = await core.ipcServer.handler('getEvents', { sessionId: b.session.sessionId });
    assert.ok(admin.events.some((event) => event.payload_json.includes(SECRET_B)));
    assert.equal(admin.events.some((event) => event.payload_json.includes(SECRET_A)), false);

    // The same target remains refused to a managed caller, even when the admin
    // request is in flight.
    const [managed] = await Promise.all([
      requestAs([a.root], 'getEvents', { sessionId: b.session.sessionId }),
      Promise.resolve(admin),
    ]);
    assertBoundRefusal(managed.reply, [SECRET_A, SECRET_B]);
  });

  test('stale or deleted session ids do not remain readable by a managed caller', async () => {
    const a = await seed('stale-a', SECRET_A);
    const b = await seed('stale-b', SECRET_B);

    // A Core-side removal is what expiry/cleanup would do. The id is still in
    // the evidence database, so the boundary must not be "does a row exist".
    for (const [key, session] of core.managedSessions) {
      if (session.sessionId === b.session.sessionId) core.managedSessions.delete(key);
    }
    core.managedSessionIds.delete(b.session.sessionId);

    const reply = await requestAs([a.root], 'getEvents', { sessionId: b.session.sessionId });
    assertBoundRefusal(reply.reply, [SECRET_A, SECRET_B, b.session.sessionId]);

    const own = await ownRun('stale-own', SECRET_A, [{ method: 'getEvents', params: { sessionId: '$OWN' } }]);
    assert.equal(own.responses[1].error, undefined);
  });
});
