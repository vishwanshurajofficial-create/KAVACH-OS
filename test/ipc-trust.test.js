'use strict';

// Phase F: Core IPC trust.
//
// Every property here is asserted against a real process talking to a real Core
// over a real unix socket. The client under test speaks the raw protocol, so it
// can replay frames, alter signed fields and claim identities a normal client
// would not: a boundary that only holds against cooperative callers is not a
// boundary.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';


const FIXTURE = fileURLToPath(new URL('./fixtures/raw-managed-client.mjs', import.meta.url));
const PSK = 'synthetic-psk-for-ipc-trust-tests';

describe('Core IPC trust', () => {
  let dir;
  let core;
  let socketPath;
  const spawned = [];

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-ipc-'));
    socketPath = path.join(dir, 'core.sock');
    core = new KavachCore({
      workspaceRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: PSK,
      authorizedRoot: dir,
      isolatedTestDb: true,
      admissionTimeout: 300,
    });
    core.ipcServer.socketPath = socketPath;
    await core.start();
  });

  after(() => {
    for (const child of spawned) {
      try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function client(scenario, options = {}) {
    const child = spawn(process.execPath, [FIXTURE, socketPath, scenario, JSON.stringify(options)], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    spawned.push(child);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const done = new Promise((resolve) => {
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
    return { child, pid: child.pid, done };
  }

  function lines(stdout) {
    return stdout.split('\n').filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l));
  }

  function frames(stdout) {
    return lines(stdout).filter((entry) => entry.sent || entry.received);
  }

  function sentFrames(stdout) {
    return frames(stdout).filter((entry) => entry.sent).map((entry) => entry.sent);
  }

  function received(stdout) {
    return frames(stdout).filter((entry) => entry.received).map((entry) => entry.received);
  }

  function challenge(stdout) {
    return received(stdout).find((msg) => msg.op === 'challenge');
  }

  function securityEvents(type) {
    const rows = core.recorder.db
      .prepare("SELECT payload_json FROM events WHERE event_type = 'security.event'")
      .all();
    const parsed = rows.map((row) => JSON.parse(row.payload_json));
    return type ? parsed.filter((p) => p.type === type) : parsed;
  }

  // Registers the child the way a launcher does: the test is its parent.
  async function register(pid) {
    return core.registerManagedSession({ pid });
  }

  test('a launched process gets a Core-assigned session keyed on its kernel identity', async () => {
    const c = client('health');
    const session = await register(c.pid);
    const { stdout } = await c.done;

    const ch = challenge(stdout);
    assert.ok(ch, 'handshake should complete');
    assert.equal(ch.sessionId, session.sessionId, 'the client learns the Core-assigned session, it does not choose it');
    assert.equal(ch.actorId, `agent:${c.pid}`, 'attribution is derived from the pid the kernel reports');
    assert.match(session.sessionId, /^kavach-[0-9a-f]{16}$/);

    const result = received(stdout).find((msg) => msg.result);
    assert.equal(result.result.status, 'ok');
  });

  test('registration by pid is refused on every socket channel', async () => {
    const outsider = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], { stdio: 'ignore' });
    spawned.push(outsider);

    // Over the legacy channel the method is not reachable at all.
    const c = client('v1-register', { psk: PSK, pid: outsider.pid });
    const { stdout } = await c.done;
    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error || '', /KAVACH_LEGACY_DENIED: registerManagedSession is a launch operation/);
    assert.ok(securityEvents('channel_denied').length > 0, 'the refusal is auditable');

    // An in-process caller still cannot bind a process it did not spawn: this
    // test's own parent is a live process whose parent is not this test.
    assert.throws(
      () => core.registerManagedSession({ pid: process.ppid }),
      /not a child of the calling process/
    );
    // Security events are written through the recorder's serial queue.
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.ok(securityEvents('registration_denied').length > 0);
    outsider.kill('SIGKILL');
  });

  test('the managed channel carries no reusable secret', async () => {
    const c = client('health');
    await register(c.pid);
    const { stdout } = await c.done;

    // Every byte the client put on the wire, as it sent it.
    const wire = JSON.stringify(sentFrames(stdout));
    assert.ok(wire.length > 0);
    assert.equal(wire.includes(PSK), false, 'the PSK never appears on the managed channel');
    assert.equal(wire.includes('psk'), false, 'no field even carries a key');

    const first = challenge(stdout);
    const second = client('health');
    await register(second.pid);
    const secondOut = await second.done;
    const other = challenge(secondOut.stdout);
    assert.notEqual(other.macKey, first.macKey, 'per-connection key');
    assert.notEqual(other.connectionId, first.connectionId, 'per-connection id');
    assert.notEqual(other.sessionId, first.sessionId, 'separate processes are separate sessions');
  });

  test('a replayed frame is rejected and audited', async () => {
    const before = securityEvents('rejected_frame').length;
    const c = client('replay');
    await register(c.pid);
    const { stdout } = await c.done;

    const responses = received(stdout).filter((msg) => msg.result || msg.error);
    assert.equal(responses.length, 2);
    assert.ok(responses[0].result, 'the first frame succeeds');
    assert.match(responses[1].error, /replayed request/);
    assert.ok(responses[1].auth, 'a rejected replay must still carry a Core signature');
    assert.equal(securityEvents('rejected_frame').length, before + 1, 'the replay attempt is recorded');
  });

  test('an altered method fails integrity validation', async () => {
    const c = client('alter-method');
    await register(c.pid);
    const { stdout } = await c.done;

    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error, /integrity check failed/);
    assert.ok(response.auth, 'an integrity refusal must still carry a Core signature');
    assert.equal(response.result, undefined, 'no operation was performed');
  });

  test('altered payload fields fail integrity validation', async () => {
    const c = client('alter-params');
    await register(c.pid);
    const { stdout } = await c.done;

    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error, /integrity check failed/);
    assert.ok(response.auth, 'an integrity refusal must still carry a Core signature');
    const tampered = core.recorder.db
      .prepare("SELECT event_id FROM events WHERE payload_json LIKE '%tampered-in-flight%'")
      .all();
    assert.equal(tampered.length, 0, 'the tampered event was never written');
  });

  test('a claim on another actor identity is rejected', async () => {
    const c = client('claim-actor', { actorId: 'agent:1' });
    await register(c.pid);
    const { stdout } = await c.done;

    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error, /KAVACH_IDENTITY_MISMATCH: actorId/);
    assert.ok(response.auth, 'an identity refusal must still carry a Core signature');
    assert.ok(securityEvents('identity_mismatch').length > 0);
  });

  test('a process cannot adopt another session, even a real one', async () => {
    const victim = client('health');
    const victimSession = await register(victim.pid);
    await victim.done;

    const attacker = client('claim-session', { sessionId: victimSession.sessionId });
    const attackerSession = await register(attacker.pid);
    assert.notEqual(attackerSession.sessionId, victimSession.sessionId, 'distinct pids get distinct sessions');

    const { stdout } = await attacker.done;
    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error, /KAVACH_IDENTITY_MISMATCH: sessionId/);
    assert.ok(response.auth, 'an identity refusal must still carry a Core signature');

    const forged = core.recorder.db
      .prepare("SELECT event_id FROM events WHERE event_id = 'e-claim-session'")
      .all();
    assert.equal(forged.length, 0, 'nothing was attributed to the victim session');
  });

  test('a copy of a valid frame cannot be used on a new connection', async () => {
    const c = client('stale-connection');
    const first = await register(c.pid);
    const { stdout } = await c.done;

    const response = received(stdout).find((msg) => msg.error || msg.result);
    assert.match(response.error, /frame from a different connection/);
    assert.ok(response.auth, 'a connection refusal must still carry a Core signature');

    const challenges = received(stdout).filter((msg) => msg.op === 'challenge');
    assert.equal(challenges.length, 2, 'the process reconnected');
    assert.notEqual(challenges[0].connectionId, challenges[1].connectionId);
    assert.equal(challenges[1].sessionId, first.sessionId, 'the same process keeps its session, not its channel');
  });

  test('an unregistered process is refused and cannot reach the Core', async () => {
    const c = client('health');
    const { stdout } = await c.done;

    assert.equal(challenge(stdout), undefined, 'no session is handed out');
    const denial = received(stdout).find((msg) => msg.op === 'denied');
    assert.match(denial.error, /no registered session for this process/);
    assert.equal(received(stdout).some((msg) => msg.result), false, 'no operation ran');
    assert.ok(securityEvents('unregistered_peer').length > 0, 'the attempt is recorded');
  });

  test('its own identity is accepted and the evidence chain stays valid', async () => {
    const eventId = `e-own-${process.pid}-${Date.now()}`;
    const c = client('own-identity', { eventId });
    const session = await register(c.pid);
    const { stdout } = await c.done;

    const response = received(stdout).find((msg) => msg.result || msg.error);
    assert.equal(response.result.status, 'inserted', response.error);

    const row = core.recorder.db
      .prepare('SELECT event_id, session_id, actor_id, client_event_id FROM events WHERE event_id = ?')
      .get(response.result.eventId);
    assert.notEqual(response.result.eventId, eventId, 'Core must not adopt the caller event id');
    assert.equal(row.session_id, session.sessionId);
    assert.equal(row.actor_id, `agent:${c.pid}`);
    assert.equal(row.client_event_id, eventId, 'the caller id may be retained only as an observation');

    const verification = await core._handle('verifyChain', { sessionId: session.sessionId });
    assert.equal(verification.valid, true);
  });
});
