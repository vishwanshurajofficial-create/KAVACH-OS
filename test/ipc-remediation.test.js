'use strict';

// P2-1 / P2-3 remediation regression suite.
//
// P2-1: stop() must drain connections it already accepted (finish in-flight
// responses, ignore later frames, then end the socket), and a socket that
// cannot be restricted to its owner must not be published. The ownership
// guarantees themselves live in test/socket-ownership.test.js.
//
// P2-3: the legacy PSK channel still exists by design and still allows an
// unmanaged launchAgent/startSession. Those two side effects are protected by
// durable, request-bound idempotency keyed by (method, requestId) in the shared
// SQLite database: a byte-identical replay returns the first result and does
// not run the handler; a pending duplicate or a changed-params reuse is refused.
// evaluatePolicy is intentionally not idempotency-protected and remains the
// policy-oracle gap the audit reports.

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { IPCServer } from '../src/ipc/ipc-server.js';
import { KavachCore } from '../src/core/kavach-core.js';
import { isAvailable } from '../src/native/kavach-sandbox.js';

const PSK = 'ipc-remediation-synthetic-psk';
const launchSkip = !isAvailable() ? 'sandbox-exec unavailable' : false;
const ISOLATE_PRELOAD = fileURLToPath(new URL('./fixtures/isolate-home.mjs', import.meta.url));
const CORE_URL = pathToFileURL(fileURLToPath(new URL('../src/core/kavach-core.js', import.meta.url))).href;
const IPC_SERVER_URL = pathToFileURL(fileURLToPath(new URL('../src/ipc/ipc-server.js', import.meta.url))).href;

if (!process.env.KAVACH_HELPER_PIN) {
  process.env.KAVACH_HELPER_PIN = path.join(os.tmpdir(), `kavach-helper-pin-${process.pid}.json`);
  process.env.KAVACH_RUN_DIR = path.join(os.tmpdir(), `kavach-helper-run-${process.pid}`);
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const newRequestId = () => crypto.randomBytes(12).toString('hex');

function makeTempDir(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

// A raw legacy connection. It lets a test send more frames after stop() and
// observe exactly how many responses arrive before the socket ends.
function connectRaw(socketPath) {
  const socket = net.createConnection(socketPath);
  socket.setEncoding('utf8');
  const queue = [];
  const received = [];
  const waiters = [];
  const closeWaiters = [];
  let buffer = '';
  let closed = false;

  socket.on('data', (chunk) => {
    buffer += chunk;
    while (buffer.includes('\n')) {
      const newline = buffer.indexOf('\n');
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      if (!line.trim()) continue;
      const message = JSON.parse(line);
      received.push(message);
      const waiter = waiters.shift();
      if (waiter) {
        clearTimeout(waiter.timer);
        waiter.resolve(message);
      } else {
        queue.push(message);
      }
    }
  });
  socket.on('error', () => { /* close carries the failure */ });
  socket.on('close', () => {
    closed = true;
    for (const waiter of waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('socket closed before a response'));
    }
    for (const resolve of closeWaiters.splice(0)) resolve();
  });

  const connected = new Promise((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });

  return {
    socket,
    connected,
    received,
    send(frame) {
      socket.write(`${typeof frame === 'string' ? frame : JSON.stringify(frame)}\n`);
    },
    next(timeoutMs = 5000) {
      if (queue.length) return Promise.resolve(queue.shift());
      if (closed) return Promise.reject(new Error('socket closed before a response'));
      return new Promise((resolve, reject) => {
        const waiter = { resolve, reject, timer: null };
        waiter.timer = setTimeout(() => {
          const index = waiters.indexOf(waiter);
          if (index !== -1) waiters.splice(index, 1);
          reject(new Error('timed out waiting for a response'));
        }, timeoutMs);
        waiters.push(waiter);
      });
    },
    waitClosed(timeoutMs = 5000) {
      if (closed) return Promise.resolve();
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timed out waiting for socket close')), timeoutMs);
        closeWaiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
    destroy() {
      socket.destroy();
    },
  };
}

async function rawRequest(socketPath, frame, timeoutMs = 5000) {
  const client = connectRaw(socketPath);
  try {
    await client.connected;
    client.send(frame);
    return await client.next(timeoutMs);
  } finally {
    client.destroy();
  }
}

// A managed-protocol client in its own process. The managed channel is bound
// to the peer pid, so the test process cannot use it directly: it must be the
// parent that registers this child. The child waits for the first stdin line
// (which carries the socket path) before connecting, so the parent can register
// it first without racing the admission window.
function spawnManagedChild(socketPath, dir) {
  const scriptPath = path.join(dir, `managed-client-child-${process.pid}.mjs`);
  fs.writeFileSync(scriptPath, `
import readline from 'node:readline';
import { createIPCClient } from ${JSON.stringify(IPC_SERVER_URL)};

const rl = readline.createInterface({ input: process.stdin });
let client = null;
for await (const line of rl) {
  if (!line.trim()) continue;
  const message = JSON.parse(line);
  if (!client) {
    client = createIPCClient({
      socketPath: message.socketPath,
      managed: true,
      connectionTimeout: 5000,
    });
    await client.connect();
    process.stdout.write(JSON.stringify({ event: 'ready', session: client.session }) + '\\n');
    continue;
  }
  try {
    const result = await client.request(message.method, message.params);
    process.stdout.write(JSON.stringify({ id: message.id, result }) + '\\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ id: message.id, error: err.message || String(err) }) + '\\n');
  }
}
if (client) client.close();
`);

  const child = spawn(process.execPath, [scriptPath], {
    cwd: dir,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let buffer = '';
  let stderr = '';
  let exited = false;
  const queue = [];
  const waiters = [];
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let newline;
    while ((newline = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (!line) continue;
      let message;
      try { message = JSON.parse(line); } catch (_) { continue; }
      const waiter = waiters.shift();
      if (waiter) {
        clearTimeout(waiter.timer);
        waiter.resolve(message);
      } else {
        queue.push(message);
      }
    }
  });
  child.once('exit', (code) => {
    exited = true;
    const error = new Error(`managed client exited (${code}): ${stderr}`);
    for (const waiter of waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(error);
    }
  });

  return {
    child,
    stderr: () => stderr,
    connect() {
      child.stdin.write(`${JSON.stringify({ socketPath })}\n`);
    },
    next(timeoutMs = 8000) {
      if (queue.length) return Promise.resolve(queue.shift());
      if (exited) return Promise.reject(new Error(`managed client already exited: ${stderr}`));
      return new Promise((resolve, reject) => {
        const waiter = { resolve, reject, timer: null };
        waiter.timer = setTimeout(() => {
          const index = waiters.indexOf(waiter);
          if (index !== -1) waiters.splice(index, 1);
          reject(new Error(`timed out waiting for the managed client: ${stderr}`));
        }, timeoutMs);
        waiters.push(waiter);
      });
    },
    async request(id, method, params = {}) {
      child.stdin.write(`${JSON.stringify({ id, method, params })}\n`);
      return this.next();
    },
    stop() {
      try { child.stdin.end(); } catch (_) { /* already closed */ }
      try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    },
  };
}

function makeServer(socketPath, handler, options = {}) {
  const server = new IPCServer(handler, PSK, options);
  server.socketPath = socketPath;
  return server;
}

function cleanup(dir, ...servers) {
  for (const server of servers) {
    try { server.stop(); } catch (_) { /* already stopped */ }
  }
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) { /* best effort */ }
}

describe('P2-1 accepted-connection drain on stop', () => {
  it('lets an in-flight response finish, ignores later frames, and closes the socket', async () => {
    const dir = makeTempDir('kavach-drain-');
    const socketPath = path.join(dir, 'core.sock');
    let release;
    let markEntered;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const server = makeServer(socketPath, (method) => {
      if (method === 'slow') {
        markEntered();
        return new Promise((resolve) => { release = resolve; });
      }
      if (method === 'health') return { status: 'ok', afterStop: true };
      return null;
    }, { drainTimeout: 500 });
    let client = null;
    try {
      server.start();
      await server.waitForReady();
      client = connectRaw(socketPath);
      await client.connected;

      client.send({ requestId: 'drain-1', psk: PSK, method: 'slow', params: {} });
      await entered;
      server.stop();
      assert.equal(fs.existsSync(socketPath), false, 'stop must unpublish before draining');

      // A frame sent on an already-accepted connection after stop() must not
      // be answered.
      client.send({ requestId: 'drain-2', psk: PSK, method: 'health', params: {} });
      await delay(50);
      assert.equal(client.received.length, 0, 'stop answered a frame that arrived after it began');

      release({ status: 'done' });
      const first = await client.next(2000);
      assert.equal(first.requestId, 'drain-1');
      assert.deepEqual(first.result, { status: 'done' });
      await client.waitClosed(2000);
      assert.equal(client.received.length, 1, 'the accepted connection answered exactly its in-flight request');

      await assert.rejects(
        rawRequest(socketPath, { requestId: 'drain-3', psk: PSK, method: 'health', params: {} }),
        /ENOENT|ECONNREFUSED/,
        'a new connection must not be accepted after stop()',
      );
    } finally {
      if (release) release({ status: 'late' });
      if (client) client.destroy();
      cleanup(dir, server);
    }
  });

  it('closes idle accepted connections immediately', async () => {
    const dir = makeTempDir('kavach-idle-drain-');
    const socketPath = path.join(dir, 'core.sock');
    const server = makeServer(socketPath, () => ({ status: 'ok' }), { drainTimeout: 500 });
    let client = null;
    try {
      server.start();
      await server.waitForReady();
      client = connectRaw(socketPath);
      await client.connected;
      server.stop();
      await client.waitClosed(1000);
      assert.equal(client.received.length, 0);
    } finally {
      if (client) client.destroy();
      cleanup(dir, server);
    }
  });

  it('force-closes a handler that never settles after drainTimeout', async () => {
    const dir = makeTempDir('kavach-stuck-drain-');
    const socketPath = path.join(dir, 'core.sock');
    let release;
    let markEntered;
    let handlerSettled = false;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const server = makeServer(socketPath, (method) => {
      if (method === 'slow') {
        markEntered();
        return new Promise((resolve) => {
          release = (value) => {
            handlerSettled = true;
            resolve(value);
          };
        });
      }
      return null;
    }, { drainTimeout: 250 });
    let client = null;
    try {
      server.start();
      await server.waitForReady();
      client = connectRaw(socketPath);
      await client.connected;
      client.send({ requestId: 'stuck-1', psk: PSK, method: 'slow', params: {} });
      await entered;
      server.stop();
      // The handler cannot settle on its own, so the close is proof the
      // drainTimeout forced it. The generous wait only absorbs a loaded test
      // runner; correctness comes from checking handlerSettled, not elapsed time.
      await client.waitClosed(8000);
      assert.equal(handlerSettled, false, 'the handler was still pending when the socket was force-closed');
      assert.equal(client.received.length, 0, 'a stuck handler must not be reported as answered');
      release({ status: 'too-late' });
      await delay(20);
      assert.equal(handlerSettled, true, 'the late handler did settle after the forced close');
      assert.equal(client.received.length, 0, 'a late handler result is dropped after the socket ended');
    } finally {
      if (release) release({ status: 'late' });
      if (client) client.destroy();
      cleanup(dir, server);
    }
  });

  it('normal stop awaits an in-flight idempotent request and leaves no pending row', async () => {
    const dir = makeTempDir('kavach-stop-await-');
    const socketPath = path.join(dir, 'core.sock');
    const dbPath = path.join(dir, 'events.db');
    let core = null;
    let client = null;
    let stopPromise = null;
    let releaseSession = null;
    try {
      core = new KavachCore({ workspaceRoot: dir, dbPath, psk: PSK });
      core.ipcServer.socketPath = socketPath;
      let markEntered;
      const entered = new Promise((resolve) => { markEntered = resolve; });
      const originalStartSession = core._startSession.bind(core);
      core._startSession = async (params, context) => {
        markEntered();
        await new Promise((resolve) => { releaseSession = resolve; });
        return originalStartSession(params, context);
      };

      await core.start();
      client = connectRaw(socketPath);
      await client.connected;
      const requestId = newRequestId();
      client.send({
        requestId,
        psk: PSK,
        method: 'startSession',
        params: { sessionId: 'shutdown-session', actorType: 'agent', actorId: 'agent:shutdown' },
      });
      await entered;

      let resolved = false;
      stopPromise = core.stop().then(() => { resolved = true; });
      assert.equal(fs.existsSync(socketPath), false, 'stop must still unpublish the socket synchronously');
      await delay(50);
      assert.equal(resolved, false, 'stop resolved while the accepted request was still in flight');
      assert.equal(core.recorder.isOpen(), true, 'recorder closed before the in-flight request drained');

      releaseSession();
      releaseSession = null;
      const response = await client.next(2000);
      assert.equal(response.requestId, requestId);
      assert.deepEqual(response.result, { sessionId: 'shutdown-session', status: 'started', replayed: false });
      await client.waitClosed(2000);
      await stopPromise;
      stopPromise = null;
      assert.equal(core.recorder.isOpen(), false, 'recorder must close after the drain resolves');

      // A normal awaited shutdown leaves the idempotency row completed, not
      // pending: this is what prevents a clean restart from failing closed.
      const db = new DatabaseSync(dbPath);
      try {
        const row = db.prepare(
          'SELECT state FROM idempotent_requests WHERE method = ? AND request_id = ?'
        ).get('startSession', requestId);
        assert.equal(row && row.state, 'completed', 'normal shutdown must not leave a pending idempotency row');
      } finally {
        db.close();
      }
    } finally {
      if (releaseSession) releaseSession();
      if (client) client.destroy();
      if (stopPromise) await stopPromise.catch(() => {});
      if (core && core.recorder.isOpen()) await core.stop().catch(() => {});
      cleanup(dir);
    }
  });

  it('fails startup without publishing when the socket cannot be restricted to its owner', { skip: process.platform === 'win32' ? 'Unix socket ownership only' : false }, async () => {
    const dir = makeTempDir('kavach-chmod-');
    const socketPath = path.join(dir, 'core.sock');
    const server = makeServer(socketPath, () => ({ status: 'ok' }));
    const originalChmod = fs.chmodSync;
    fs.chmodSync = () => {
      const error = new Error('simulated chmod denial');
      error.code = 'EPERM';
      throw error;
    };
    try {
      server.start();
      await assert.rejects(server.waitForReady(), /could not be restricted to the current user: simulated chmod denial/);
    } finally {
      fs.chmodSync = originalChmod;
    }
    await delay(20);
    assert.equal(server.socketOwned, false);
    assert.equal(server.socketIdentity, null);
    assert.equal(fs.existsSync(socketPath), false, 'a socket whose mode could not be set must not be published');
    assert.deepEqual(fs.readdirSync(dir), [], 'a failed start must not leave its private socket name behind');
    server.stop();
  });
});

describe('P2-3 legacy side-effect replay protection', () => {
  let dir;
  let protectedDir;
  let socketPath;
  let core;
  let allowedPath;

  before(async () => {
    dir = makeTempDir('kavach-ipc-replay-');
    protectedDir = path.join(dir, 'protected');
    fs.mkdirSync(protectedDir);
    fs.writeFileSync(path.join(protectedDir, 'secret.txt'), 'PROTECTED');
    allowedPath = path.join(dir, 'allowed.txt');
    fs.writeFileSync(allowedPath, 'ALLOWED');
    socketPath = path.join(dir, 'core.sock');
    core = new KavachCore({
      workspaceRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      psk: PSK,
      authorizedRoot: dir,
      admissionTimeout: 300,
    });
    core.ipcServer.socketPath = socketPath;
    await core.start();
    core.policyEngine.policies = [{
      capabilities: ['fs.read'],
      allow: [{ pattern: path.join(dir, '**') }],
      deny: [],
    }];
  });

  after(() => {
    for (const agent of core.agents.values()) {
      try { agent.child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('a byte-identical legacy launchAgent replay creates one child and returns the first result', { skip: launchSkip }, async () => {
    const requestId = newRequestId();
    const params = {
      kiloPath: '/bin/echo',
      args: ['kavach-replay-test'],
      protectedRoots: [protectedDir],
      cwd: dir,
    };
    const frame = { requestId, psk: PSK, method: 'launchAgent', params };
    const agentsBefore = core.agents.size;
    const managedBefore = core.managedSessions.size;
    const managedIdsBefore = core.managedSessionIds.size;

    const first = await rawRequest(socketPath, frame);
    assert.equal(first.error, undefined, `first launch failed: ${first.error}`);
    assert.equal(first.result.replayed, false, 'first execution must be marked as not replayed');
    assert.ok(first.result.pid > 0, 'first result must identify the child');
    const agent = core.agents.get(first.result.pid);
    assert.ok(agent, 'the launched child must be recorded by the Core');
    if (!agent.exit) {
      await Promise.race([
        new Promise((resolve) => agent.settle.push(resolve)),
        delay(2000),
      ]);
    }

    const replay = await rawRequest(socketPath, frame);
    assert.equal(replay.error, undefined, `replay failed: ${replay.error}`);
    assert.equal(replay.result.replayed, true, 'replay must be marked as replayed');
    const { replayed: firstFlag, ...firstRest } = first.result;
    const { replayed: replayFlag, ...replayRest } = replay.result;
    assert.equal(firstFlag, false);
    assert.equal(replayFlag, true);
    assert.deepEqual(replayRest, firstRest, 'replay must return the prior result verbatim');

    assert.equal(core.agents.size, agentsBefore + 1, 'replay must not spawn a second child');
    assert.equal(core.managedSessions.size, managedBefore + 1, 'replay must not register a second session');
    assert.equal(core.managedSessionIds.size, managedIdsBefore + 1);
    assert.equal(core.agents.get(replay.result.pid), agent, 'replay must identify the same child');

    const claim = core.recorder.db.prepare(
      "SELECT state FROM idempotent_requests WHERE method = 'launchAgent' AND request_id = ?"
    ).get(requestId);
    assert.equal(claim.state, 'completed');
  });

  it('a byte-identical legacy startSession replay starts the session once and is marked replayed', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-replay-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-replay' },
    };
    const sessionsBefore = core.sessions.size;
    const countRegistry = () => core.recorder.db.prepare(
      'SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?'
    ).get(sessionId).count;
    const countEvents = () => core.recorder.db.prepare(
      'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
    ).get(sessionId).count;

    // Count durable registrations to prove the replay did not rerun the handler:
    // a rerun would call registerSession again even if the row upsert hid it.
    const originalRegister = core.recorder.registerSession;
    let registerCalls = 0;
    core.recorder.registerSession = function countedRegisterSession(...args) {
      registerCalls += 1;
      return originalRegister.apply(this, args);
    };
    try {
      const first = await rawRequest(socketPath, frame);
      assert.equal(first.error, undefined, `first startSession failed: ${first.error}`);
      assert.deepEqual(first.result, { sessionId, status: 'started', replayed: false });
      assert.equal(registerCalls, 1, 'the first execution must register the session once');
      assert.equal(countRegistry(), 1, 'legacy startSession registers a durable session row');
      assert.equal(core.sessions.size, sessionsBefore + 1);
      const startedAt = core.sessions.get(sessionId).startedAt;

      const replay = await rawRequest(socketPath, frame);
      assert.equal(replay.error, undefined, `replay failed: ${replay.error}`);
      assert.deepEqual(replay.result, { sessionId, status: 'started', replayed: true });
      assert.equal(registerCalls, 1, 'the replay must not run the handler again');
      assert.equal(core.sessions.size, sessionsBefore + 1, 'replay did not add another session');
      assert.equal(core.sessions.get(sessionId).startedAt, startedAt, 'replay did not replace the session');
      assert.equal(countRegistry(), 1, 'replay did not register the session again');
      assert.equal(countEvents(), 0, 'startSession writes no evidence event');
      const claim = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(claim.state, 'completed');
    } finally {
      core.recorder.registerSession = originalRegister;
    }
  });

  it('refuses the same requestId and method with different parameters', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-conflict-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-conflict' },
    };
    const sessionsBefore = core.sessions.size;
    const first = await rawRequest(socketPath, frame);
    assert.equal(first.error, undefined);
    assert.equal(first.result.replayed, false);

    const conflict = await rawRequest(socketPath, {
      ...frame,
      params: { ...frame.params, actorId: 'different-actor' },
    });
    assert.match(String(conflict.error), /KAVACH_REPLAY_CONFLICT/);
    assert.equal(conflict.result, undefined, 'a conflicting request must not receive the prior result');
    assert.equal(core.sessions.size, sessionsBefore + 1, 'a conflicting request must not create a second session');

    // The key is (method, requestId): reusing the id for a different method is
    // a different request and evaluates normally.
    const otherMethod = await rawRequest(socketPath, {
      requestId,
      psk: PSK,
      method: 'evaluatePolicy',
      params: { capability: 'fs.read', resource: { type: 'path', value: allowedPath } },
    });
    assert.equal(otherMethod.result.decision, 'ALLOW');
    assert.equal(otherMethod.result.replayed, undefined);
  });

  it('refuses a duplicate while the first attempt is still pending', async () => {
    const originalStart = core._startSession;
    let releaseGate;
    let markEntered;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const gate = new Promise((resolve) => { releaseGate = resolve; });
    core._startSession = async function delayedStart(params, context) {
      markEntered();
      await gate;
      return originalStart.call(this, params, context);
    };
    const requestId = newRequestId();
    const sessionId = `legacy-pending-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-pending' },
    };
    let firstPromise = null;
    try {
      firstPromise = rawRequest(socketPath, frame, 8000);
      firstPromise.catch(() => { /* observed below */ });
      await entered;
      assert.equal(core.sessions.has(sessionId), false, 'the first handler is deliberately still in flight');

      const duplicate = await rawRequest(socketPath, frame);
      assert.match(String(duplicate.error), /KAVACH_REPLAY_PENDING/);
      assert.equal(duplicate.result, undefined);
      const pending = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(pending.state, 'pending');
      assert.equal(core.sessions.has(sessionId), false, 'the refused duplicate must not run the handler');
    } finally {
      releaseGate();
      core._startSession = originalStart;
    }

    const first = await firstPromise;
    assert.equal(first.error, undefined);
    assert.equal(first.result.sessionId, sessionId);
    assert.equal(first.result.replayed, false);
    assert.equal(core.sessions.has(sessionId), true, 'the original request still completes');
  });

  it('releases the pending claim when the first attempt fails so a retry can run', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-failed-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-failed' },
    };
    const originalRegister = core.recorder.registerSession;
    let failNext = true;
    core.recorder.registerSession = function failingRegisterSession(...args) {
      if (failNext) {
        failNext = false;
        throw new Error('simulated session registry failure');
      }
      return originalRegister.apply(this, args);
    };
    try {
      const failed = await rawRequest(socketPath, frame);
      assert.match(String(failed.error), /simulated session registry failure/);
      assert.equal(failed.result, undefined);
      assert.equal(core.sessions.has(sessionId), false, 'a failed start must not create the session');
      const pending = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(pending, undefined, 'the pending claim must be released when the handler throws');

      const retry = await rawRequest(socketPath, frame);
      assert.equal(retry.error, undefined, `retry failed: ${retry.error}`);
      assert.equal(retry.result.sessionId, sessionId);
      assert.equal(retry.result.replayed, false, 'the retry is the first successful execution');
      assert.equal(core.sessions.has(sessionId), true);
      assert.equal(
        core.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(sessionId).count,
        1,
      );
    } finally {
      core.recorder.registerSession = originalRegister;
    }
  });

  it('two concurrent startSession submissions with one requestId run the handler once and refuse the duplicate', async () => {
    const originalStart = core._startSession;
    let releaseGate;
    let markEntered;
    let handlerCalls = 0;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const gate = new Promise((resolve) => { releaseGate = resolve; });
    core._startSession = async function gatedStart(params, context) {
      handlerCalls += 1;
      markEntered();
      await gate;
      return originalStart.call(this, params, context);
    };
    const requestId = newRequestId();
    const sessionId = `legacy-concurrent-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-concurrent' },
    };
    const sessionsBefore = core.sessions.size;
    const submissions = [
      rawRequest(socketPath, frame, 10000),
      rawRequest(socketPath, frame, 10000),
    ];
    submissions.forEach((promise) => promise.catch(() => { /* observed below */ }));
    try {
      await entered;
      const refused = await Promise.race(submissions);
      assert.match(String(refused.error), /KAVACH_REPLAY_PENDING: duplicate request while the original is still in flight/);
      assert.equal(refused.result, undefined);
      assert.equal(handlerCalls, 1, 'the second connection must not enter the handler');
      assert.equal(core.sessions.has(sessionId), false, 'neither submission has completed while the first handler is gated');
      const pending = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(pending.state, 'pending');
    } finally {
      releaseGate();
      core._startSession = originalStart;
    }

    const results = await Promise.all(submissions);
    const completed = results.filter((response) => response.error === undefined);
    assert.equal(completed.length, 1, 'exactly one submission executes the handler');
    assert.equal(completed[0].result.sessionId, sessionId);
    assert.equal(completed[0].result.replayed, false);
    assert.equal(handlerCalls, 1, 'the handler ran exactly once across both connections');
    assert.equal(core.sessions.size, sessionsBefore + 1, 'exactly one session exists after both connections finish');
    assert.equal(
      core.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(sessionId).count,
      1,
    );
  });

  it('two concurrent launchAgent submissions with one requestId create one child and refuse the duplicate', { skip: launchSkip }, async () => {
    const originalLaunch = core.launchAgent;
    let releaseGate;
    let markEntered;
    let handlerCalls = 0;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const gate = new Promise((resolve) => { releaseGate = resolve; });
    core.launchAgent = async function gatedLaunch(params, context) {
      handlerCalls += 1;
      markEntered();
      await gate;
      return originalLaunch.call(this, params, context);
    };
    const requestId = newRequestId();
    const frame = {
      requestId,
      psk: PSK,
      method: 'launchAgent',
      params: {
        kiloPath: '/bin/echo',
        args: ['kavach-concurrent-launch'],
        protectedRoots: [protectedDir],
        cwd: dir,
      },
    };
    const agentsBefore = core.agents.size;
    const managedBefore = core.managedSessions.size;
    const submissions = [
      rawRequest(socketPath, frame, 10000),
      rawRequest(socketPath, frame, 10000),
    ];
    submissions.forEach((promise) => promise.catch(() => { /* observed below */ }));
    try {
      await entered;
      const refused = await Promise.race(submissions);
      assert.match(String(refused.error), /KAVACH_REPLAY_PENDING: duplicate request while the original is still in flight/);
      assert.equal(refused.result, undefined);
      assert.equal(handlerCalls, 1, 'the second connection must not enter the handler');
      assert.equal(core.agents.size, agentsBefore, 'no child is recorded while the first launch is gated');
    } finally {
      releaseGate();
      core.launchAgent = originalLaunch;
    }

    const results = await Promise.all(submissions);
    const completed = results.filter((response) => response.error === undefined);
    assert.equal(completed.length, 1, 'exactly one submission executes the handler');
    assert.equal(completed[0].result.replayed, false);
    assert.equal(handlerCalls, 1, 'the handler ran exactly once across both connections');
    assert.equal(core.agents.size, agentsBefore + 1, 'exactly one child exists after both connections finish');
    assert.equal(core.managedSessions.size, managedBefore + 1, 'exactly one managed session is registered');
    const agent = core.agents.get(completed[0].result.pid);
    assert.ok(agent);
    await Promise.race([core.waitForAgent(completed[0].result.pid), delay(2000)]);
  });

  it('two identical startSession frames sent concurrently via Promise.all execute once and replay once', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-concurrent-pair-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'legacy-concurrent-pair' },
    };
    const sessionsBefore = core.sessions.size;
    // Both frames go on the wire before either is awaited: no gate, no
    // sequencing. The only correct outcome is one execution and one replay.
    const [first, second] = await Promise.all([
      rawRequest(socketPath, frame, 10000),
      rawRequest(socketPath, frame, 10000),
    ]);
    assert.equal(first.error, undefined, `first concurrent startSession failed: ${first.error}`);
    assert.equal(second.error, undefined, `second concurrent startSession failed: ${second.error}`);
    const results = [first.result, second.result];
    assert.equal(results.filter((result) => result.replayed === false).length, 1);
    assert.equal(results.filter((result) => result.replayed === true).length, 1);
    assert.equal(first.result.sessionId, sessionId);
    assert.equal(second.result.sessionId, sessionId);
    assert.equal(core.sessions.size, sessionsBefore + 1, 'exactly one session exists after the concurrent pair');
    assert.equal(
      core.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(sessionId).count,
      1,
      'exactly one durable session row exists after the concurrent pair',
    );
  });

  it('two identical launchAgent frames sent concurrently via Promise.all create one child and replay once', { skip: launchSkip }, async () => {
    const requestId = newRequestId();
    const frame = {
      requestId,
      psk: PSK,
      method: 'launchAgent',
      params: {
        kiloPath: '/bin/echo',
        args: ['kavach-concurrent-pair'],
        protectedRoots: [protectedDir],
        cwd: dir,
      },
    };
    const agentsBefore = core.agents.size;
    const managedBefore = core.managedSessions.size;
    const [first, second] = await Promise.all([
      rawRequest(socketPath, frame, 10000),
      rawRequest(socketPath, frame, 10000),
    ]);
    assert.equal(first.error, undefined, `first concurrent launch failed: ${first.error}`);
    assert.equal(second.error, undefined, `second concurrent launch failed: ${second.error}`);
    const results = [first.result, second.result];
    assert.equal(results.filter((result) => result.replayed === false).length, 1);
    assert.equal(results.filter((result) => result.replayed === true).length, 1);
    assert.equal(first.result.pid, second.result.pid);
    assert.equal(first.result.sessionId, second.result.sessionId);
    assert.equal(core.agents.size, agentsBefore + 1, 'exactly one child was spawned for the concurrent pair');
    assert.equal(core.managedSessions.size, managedBefore + 1, 'exactly one managed session was registered');
    await Promise.race([core.waitForAgent(first.result.pid), delay(2000)]);
  });

  it('refuses the same requestId reused for launchAgent with different parameters', { skip: launchSkip }, async () => {
    const requestId = newRequestId();
    const params = {
      kiloPath: '/bin/echo',
      args: ['kavach-launch-conflict-first'],
      protectedRoots: [protectedDir],
      cwd: dir,
    };
    const frame = { requestId, psk: PSK, method: 'launchAgent', params };
    const agentsBefore = core.agents.size;
    const managedBefore = core.managedSessions.size;
    const first = await rawRequest(socketPath, frame);
    assert.equal(first.error, undefined, `first launch failed: ${first.error}`);
    assert.equal(first.result.replayed, false);
    await Promise.race([core.waitForAgent(first.result.pid), delay(2000)]);

    const conflict = await rawRequest(socketPath, {
      ...frame,
      params: { ...params, args: ['kavach-launch-conflict-second'] },
    });
    assert.match(String(conflict.error), /KAVACH_REPLAY_CONFLICT: requestId was reused with different parameters/);
    assert.equal(conflict.result, undefined);
    assert.equal(core.agents.size, agentsBefore + 1, 'the conflicting request must not spawn a second child');
    assert.equal(core.managedSessions.size, managedBefore + 1, 'the conflicting request must not register a second session');
  });

  it('two fresh requestIds with identical parameters are independent operations (documented residual)', { skip: launchSkip }, async () => {
    // Request-bound idempotency dedupes retries of one requestId. It is not
    // content deduplication: a caller that mints a fresh requestId is making a
    // new authorized request, so legacy still creates another child or session.
    // This is a documented residual of Mitigation B, not something treated as fixed.
    const launchParams = {
      kiloPath: '/bin/echo',
      args: ['kavach-fresh-id'],
      protectedRoots: [protectedDir],
      cwd: dir,
    };
    const agentsBefore = core.agents.size;
    const managedBefore = core.managedSessions.size;
    const firstLaunch = await rawRequest(socketPath, {
      requestId: newRequestId(), psk: PSK, method: 'launchAgent', params: launchParams,
    });
    const secondLaunch = await rawRequest(socketPath, {
      requestId: newRequestId(), psk: PSK, method: 'launchAgent', params: launchParams,
    });
    assert.equal(firstLaunch.error, undefined, `first fresh launch failed: ${firstLaunch.error}`);
    assert.equal(secondLaunch.error, undefined, `second fresh launch failed: ${secondLaunch.error}`);
    assert.equal(firstLaunch.result.replayed, false);
    assert.equal(secondLaunch.result.replayed, false);
    assert.notEqual(firstLaunch.result.pid, secondLaunch.result.pid, 'a fresh requestId creates another child');
    assert.notEqual(firstLaunch.result.sessionId, secondLaunch.result.sessionId);
    assert.equal(core.agents.size, agentsBefore + 2, 'legacy still allows two fresh launches with identical parameters');
    assert.equal(core.managedSessions.size, managedBefore + 2);
    await Promise.race([core.waitForAgent(firstLaunch.result.pid), delay(2000)]);
    await Promise.race([core.waitForAgent(secondLaunch.result.pid), delay(2000)]);

    const sessionsBefore = core.sessions.size;
    const firstStart = await rawRequest(socketPath, {
      requestId: newRequestId(),
      psk: PSK,
      method: 'startSession',
      params: { sessionId: `legacy-fresh-start-one-${newRequestId()}`, actorType: 'agent', actorId: 'fresh-id' },
    });
    const secondStart = await rawRequest(socketPath, {
      requestId: newRequestId(),
      psk: PSK,
      method: 'startSession',
      params: { sessionId: `legacy-fresh-start-two-${newRequestId()}`, actorType: 'agent', actorId: 'fresh-id' },
    });
    assert.equal(firstStart.error, undefined);
    assert.equal(secondStart.error, undefined);
    assert.equal(firstStart.result.replayed, false);
    assert.equal(secondStart.result.replayed, false);
    assert.notEqual(firstStart.result.sessionId, secondStart.result.sessionId);
    assert.equal(core.sessions.size, sessionsBefore + 2, 'two fresh startSession requests create two independent sessions');
  });

  it('evaluatePolicy is intentionally not idempotency-protected and still answers a replay', async () => {
    const frame = {
      requestId: newRequestId(),
      psk: PSK,
      method: 'evaluatePolicy',
      params: { capability: 'fs.read', resource: { type: 'path', value: allowedPath } },
    };
    const first = await rawRequest(socketPath, frame);
    const replay = await rawRequest(socketPath, frame);
    assert.equal(first.result.decision, 'ALLOW');
    assert.equal(replay.result.decision, 'ALLOW');
    assert.equal(first.result.replayed, undefined);
    assert.equal(replay.result.replayed, undefined);
    const row = core.recorder.db.prepare(
      "SELECT state FROM idempotent_requests WHERE method = 'evaluatePolicy' AND request_id = ?"
    ).get(frame.requestId);
    assert.equal(row, undefined, 'evaluatePolicy must not consume idempotency table state');
  });

  it('legacy unmanaged telemetry still works and duplicate eventId stays idempotent', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-telemetry-${requestId}`;
    const frame = {
      requestId,
      psk: PSK,
      method: 'ingestEvent',
      params: {
        sessionId,
        eventType: 'plugin.loaded',
        actorType: 'plugin',
        actorId: 'kilo-plugin',
        eventId: `event-${requestId}`,
        payload: { project: 'ipc-remediation' },
      },
    };
    const first = await rawRequest(socketPath, frame);
    assert.equal(first.error, undefined, `telemetry failed: ${first.error}`);
    assert.equal(first.result.status, 'inserted');
    const replay = await rawRequest(socketPath, frame);
    assert.equal(replay.error, undefined);
    assert.equal(replay.result.status, 'duplicate');
    assert.equal(replay.result.eventSeq, first.result.eventSeq);
    assert.equal(
      core.recorder.db.prepare('SELECT COUNT(*) AS count FROM events WHERE session_id = ?').get(sessionId).count,
      1,
      'the replay must not append a second event',
    );
  });

  it('a managed connection stays bound to its own session: evidence and reads succeed, launch/register and identity substitution fail', async () => {
    const client = spawnManagedChild(socketPath, dir);
    try {
      const registration = core.registerManagedSession({ pid: client.child.pid });
      client.connect();
      const ready = await client.next(8000);
      assert.equal(ready.event, 'ready', `managed handshake failed: ${JSON.stringify(ready)} ${client.stderr()}`);
      assert.equal(ready.session.sessionId, registration.sessionId);
      assert.equal(ready.session.actorId, registration.actorId);
      const boundId = registration.sessionId;
      const countEvents = () => core.recorder.db.prepare(
        'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
      ).get(boundId).count;

      // startSession: an empty request returns the caller's own bound session.
      // Repeating the bound identity is accepted; naming another is refused.
      const started = await client.request('managed-start', 'startSession', {});
      assert.equal(started.error, undefined, `managed startSession failed: ${started.error}`);
      assert.deepEqual(started.result, {
        sessionId: boundId,
        actorId: registration.actorId,
        status: 'started',
      });
      const repeated = await client.request('managed-start-repeat', 'startSession', {
        sessionId: boundId,
        actorId: registration.actorId,
      });
      assert.equal(repeated.error, undefined, `matching startSession failed: ${repeated.error}`);
      assert.deepEqual(repeated.result, {
        sessionId: boundId,
        actorId: registration.actorId,
        status: 'started',
      });
      const substitution = await client.request('managed-start-other', 'startSession', {
        sessionId: 'not-this-session',
      });
      assert.match(String(substitution.error), /KAVACH_IDENTITY_MISMATCH: sessionId is bound to this connection/);
      assert.equal(core.sessions.has('not-this-session'), false, 'managed startSession cannot create an unbound session');
      assert.equal(core.managedSessionIds.has('not-this-session'), false);

      // An agent connection cannot launch another agent or register a process.
      const launch = await client.request('managed-launch', 'launchAgent', {
        kiloPath: '/bin/echo',
        args: ['must-not-run'],
        protectedRoots: [protectedDir],
      });
      assert.match(String(launch.error), /KAVACH_SESSION_DENIED: launchAgent is a launch operation/);
      assert.equal(launch.result, undefined);
      const register = await client.request('managed-register', 'registerManagedSession', { pid: process.pid });
      assert.match(String(register.error), /KAVACH_SESSION_DENIED: registerManagedSession is a launch operation/);
      assert.equal(register.result, undefined);

      // Own evidence works: an ingest with no sessionId is attributed to the
      // connection, and a substitution is refused.
      const eventId = `managed-event-${newRequestId()}`;
      const ingest = await client.request('managed-ingest', 'ingestEvent', {
        eventType: 'agent.tool.read',
        eventId,
        payload: { tool: 'kavach_fs_read' },
      });
      assert.equal(ingest.error, undefined, `managed ingest failed: ${ingest.error}`);
      assert.equal(ingest.result.status, 'inserted');
      assert.equal(countEvents(), 1);

      const forgedIngest = await client.request('managed-ingest-forged', 'ingestEvent', {
        sessionId: 'someone-else',
        eventType: 'forged',
        eventId: `managed-forged-${newRequestId()}`,
        payload: {},
      });
      assert.match(String(forgedIngest.error), /KAVACH_IDENTITY_MISMATCH: sessionId is bound to this connection/);
      assert.equal(countEvents(), 1, 'a forged identity must not write evidence');
      assert.equal(
        core.recorder.db.prepare('SELECT COUNT(*) AS count FROM events WHERE session_id = ?').get('someone-else').count,
        0,
      );

      // A managed read is allowed by policy and its evidence is written to the
      // caller's own session before content is returned.
      const read = await client.request('managed-read', 'readProtected', {
        capability: 'fs.read',
        resource: { type: 'path', value: allowedPath },
      });
      assert.equal(read.error, undefined, `managed readProtected failed: ${read.error}`);
      assert.equal(read.result.decision, 'ALLOW');
      assert.equal(read.result.content, 'ALLOWED');
      assert.ok(read.result.evidence && typeof read.result.evidence.eventId === 'string');
      assert.ok(Number.isSafeInteger(read.result.evidence.eventSeq) && read.result.evidence.eventSeq > 0);
      assert.equal(countEvents(), 2, 'the read evidence belongs to the bound session');

      const verify = await client.request('managed-verify', 'verifyChain', { sessionId: boundId });
      assert.equal(verify.error, undefined, `managed verifyChain failed: ${verify.error}`);
      assert.equal(verify.result.valid, true);
      assert.equal(verify.result.state, 'verified');
    } finally {
      client.stop();
    }
  });

  it('legacy read, registration, and evidence access to a managed session are denied', async () => {
    const client = spawnManagedChild(socketPath, dir);
    try {
      const registration = core.registerManagedSession({ pid: client.child.pid });
      client.connect();
      const ready = await client.next(8000);
      assert.equal(ready.event, 'ready', `managed handshake failed: ${JSON.stringify(ready)} ${client.stderr()}`);
      assert.equal(ready.session.sessionId, registration.sessionId);
      const managedId = registration.sessionId;
      const countEvents = () => core.recorder.db.prepare(
        'SELECT COUNT(*) AS count FROM events WHERE session_id = ?'
      ).get(managedId).count;
      const beforeEvents = countEvents();
      const beforeSessions = core.sessions.size;
      const beforeManagedIds = core.managedSessionIds.size;

      const request = (method, params) => rawRequest(socketPath, {
        requestId: newRequestId(),
        psk: PSK,
        method,
        params,
      });

      const read = await request('readProtected', {
        capability: 'fs.read',
        resource: { type: 'path', value: allowedPath },
      });
      assert.match(String(read.error), /KAVACH_LEGACY_DENIED: protected reads require a managed session/);

      const capability = await request('capability', {
        capability: 'fs.read',
        resource: { type: 'path', value: allowedPath },
      });
      assert.match(String(capability.error), /KAVACH_LEGACY_DENIED: protected reads require a managed session/);

      const register = await request('registerManagedSession', { pid: client.child.pid });
      assert.match(String(register.error), /KAVACH_LEGACY_DENIED: registerManagedSession is a launch operation/);

      const ingest = await request('ingestEvent', {
        sessionId: managedId,
        eventType: 'fs.read.decision',
        actorType: 'agent',
        actorId: 'spoofed-actor',
        eventId: `legacy-managed-${newRequestId()}`,
        payload: { decision: 'ALLOW' },
      });
      assert.match(String(ingest.error), /KAVACH_LEGACY_DENIED: ingestEvent on a managed session requires that session's own connection/);

      const start = await request('startSession', {
        sessionId: managedId,
        actorType: 'agent',
        actorId: 'spoofed-actor',
      });
      assert.match(String(start.error), /KAVACH_LEGACY_DENIED: startSession on a managed session requires that session's own connection/);

      const verify = await request('verifyChain', { sessionId: managedId });
      assert.match(String(verify.error), /KAVACH_LEGACY_DENIED: verifyChain on a managed session requires that session's own connection/);

      const events = await request('getEvents', { sessionId: managedId });
      assert.match(String(events.error), /KAVACH_LEGACY_DENIED: getEvents on a managed session requires that session's own connection/);

      assert.equal(countEvents(), beforeEvents, 'no legacy request may write into the managed session');
      assert.equal(core.sessions.size, beforeSessions, 'legacy startSession did not adopt the managed session');
      assert.equal(core.sessions.has(managedId), false);
      assert.equal(
        core.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(managedId).count,
        0,
        'legacy startSession did not register a durable row for the managed session',
      );
      assert.equal(core.managedSessionIds.size, beforeManagedIds, 'no managed identity was added or removed');
      assert.equal(core.managedSessionIds.has(managedId), true, 'the managed session still belongs to its own connection');
    } finally {
      client.stop();
    }
  });
});

describe('durable request-bound idempotency across Core processes', () => {
  let dir;
  let dbPath;
  let socketPath;
  let core;

  before(async () => {
    dir = makeTempDir('kavach-ipc-durable-');
    dbPath = path.join(dir, 'events.db');
    socketPath = path.join(dir, 'core.sock');
    core = new KavachCore({
      workspaceRoot: dir,
      dbPath,
      psk: PSK,
      authorizedRoot: dir,
      admissionTimeout: 300,
    });
    core.ipcServer.socketPath = socketPath;
    await core.start();
  });

  after(() => {
    try { core.stop(); } catch (_) { /* already stopped */ }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function startSessionFrame(requestId, sessionId) {
    return {
      requestId,
      psk: PSK,
      method: 'startSession',
      params: { sessionId, actorType: 'agent', actorId: 'durable-replay' },
    };
  }

  it('a second Core process sharing the database dedupes a completed request', async () => {
    const requestId = newRequestId();
    const sessionId = `legacy-process-${requestId}`;
    const frame = startSessionFrame(requestId, sessionId);
    const sessionsBefore = core.sessions.size;

    const first = await rawRequest(socketPath, frame);
    assert.equal(first.error, undefined, `first startSession failed: ${first.error}`);
    assert.equal(first.result.replayed, false);
    assert.equal(core.sessions.size, sessionsBefore + 1);

    const childSocket = path.join(dir, 'second-core.sock');
    const scriptPath = path.join(dir, 'second-core.mjs');
    fs.writeFileSync(scriptPath, `
import { KavachCore } from ${JSON.stringify(CORE_URL)};
const core = new KavachCore({
  workspaceRoot: ${JSON.stringify(dir)},
  authorizedRoot: ${JSON.stringify(dir)},
  dbPath: ${JSON.stringify(dbPath)},
  psk: ${JSON.stringify(PSK)},
  admissionTimeout: 300,
});
core.ipcServer.socketPath = ${JSON.stringify(childSocket)};
await core.start();
console.log('READY');
const keepAlive = setInterval(() => {}, 1000);
process.on('SIGTERM', () => {
  clearInterval(keepAlive);
  try { core.stop(); } catch (_) { /* best effort */ }
  process.exit(0);
});
`);
    const child = spawn(process.execPath, ['--import', ISOLATE_PRELOAD, scriptPath], {
      cwd: dir,
      env: { ...process.env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let childOut = '';
    let childErr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { childOut += chunk; });
    child.stderr.on('data', (chunk) => { childErr += chunk; });
    try {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error(`second Core did not become ready: ${childOut}\n${childErr}`));
        }, 8000);
        const poll = setInterval(() => {
          if (childOut.includes('READY')) {
            clearInterval(poll);
            clearTimeout(timer);
            resolve();
          }
        }, 10);
        child.once('exit', (code) => {
          clearInterval(poll);
          clearTimeout(timer);
          reject(new Error(`second Core exited early (${code}): ${childOut}\n${childErr}`));
        });
      });

      const replay = await rawRequest(childSocket, frame, 5000);
      assert.equal(replay.error, undefined, `second Core replay failed: ${replay.error}`);
      assert.equal(replay.result.replayed, true, 'the second Core process must recognise the completed request');
      assert.equal(replay.result.sessionId, sessionId, 'the second process must return the first result');
      assert.equal(replay.result.status, 'started');

      assert.equal(core.sessions.size, sessionsBefore + 1, 'the second process must not run the handler in the first process');
      const registryRows = core.recorder.db.prepare(
        'SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?'
      ).get(sessionId).count;
      assert.equal(registryRows, 1, 'still exactly one durable session row');
      assert.equal(
        core.recorder.db.prepare('SELECT COUNT(*) AS count FROM events WHERE session_id = ?').get(sessionId).count,
        0,
        'startSession writes no evidence event',
      );
      const claim = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(claim.state, 'completed');
    } finally {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await Promise.race([new Promise((resolve) => child.once('exit', resolve)), delay(1000)]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
    }
  });

  it('a second Core process refuses a duplicate while the first process handler is still in flight', async () => {
    const originalStart = core._startSession;
    let releaseGate;
    let markEntered;
    let handlerCalls = 0;
    const entered = new Promise((resolve) => { markEntered = resolve; });
    const gate = new Promise((resolve) => { releaseGate = resolve; });
    core._startSession = async function gatedStart(params, context) {
      handlerCalls += 1;
      markEntered();
      await gate;
      return originalStart.call(this, params, context);
    };
    const requestId = newRequestId();
    const sessionId = `legacy-process-pending-${requestId}`;
    const frame = startSessionFrame(requestId, sessionId);
    const sessionsBefore = core.sessions.size;
    const childSocket = path.join(dir, 'pending-core.sock');
    const scriptPath = path.join(dir, 'pending-core.mjs');
    fs.writeFileSync(scriptPath, `
import { KavachCore } from ${JSON.stringify(CORE_URL)};
const core = new KavachCore({
  workspaceRoot: ${JSON.stringify(dir)},
  authorizedRoot: ${JSON.stringify(dir)},
  dbPath: ${JSON.stringify(dbPath)},
  psk: ${JSON.stringify(PSK)},
  admissionTimeout: 300,
});
core.ipcServer.socketPath = ${JSON.stringify(childSocket)};
await core.start();
console.log('READY');
const keepAlive = setInterval(() => {}, 1000);
process.on('SIGTERM', () => {
  clearInterval(keepAlive);
  try { core.stop(); } catch (_) { /* best effort */ }
  process.exit(0);
});
`);
    let child = null;
    let firstPromise = null;
    try {
      firstPromise = rawRequest(socketPath, frame, 10000);
      firstPromise.catch(() => { /* observed after the gate is released */ });
      await entered;

      child = spawn(process.execPath, ['--import', ISOLATE_PRELOAD, scriptPath], {
        cwd: dir,
        env: { ...process.env },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let childOut = '';
      let childErr = '';
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk) => { childOut += chunk; });
      child.stderr.on('data', (chunk) => { childErr += chunk; });
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error(`pending-check Core did not become ready: ${childOut}\n${childErr}`));
        }, 8000);
        const poll = setInterval(() => {
          if (childOut.includes('READY')) {
            clearInterval(poll);
            clearTimeout(timer);
            resolve();
          }
        }, 10);
        child.once('exit', (code) => {
          clearInterval(poll);
          clearTimeout(timer);
          reject(new Error(`pending-check Core exited early (${code}): ${childOut}\n${childErr}`));
        });
      });

      const duplicate = await rawRequest(childSocket, frame, 5000);
      assert.match(String(duplicate.error), /KAVACH_REPLAY_PENDING: duplicate request while the original is still in flight/);
      assert.equal(duplicate.result, undefined);
      assert.equal(handlerCalls, 1, 'the second process must not enter a handler');
      assert.equal(core.sessions.has(sessionId), false, 'the first handler has not completed while gated');
      const pending = core.recorder.db.prepare(
        "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
      ).get(requestId);
      assert.equal(pending.state, 'pending');

      releaseGate();
      const first = await firstPromise;
      assert.equal(first.error, undefined, `first request failed after gate release: ${first.error}`);
      assert.equal(first.result.replayed, false);
      assert.equal(first.result.sessionId, sessionId);
      assert.equal(handlerCalls, 1, 'exactly one handler ran across both Core processes');
      assert.equal(core.sessions.size, sessionsBefore + 1);
      assert.equal(
        core.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(sessionId).count,
        1,
        'exactly one durable session row exists after the cross-process duplicate',
      );

      // Once the first process completes, the second process sees the durable
      // result and replays it instead of running the handler.
      const crossProcessReplay = await rawRequest(childSocket, frame, 5000);
      assert.equal(crossProcessReplay.error, undefined, `cross-process replay failed: ${crossProcessReplay.error}`);
      assert.equal(crossProcessReplay.result.replayed, true);
      assert.equal(crossProcessReplay.result.sessionId, sessionId);
      assert.equal(
        core.recorder.db.prepare(
          "SELECT state FROM idempotent_requests WHERE method = 'startSession' AND request_id = ?"
        ).get(requestId).state,
        'completed',
      );
    } finally {
      releaseGate();
      core._startSession = originalStart;
      if (firstPromise) await firstPromise.catch(() => {});
      if (child && child.exitCode === null) {
        child.kill('SIGTERM');
        await Promise.race([new Promise((resolve) => child.once('exit', resolve)), delay(1000)]);
        if (child.exitCode === null) child.kill('SIGKILL');
      }
    }
  });

  it('a completed request survives stopping and restarting the Core on the same database', async () => {
    const restartDir = makeTempDir('kavach-ipc-restart-');
    const restartDb = path.join(restartDir, 'events.db');
    const socketOne = path.join(restartDir, 'first.sock');
    const socketTwo = path.join(restartDir, 'second.sock');
    let firstCore = null;
    let secondCore = null;
    try {
      firstCore = new KavachCore({
        workspaceRoot: restartDir,
        dbPath: restartDb,
        psk: PSK,
        authorizedRoot: restartDir,
        admissionTimeout: 300,
      });
      firstCore.ipcServer.socketPath = socketOne;
      await firstCore.start();
      const requestId = newRequestId();
      const sessionId = `legacy-restart-${requestId}`;
      const frame = startSessionFrame(requestId, sessionId);
      const first = await rawRequest(socketOne, frame);
      assert.equal(first.error, undefined);
      assert.equal(first.result.replayed, false);
      firstCore.stop();
      firstCore = null;

      secondCore = new KavachCore({
        workspaceRoot: restartDir,
        dbPath: restartDb,
        psk: PSK,
        authorizedRoot: restartDir,
        admissionTimeout: 300,
      });
      secondCore.ipcServer.socketPath = socketTwo;
      await secondCore.start();
      const replay = await rawRequest(socketTwo, frame);
      assert.equal(replay.error, undefined, `replay after restart failed: ${replay.error}`);
      assert.equal(replay.result.replayed, true);
      assert.equal(replay.result.sessionId, sessionId);
      assert.equal(replay.result.status, 'started');
      assert.equal(secondCore.sessions.has(sessionId), false, 'a replay must not recreate the session in memory');
      assert.equal(
        secondCore.recorder.db.prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(sessionId).count,
        1,
        'the durable session row survives the restart exactly once',
      );
    } finally {
      if (firstCore) firstCore.stop();
      if (secondCore) secondCore.stop();
      fs.rmSync(restartDir, { recursive: true, force: true });
    }
  });
});
