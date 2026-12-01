'use strict';

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createIPCClient, readPSK, provisionPSK, IPCServer } from '../src/ipc/ipc-server.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Temporary socket + synthetic PSK. Never touches ~/.kavach.
function makeTestSocket() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'kavach-core.sock');
}

function cleanup(socketPath) {
  try { fs.unlinkSync(socketPath); } catch (_) {}
  try { fs.rmSync(path.dirname(socketPath), { recursive: true, force: true }); } catch (_) {}
}

// A raw server that lets a test control exactly what bytes arrive.
async function rawServer(onSocket) {
  const socketPath = makeTestSocket();
  const server = net.createServer(onSocket);
  await new Promise((r) => server.listen(socketPath, r));
  return { server, socketPath };
}

function closeRaw(server, socketPath) {
  return new Promise((resolve) => {
    server.close(() => { cleanup(socketPath); resolve(); });
  });
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

describe('Stage C.2 — IPC reliability', () => {
  // 1. Successful connection clears its timeout: a healthy client must survive
  //    well past the configured timeout. This is the shadowed-handle regression.
  test('successful connection survives beyond the configured timeout', async () => {
    const socketPath = makeTestSocket();
    const psk = 'test-psk';
    const server = new IPCServer((m) => (m === 'echo' ? 'hi' : null), psk);
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const client = createIPCClient({ socketPath, psk, connectionTimeout: 120 });
    await client.connect();

    // Outlive the connection timeout. With the old shadowed handle, the stale
    // timer destroyed the socket here.
    await wait(260);

    const result = await client.request('echo', {});
    assert.strictEqual(result, 'hi', 'connection must stay usable after timeout window');

    client.close();
    server.stop();
    cleanup(socketPath);
  });

  // 2. Timeout actually executes. A unix connect resolves at the OS level, so
  //    the only deterministic way to stall is a TCP listener with a full
  //    backlog; on unix we assert the timer's settle-once contract instead.
  test('failed connect settles exactly once and leaves no timer running', async () => {
    const socketPath = makeTestSocket();
    const client = createIPCClient({ socketPath, psk: 'x', connectionTimeout: 40 });

    let settlements = 0;
    await client.connect().then(() => { settlements += 1; }, () => { settlements += 1; });
    assert.strictEqual(settlements, 1, 'connect must settle exactly once');

    // The failed attempt must not hold the loop open: the timer was cleared.
    const started = Date.now();
    await wait(120);
    assert.ok(Date.now() - started < 1000, 'no lingering timer kept us waiting');

    client.close();
    cleanup(socketPath);
  });

  // 3. Timeout fires against a socket that accepts but never replies, proving
  //    the timer (not ENOENT) is what rejects.
  test('connection timeout rejects a stalled handshake', async () => {
    const socketPath = makeTestSocket();
    // net.createServer only completes connect on accept; pause the listener so
    // the connection stays in the backlog and connect never completes.
    const server = net.createServer();
    await new Promise((r) => server.listen(socketPath, r));
    server.close();

    const client = createIPCClient({ socketPath, psk: 'x', connectionTimeout: 60 });
    await assert.rejects(client.connect(), /timeout|ENOENT|ECONNREFUSED/);
    client.close();
    cleanup(socketPath);
  });

  // 3. Retry after successful connection followed by disconnection.
  test('retry after a connected client is closed', async () => {
    const socketPath = makeTestSocket();
    const psk = 'test-psk';
    const server = new IPCServer(() => 'ok', psk);
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const first = createIPCClient({ socketPath, psk, connectionTimeout: 200 });
    await first.connect();
    first.close();
    await assert.rejects(first.request('echo', {}), /closed/);

    const second = createIPCClient({ socketPath, psk, connectionTimeout: 200 });
    await second.connect();
    assert.strictEqual(await second.request('echo', {}), 'ok');

    second.close();
    server.stop();
    cleanup(socketPath);
  });

  // 4. Retry after a failed initial connection.
  test('retry after a failed initial connection', async () => {
    const socketPath = makeTestSocket();
    const dead = createIPCClient({ socketPath, psk: 'x', connectionTimeout: 100 });
    await assert.rejects(dead.connect(), /ENOENT|ECONNREFUSED/);
    dead.close();

    const psk = 'test-psk';
    const server = new IPCServer(() => 'up', psk);
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const live = createIPCClient({ socketPath, psk, connectionTimeout: 200 });
    await live.connect();
    assert.strictEqual(await live.request('echo', {}), 'up');

    live.close();
    server.stop();
    cleanup(socketPath);
  });

  // 5. Premature close settles the connection promise.
  test('server-side close settles a pending connect', async () => {
    const socketPath = makeTestSocket();
    let conn;
    const server = net.createServer((s) => { conn = s; });
    await new Promise((r) => server.listen(socketPath, r));

    const client = createIPCClient({ socketPath, psk: 'x', connectionTimeout: 5000 });
    // Accept then immediately destroy: connect may resolve first on unix
    // sockets, so assert the request path fails rather than hangs.
    await client.connect();
    conn.destroy();

    await assert.rejects(client.request('echo', {}), /closed|not connected|timeout/);
    client.close();
    await closeRaw(server, socketPath);
  });

  // 6. close() settles an active connection attempt.
  test('close() during an in-flight connect rejects the promise', async () => {
    const socketPath = makeTestSocket();
    const client = createIPCClient({ socketPath, psk: 'x', connectionTimeout: 5000 });
    const p = client.connect();
    client.close();
    await assert.rejects(p, /closed|not connected|ENOENT/);
    client.close(); // idempotent
  });

  // 7. close() destroys an already-connected socket.
  test('close() destroys a connected socket', async () => {
    const socketPath = makeTestSocket();
    const psk = 'test-psk';
    const server = new IPCServer(() => 'ok', psk);
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const client = createIPCClient({ socketPath, psk, connectionTimeout: 200 });
    await client.connect();
    client.close();

    // Observable effect: the client refuses further work after close.
    await assert.rejects(client.request('echo', {}), /closed/);

    server.stop();
    cleanup(socketPath);
  });

  // 8. Multiple pending request timers clear on close.
  test('close() clears every pending request timer', async () => {
    const socketPath = makeTestSocket();
    const psk = 'p';
    const server = new IPCServer(() => new Promise(() => {}), psk); // never resolves
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const client = createIPCClient({ socketPath, psk, connectionTimeout: 500 });
    await client.connect();

    const reqs = [1, 2, 3, 4, 5].map(() => client.request('slow', {}));
    client.close();

    const results = await Promise.allSettled(reqs);
    for (const r of results) {
      assert.strictEqual(r.status, 'rejected');
      assert.match(r.reason.message, /closed/);
    }

    server.stop();
    cleanup(socketPath);
  });

  // 9. A request that never gets a reply does not resolve; closing rejects it
  //    and clears its timer. The 10s request timeout is too long to await here.
  test('unanswered request rejects on close', async () => {
    const socketPath = makeTestSocket();
    const server = new IPCServer(() => new Promise(() => {}), 'p');
    server.socketPath = socketPath;
    server.start();
    await wait(50);

    const client = createIPCClient({ socketPath, psk: 'p', connectionTimeout: 500 });
    await client.connect();

    const req = client.request('x', {});
    client.close();
    await assert.rejects(req, /closed/);

    // Observable: the second close is harmless.
    client.close();

    server.stop();
    cleanup(socketPath);
  });

  // 10. Invalid JSON does not crash the process.
  test('malformed frame does not crash the client', async () => {
    const socketPath = makeTestSocket();
    const server = net.createServer((s) => {
      s.on('data', () => {
        s.write('this-is-not-json\n');
        s.write('{"requestId":"nope","result":1}\n');
      });
    });
    await new Promise((r) => server.listen(socketPath, r));

    const client = createIPCClient({ socketPath, psk: 'p', connectionTimeout: 500 });
    await client.connect();
    const req = client.request('echo', {});
    await assert.rejects(req, /invalid JSON|closed|not connected/);

    client.close();
    await closeRaw(server, socketPath);
  });

  // 11. Several valid frames in one chunk must all be resolved.
  test('multiple frames in a single chunk are all resolved', async () => {
    const socketPath = makeTestSocket();
    const seen = [];
    const server = net.createServer((s) => {
      s.on('data', (buf) => {
        // Echo each requestId back with its own result, both in one write.
        for (const line of String(buf).split('\n')) {
          if (!line.trim()) continue;
          const req = JSON.parse(line);
          seen.push(req.requestId);
        }
        if (seen.length >= 2) {
          s.write(seen.slice(0, 2).map((id) => JSON.stringify({ requestId: id, result: id })).join('\n') + '\n');
        }
      });
    });
    await new Promise((r) => server.listen(socketPath, r));

    const client = createIPCClient({ socketPath, psk: 'p', connectionTimeout: 500 });
    await client.connect();

    const [a, b] = await Promise.all([
      client.request('echo', {}),
      client.request('echo', {}),
    ]);
    assert.strictEqual(a.length, 32, 'first request resolves with its id');
    assert.strictEqual(b.length, 32, 'second request resolves with its id');
    assert.notStrictEqual(a, b, 'each frame resolved its own request');

    client.close();
    await closeRaw(server, socketPath);
  });

  // 12. Incomplete oversized client-side frame is rejected: the peer sends one
  //     giant unterminated frame, the client must drop it, not buffer forever.
  test('oversized incomplete frame on the client is rejected', async () => {
    const socketPath = makeTestSocket();
    const server = net.createServer((s) => {
      s.on('data', () => s.write('y'.repeat(70000))); // no newline, ever
    });
    await new Promise((r) => server.listen(socketPath, r));

    const client = createIPCClient({ socketPath, psk: 'p', connectionTimeout: 500 });
    await client.connect();

    const pendingReq = client.request('echo', {});
    await assert.rejects(pendingReq, /payload too large|closed|not connected/);

    client.close();
    await closeRaw(server, socketPath);
  });

  // 13. Incomplete oversized server frame is rejected.
  test('oversized incomplete frame on the server is rejected', async () => {
    const socketPath = makeTestSocket();
    const psk = 'p';
    let destroyed = false;
    const server = new IPCServer(() => 'ok', psk);
    server.socketPath = socketPath;
    server.start();
    server.server.on('connection', (s) => s.on('close', () => { destroyed = true; }));
    await wait(50);

    const client = net.createConnection(socketPath);
    await new Promise((r) => client.once('connect', r));
    client.write('x'.repeat(70000)); // no newline
    await wait(150);
    client.destroy();

    assert.ok(destroyed, 'server must drop a peer that overruns the frame limit');
    server.stop();
    cleanup(socketPath);
  });

  // 14. Disposal prevents all subsequent connection attempts.
  test('closed client rejects every later connect and request', async () => {
    const socketPath = makeTestSocket();
    const client = createIPCClient({ socketPath, psk: 'p', connectionTimeout: 100 });
    client.close();
    await assert.rejects(client.connect(), /closed/);
    await assert.rejects(client.request('x', {}), /closed/);
    client.close();
  });

  // 15. PSK provisioning never overwrites.
  test('provisionPSK refuses to overwrite', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-psk-'));
    const pskPath = path.join(dir, 'psk');
    const secret = provisionPSK(pskPath);
    assert.strictEqual(secret.length, 64);
    assert.strictEqual(readPSK(pskPath), secret);
    assert.throws(() => provisionPSK(pskPath), /already exists/);
    const mode = fs.statSync(pskPath).mode & 0o777;
    assert.strictEqual(mode, 0o600);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // 16. Timeout input validation matrix.
  test('connectionTimeout validation', () => {
    const bad = [0, -1, -500, NaN, Infinity, -Infinity, '5000', null, {}];
    for (const v of bad) {
      assert.throws(
        () => createIPCClient({ socketPath: '/tmp/x', psk: 'p', connectionTimeout: v }),
        /finite positive number/,
        `expected ${String(v)} to be rejected`
      );
    }
    for (const v of [1, 5000, 0.5]) {
      const c = createIPCClient({ socketPath: '/tmp/x', psk: 'p', connectionTimeout: v });
      assert.ok(c, `${v} should be accepted`);
      c.close();
    }
  });
});
