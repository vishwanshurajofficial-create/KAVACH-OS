'use strict';

// CORE-SOCKET regression: IPCServer used to unlink its socket path on stop()
// whenever a server object existed, even when listen() had failed because
// another Core already owned the path. A second Core's shutdown therefore took
// the live Core offline. These tests pin the ownership rule: publish through a
// private same-directory socket, record its device+inode, and only remove the
// public path while that exact socket is still the one there.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';

import { IPCServer, createIPCClient } from '../src/ipc/ipc-server.js';

const PSK = 'synthetic-socket-ownership-psk';

function makeSocketPath() {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-socket-owner-')));
  return { dir, socketPath: path.join(dir, 'core.sock') };
}

function makeServer(socketPath, label = 'server') {
  const server = new IPCServer(
    (method) => (method === 'health' ? { status: 'ok', from: label } : null),
    PSK,
  );
  server.socketPath = socketPath;
  return server;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function askHealth(socketPath) {
  const client = createIPCClient({ socketPath, psk: PSK, connectionTimeout: 500 });
  try {
    await client.connect();
    return await client.request('health', {});
  } finally {
    client.close();
  }
}

function cleanup(dir, ...servers) {
  for (const server of servers) {
    try { server.stop(); } catch (_) {}
  }
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
}

describe('CORE-SOCKET — socket ownership across failed bind and shutdown', () => {
  it('acceptance: B bind failure + B shutdown leaves A answering, then A and new C clean up', async () => {
    const { dir, socketPath } = makeSocketPath();
    const a = makeServer(socketPath, 'A');
    let b;
    let c;
    try {
      a.start();
      await a.waitForReady();
      const aIdentity = { ...a.socketIdentity };
      assert.equal(fs.existsSync(socketPath), true, 'A must publish its socket synchronously');
      assert.equal(aIdentity.ino, fs.lstatSync(socketPath).ino);

      b = makeServer(socketPath, 'B');
      b.start();
      const bReady = b.waitForReady();
      await assert.rejects(bReady, /socket path in use/);
      assert.equal(b.isReady(), false);
      assert.equal(b.socketIdentity, null, 'a failed bind must not claim ownership');
      assert.equal(b.socketOwned, false);

      // The exact reported failure: B's shutdown must not unlink A's socket.
      b.stop();
      b.stop();
      assert.equal(fs.existsSync(socketPath), true, 'B.stop removed A socket');
      assert.deepEqual(
        { dev: fs.lstatSync(socketPath).dev, ino: fs.lstatSync(socketPath).ino },
        aIdentity,
        'A socket was replaced',
      );
      const health = await askHealth(socketPath);
      assert.equal(health.from, 'A', 'A must still answer after B stops');

      // A's own shutdown removes only its own entry.
      a.stop();
      a.stop();
      assert.equal(fs.existsSync(socketPath), false);

      // A repeated shutdown after a new owner exists must not reach across.
      c = makeServer(socketPath, 'C');
      c.start();
      const cReady = await c.waitForReady();
      assert.equal(cReady, undefined);
      assert.equal(fs.existsSync(socketPath), true);
      a.stop();
      b.stop();
      assert.equal(fs.existsSync(socketPath), true, 'stale stop removed the new owner');
      const cHealth = await askHealth(socketPath);
      assert.equal(cHealth.from, 'C');

      c.stop();
      assert.equal(fs.existsSync(socketPath), false);
    } finally {
      cleanup(dir, a, b, c);
    }
  });

  it('a shutdown racing a pending bind failure leaves the live owner intact', async () => {
    const { dir, socketPath } = makeSocketPath();
    const a = makeServer(socketPath, 'A');
    let b;
    try {
      a.start();
      await a.waitForReady();
      const aIdentity = { ...a.socketIdentity };

      b = makeServer(socketPath, 'B');
      b.start();
      const bReady = b.waitForReady();
      // Stop before B's deferred bind-failure callback runs. Both orderings of
      // "failed bind" and "shutdown" must leave A alone.
      b.stop();
      await assert.rejects(bReady, /Server stopped before startup completed/);
      await delay(20);
      assert.equal(b.socketIdentity, null);
      assert.equal(fs.existsSync(socketPath), true);
      assert.equal(fs.lstatSync(socketPath).ino, aIdentity.ino);
      assert.equal((await askHealth(socketPath)).from, 'A');

      // Now the other ordering: wait for bind failure, then stop.
      b = makeServer(socketPath, 'B2');
      b.start();
      await assert.rejects(b.waitForReady(), /socket path in use/);
      b.stop();
      assert.equal(fs.existsSync(socketPath), true);
      assert.equal(fs.lstatSync(socketPath).ino, aIdentity.ino);

      a.stop();
      assert.equal(fs.existsSync(socketPath), false);
    } finally {
      cleanup(dir, a, b);
    }
  });

  it('never unlinks a socket at its path that it did not create', async () => {
    const { dir, socketPath } = makeSocketPath();
    const a = makeServer(socketPath, 'A');
    let foreign;
    try {
      a.start();
      await a.waitForReady();
      assert.equal(a.socketOwned, true);
      const owned = { ...a.socketIdentity };

      // Simulate another process taking the path over while A still runs:
      // remove A's public entry and bind a different server there.
      fs.unlinkSync(socketPath);
      foreign = net.createServer((socket) => socket.end('foreign'));
      await new Promise((resolve) => foreign.listen(socketPath, resolve));
      const foreignInode = fs.lstatSync(socketPath).ino;
      assert.notEqual(foreignInode, owned.ino, 'precondition: the foreign socket is a different inode');

      a.stop();

      assert.equal(fs.existsSync(socketPath), true, 'A.stop unlinked a foreign socket');
      assert.equal(fs.lstatSync(socketPath).ino, foreignInode);
      const answer = await new Promise((resolve, reject) => {
        const socket = net.connect(socketPath);
        let data = '';
        socket.on('data', (chunk) => { data += chunk; });
        socket.on('end', () => resolve(data));
        socket.on('error', reject);
      });
      assert.equal(answer, 'foreign');
    } finally {
      try { a.stop(); } catch (_) {}
      if (foreign) await new Promise((resolve) => foreign.close(resolve));
      cleanup(dir);
    }
  });

  it('concurrent startup has exactly one owner and losers cannot remove it', async () => {
    const { dir, socketPath } = makeSocketPath();
    const contenders = Array.from({ length: 5 }, (_, i) => makeServer(socketPath, `S${i}`));
    try {
      for (const server of contenders) server.start();
      const results = await Promise.allSettled(contenders.map((server) => server.waitForReady()));
      const winners = results
        .map((result, index) => ({ result, index }))
        .filter(({ result }) => result.status === 'fulfilled');
      assert.equal(winners.length, 1, 'exactly one concurrent starter may own the socket');

      const winner = contenders[winners[0].index];
      const ownerInode = winner.socketIdentity.ino;
      for (const [index, server] of contenders.entries()) {
        if (index === winners[0].index) continue;
        assert.equal(server.socketIdentity, null);
        assert.equal(server.socketOwned, false);
        server.stop();
      }
      assert.equal(fs.lstatSync(socketPath).ino, ownerInode);
      const health = await askHealth(socketPath);
      assert.equal(health.from, `S${winners[0].index}`);

      winner.stop();
      assert.equal(fs.existsSync(socketPath), false);
    } finally {
      for (const server of contenders) {
        try { server.stop(); } catch (_) {}
      }
      cleanup(dir);
    }
  });

  it('a failed bind leaves a non-socket entry untouched', async () => {
    const { dir, socketPath } = makeSocketPath();
    const file = path.join(dir, 'not-a-socket');
    fs.writeFileSync(file, 'user-data');
    const server = makeServer(file, 'on-file');
    try {
      server.start();
      await assert.rejects(server.waitForReady(), /socket path in use|EADDRINUSE|EEXIST/);
      server.stop();
      assert.equal(fs.readFileSync(file, 'utf8'), 'user-data');
    } finally {
      cleanup(dir, server);
    }
  });
});
