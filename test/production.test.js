'use strict';

// Production-path coverage: exercises the real KavachCore over a real Unix
// socket and the real CLI, not just the classes in isolation.
// Every test uses a temp HOME / temp socket / synthetic PSK. Never touches
// the user's real ~/.kavach/ipc-psk.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { createIPCClient } from '../src/ipc/ipc-server.js';

const execFileAsync = promisify(execFile);
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');

function tmpDir(prefix = 'kavach-prod-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
}

// A temp HOME so readPSK/PSK_PATH resolve inside the sandbox, never the user's.
function sandbox() {
  const home = tmpDir('kavach-home-');
  const work = tmpDir('kavach-work-');
  const kavachDir = path.join(home, '.kavach');
  fs.mkdirSync(kavachDir, { recursive: true, mode: 0o700 });
  return {
    home,
    work,
    pskPath: path.join(kavachDir, 'ipc-psk'),
    socketPath: path.join(work, 'core.sock'),
    dbPath: path.join(work, 'events.db'),
    cleanup() { rmDir(home); rmDir(work); },
  };
}

describe('Production path — real Core over a real socket', () => {
  test('Core refuses to construct without a usable PSK', () => {
    const dir = tmpDir();
    try {
      assert.throws(
        () => new KavachCore({ dbPath: path.join(dir, 'x.db'), psk: '' }),
        /PSK is missing or empty/
      );
      assert.throws(
        () => new KavachCore({ dbPath: path.join(dir, 'y.db'), psk: null }),
        /PSK is missing or empty/
      );
      assert.throws(
        () => new KavachCore({ dbPath: path.join(dir, 'z.db'), psk: 123 }),
        /PSK is missing or empty/
      );
    } finally {
      rmDir(dir);
    }
  });

  test('Core fails before listening when the PSK file is absent', async () => {
    // PSK_PATH is resolved at module import, so the sandboxed HOME has to be set
    // in a child process. That also proves a clean install fails safely.
    const sb = sandbox();
    try {
      const script = `
        import { KavachCore } from ${JSON.stringify(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'core', 'kavach-core.js'))};
        try {
          new KavachCore({ workspaceRoot: ${JSON.stringify(sb.work)}, dbPath: ${JSON.stringify(sb.dbPath)} });
          console.log('CONSTRUCTED');
        } catch (e) { console.log('THREW:' + e.message); }
      `;
      const out = await execFileAsync(process.execPath, ['--input-type=module', '--eval', script], {
        env: { ...process.env, HOME: sb.home, KAVACH_IPC_SOCKET: sb.socketPath },
        timeout: 20000,
      }).then((r) => r.stdout);

      assert.match(out, /THREW:.*PSK file not found/, 'must fail before listening');
      assert.ok(!out.includes('CONSTRUCTED'));
      assert.ok(!fs.existsSync(sb.socketPath), 'no socket may exist after a failed start');
    } finally {
      sb.cleanup();
    }
  });

  test('real Core serves a real request over the Unix socket', async () => {
    const sb = sandbox();
    let core;
    let client;
    try {
      const psk = 'synthetic-test-key-0123456789abcdef';
      core = new KavachCore({ workspaceRoot: sb.work, dbPath: sb.dbPath, pin: path.join(process.env.KAVACH_HOME, 'trust.json'), psk });
      core.ipcServer.socketPath = sb.socketPath;
      core.start();

      // The server the Core actually built must carry the key it was given.
      assert.strictEqual(core.ipcServer.psk, psk, 'Core must wire its PSK into IPCServer');

      client = createIPCClient({ socketPath: sb.socketPath, psk, connectionTimeout: 2000 });
      await client.connect();

      // health goes through the real handler
      const health = await client.request('health', {});
      assert.strictEqual(health.status, 'ok');

      // startSession -> ingestEvent -> verifyChain through the socket
      const sessionId = `prod-${Date.now()}`;
      const started = await client.request('startSession', { sessionId, actorType: 'agent', actorId: 'test' });
      assert.strictEqual(started.status, 'started');

      const ingested = await client.request('ingestEvent', {
        sessionId,
        eventType: 'tool.start',
        eventId: 'evt-1',
        actorType: 'agent',
        actorId: 'test',
        payload: { tool: 'read' },
        timestampNs: 1000,
      });
      assert.strictEqual(ingested.status, 'inserted');

      const chain = await client.request('verifyChain', { sessionId });
      assert.strictEqual(chain.valid, true, 'hash chain must verify for data written through IPC');

      const counted = await client.request('countEvents', { sessionId });
      assert.strictEqual(counted.count, 1);
    } finally {
      if (client) client.close();
      if (core) core.stop();
      sb.cleanup();
    }
  });

  test('wrong PSK over the socket is rejected, not crashed on', async () => {
    const sb = sandbox();
    let core;
    let good;
    try {
      const psk = 'right-key-abcdef';
      core = new KavachCore({ workspaceRoot: sb.work, dbPath: sb.dbPath, pin: path.join(process.env.KAVACH_HOME, 'trust.json'), psk });
      core.ipcServer.socketPath = sb.socketPath;
      core.start();

      const raw = net.createConnection(sb.socketPath);
      await new Promise((r) => raw.once('connect', r));
      raw.setEncoding('utf8');
      const reply = new Promise((resolve) => raw.once('data', (d) => resolve(String(d))));
      raw.write(JSON.stringify({ requestId: 'x', method: 'health', psk: 'wrong' }) + '\n');
      const line = JSON.parse((await reply).trim());
      assert.strictEqual(line.error, 'unauthorized');
      raw.destroy();

      // No uncaught exception escaped: the server still answers a good client.
      good = createIPCClient({ socketPath: sb.socketPath, psk, connectionTimeout: 2000 });
      await good.connect();
      const health = await good.request('health', {});
      assert.strictEqual(health.status, 'ok');
    } finally {
      if (good) good.close();
      if (core) core.stop();
      sb.cleanup();
    }
  });

  test('a frame with no psk at all is rejected without throwing', async () => {
    const sb = sandbox();
    let core;
    try {
      core = new KavachCore({ workspaceRoot: sb.work, dbPath: sb.dbPath, pin: path.join(process.env.KAVACH_HOME, 'trust.json'), psk: 'k1' });
      core.ipcServer.socketPath = sb.socketPath;
      core.start();

      const raw = net.createConnection(sb.socketPath);
      await new Promise((r) => raw.once('connect', r));
      raw.setEncoding('utf8');
      const reply = new Promise((resolve) => raw.once('data', (d) => resolve(String(d))));
      raw.write(JSON.stringify({ requestId: 'x', method: 'health' }) + '\n');
      const line = JSON.parse((await reply).trim());
      assert.strictEqual(line.error, 'unauthorized');
      raw.destroy();
    } finally {
      if (core) core.stop();
      sb.cleanup();
    }
  });

  test('stop() removes the socket file', async () => {
    const sb = sandbox();
    try {
      const core = new KavachCore({ workspaceRoot: sb.work, dbPath: sb.dbPath, pin: path.join(process.env.KAVACH_HOME, 'trust.json'), psk: 'k' });
      core.ipcServer.socketPath = sb.socketPath;
      core.start();
      assert.ok(fs.existsSync(sb.socketPath), 'socket must exist while running');
      core.stop();
      assert.ok(!fs.existsSync(sb.socketPath), 'stop() must unlink the socket');
    } finally {
      sb.cleanup();
    }
  });
});

describe('Production path — CLI provisioning', () => {
  test('provision-psk works with no existing key and never prints it', async () => {
    const sb = sandbox();
    try {
      // No PSK file yet. CLI must not need a running Core.
      assert.ok(!fs.existsSync(sb.pskPath));

      const stdout = await execFileAsync(process.execPath, [CLI, 'provision-psk'], {
        env: { ...process.env, HOME: sb.home, KAVACH_IPC_SOCKET: sb.socketPath },
        timeout: 20000,
      }).then((r) => r.stdout);

      assert.match(stdout, /PSK provisioned successfully/);
      assert.ok(fs.existsSync(sb.pskPath), 'key file must be created');

      // Permissions
      const mode = fs.statSync(sb.pskPath).mode & 0o777;
      assert.strictEqual(mode, 0o600, `expected 0600, got 0${mode.toString(8)}`);

      // The secret itself must appear nowhere in the output.
      const secret = fs.readFileSync(sb.pskPath, 'utf8').trim();
      assert.strictEqual(secret.length, 64);
      assert.ok(!stdout.includes(secret), 'CLI must not print the PSK');
      assert.ok(!stdout.includes(secret.slice(0, 16)), 'CLI must not print any leading slice of the PSK');
    } finally {
      sb.cleanup();
    }
  });

  test('second provision-psk refuses to overwrite', async () => {
    const sb = sandbox();
    try {
      await execFileAsync(process.execPath, [CLI, 'provision-psk'], {
        env: { ...process.env, HOME: sb.home, KAVACH_IPC_SOCKET: sb.socketPath },
        timeout: 20000,
      });
      const before = fs.readFileSync(sb.pskPath, 'utf8').trim();

      const err = await execFileAsync(process.execPath, [CLI, 'provision-psk'], {
        env: { ...process.env, HOME: sb.home, KAVACH_IPC_SOCKET: sb.socketPath },
        timeout: 20000,
      }).then(() => null, (e) => e);

      assert.ok(err, 'second run must fail');
      assert.notStrictEqual(err.code, 0, 'exit code must be non-zero');
      assert.match(String(err.stderr), /already exists/);

      const after = fs.readFileSync(sb.pskPath, 'utf8').trim();
      assert.strictEqual(after, before, 'existing key must be untouched');
      assert.ok(!String(err.stderr).includes(before), 'error must not leak the key');
    } finally {
      sb.cleanup();
    }
  });

  test('a core-dependent command needs a key and fails clearly without one', async () => {
    const sb = sandbox();
    try {
      const err = await execFileAsync(process.execPath, [CLI, 'health'], {
        env: { ...process.env, HOME: sb.home, KAVACH_IPC_SOCKET: sb.socketPath },
        timeout: 20000,
      }).then(() => null, (e) => e);

      assert.ok(err, 'health without a PSK must fail');
      assert.notStrictEqual(err.code, 0);
      assert.match(String(err.stderr), /PSK file not found|provision-psk/);
    } finally {
      sb.cleanup();
    }
  });
});
