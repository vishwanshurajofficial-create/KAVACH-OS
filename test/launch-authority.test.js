'use strict';

// Phase G3: launch authority.
//
// A session is privileged: it can read protected content through the Core. The
// only thing an IPC client can do is ask the Core to start a process; the Core
// applies the profile and binds the session to the child it created. There is
// no method that binds a pid a caller chose.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { createIPCClient } from '../src/ipc/ipc-server.js';
import { isAvailable } from '../src/native/kavach-sandbox.js';

const FIXTURE = fileURLToPath(new URL('./fixtures/raw-managed-client.mjs', import.meta.url));
const PSK = 'launch-authority-synthetic-psk';
const skip = !isAvailable() ? 'sandbox-exec unavailable' : false;

if (!process.env.KAVACH_HELPER_PIN) {
  process.env.KAVACH_HELPER_PIN = path.join(os.tmpdir(), `kavach-helper-pin-${process.pid}.json`);
  process.env.KAVACH_RUN_DIR = path.join(os.tmpdir(), `kavach-helper-run-${process.pid}`);
}

describe('launch authority', () => {
  let dir;
  let core;
  let socketPath;
  let protectedDir;
  const spawned = [];

  before(async () => {
    dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-launch-auth-')));
    protectedDir = path.join(dir, 'protected');
    fs.mkdirSync(protectedDir);
    fs.writeFileSync(path.join(protectedDir, 'secret.txt'), 'PROTECTED-CONTENT');
    socketPath = path.join(dir, 'core.sock');

    core = new KavachCore({
      workspaceRoot: dir,
      authorizedRoot: dir,
      dbPath: path.join(dir, 'events.db'),
      psk: PSK,
      admissionTimeout: 300,
    });
    core.ipcServer.socketPath = socketPath;
    await core.start();
  });

  after(() => {
    for (const child of spawned) { try { child.kill('SIGKILL'); } catch (_) { /* gone */ } }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function legacyClient() {
    return createIPCClient({ socketPath, psk: PSK });
  }

  function managedClient(options = {}) {
    const child = spawn(process.execPath, [FIXTURE, socketPath, 'launch-agent', JSON.stringify(options)], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    spawned.push(child);
    return { child, pid: child.pid };
  }

  test('a launcher gets a session for the process the Core created', async () => {
    const client = legacyClient();
    await client.connect();
    try {
      const launched = await client.request('launchAgent', {
        kiloPath: '/bin/sh',
        args: ['-c', 'exit 0'],
        protectedRoots: [protectedDir],
      });

      assert.match(launched.sessionId, /^kavach-[0-9a-f]{16}$/);
      assert.equal(launched.actorId, `agent:${launched.pid}`);
      assert.deepEqual(launched.protectedRoots, [fs.realpathSync(protectedDir)]);
      assert.equal(launched.pid > 0, true);
      assert.equal(launched.child, undefined, 'no process handle crosses a socket');

      await core.waitForAgent(launched.pid);
    } finally {
      client.close();
    }
  });

  test('the launched agent really is inside the profile the Core applied', async () => {
    const client = legacyClient();
    await client.connect();
    let launched;
    try {
      launched = await client.request('launchAgent', {
        kiloPath: '/bin/sh',
        args: ['-c', 'cat secret.txt 2>&1'],
        protectedRoots: [protectedDir],
        cwd: protectedDir,
      });
    } finally {
      client.close();
    }

    const exit = await core.waitForAgent(launched.pid);
    assert.notEqual(exit.code, 0, 'the read must fail');
    assert.match(exit.stderr, /Operation not permitted/);
    assert.equal(`${exit.stdout}${exit.stderr}`.includes('PROTECTED-CONTENT'), false);
  });

  test('a caller-chosen pid is ignored: only the created child is bound', async () => {
    const client = legacyClient();
    await client.connect();
    try {
      const launched = await client.request('launchAgent', {
        kiloPath: '/bin/sh',
        args: ['-c', 'exit 0'],
        protectedRoots: [protectedDir],
        // A pid the caller would like to bind instead.
        pid: process.ppid,
        sessionId: 'victim-session',
        actorId: 'agent:0',
      });

      assert.notEqual(launched.pid, process.ppid);
      assert.notEqual(launched.sessionId, 'victim-session');
      assert.equal(launched.actorId, `agent:${launched.pid}`);
      assert.equal(core.managedSessionIds.has('victim-session'), false);
      await core.waitForAgent(launched.pid);
    } finally {
      client.close();
    }
  });

  test('an agent connection cannot launch another agent', async () => {
    const c = managedClient({ protectedRoots: [protectedDir] });
    core.registerManagedSession({ pid: c.pid });
    let out = '';
    let err = '';
    c.child.stdout.on('data', (d) => { out += d; });
    c.child.stderr.on('data', (d) => { err += d; });
    await new Promise((resolve) => c.child.on('close', resolve));

    const lines = out.split('\n').filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l));
    const response = lines.filter((l) => l.received).map((l) => l.received).find((m) => m.result || m.error);
    assert.match(String(response.error), /KAVACH_SESSION_DENIED: launchAgent is a launch operation/);
    assert.equal(response.result, undefined, err);
  });

  test('a same-uid process cannot register the child it spawned', async () => {
    // The classic move: spawn a helper, then tell the Core it is an agent.
    const child = spawn('/bin/sh', ['-c', 'sleep 5'], { stdio: 'ignore' });
    spawned.push(child);

    const client = createIPCClient({ socketPath, psk: PSK });
    await client.connect();
    try {
      await assert.rejects(
        () => client.request('registerManagedSession', { pid: child.pid }),
        /KAVACH_LEGACY_DENIED/
      );
    } finally {
      client.close();
      child.kill('SIGKILL');
    }

    assert.equal(core.managedSessionIds.size, core.managedSessions.size);
    for (const session of core.managedSessions.values()) {
      assert.notEqual(session.pid, child.pid);
    }
  });

  test('a session issued by launchAgent is not usable by another process', async () => {
    const client = legacyClient();
    await client.connect();
    let launched;
    try {
      launched = await client.request('launchAgent', {
        kiloPath: '/bin/sh',
        args: ['-c', 'sleep 0.2'],
        protectedRoots: [protectedDir],
      });
    } finally {
      client.close();
    }
    await core.waitForAgent(launched.pid);

    // A fresh process claiming the launched session over a managed channel.
    const c = managedClient({ protectedRoots: [protectedDir] });
    core.registerManagedSession({ pid: c.pid });
    let out = '';
    c.child.stdout.on('data', (d) => { out += d; });
    await new Promise((resolve) => c.child.on('close', resolve));
    const challenge = out.split('\n').filter((l) => l.trim().startsWith('{'))
      .map((l) => JSON.parse(l)).filter((l) => l.received).map((l) => l.received)
      .find((m) => m.op === 'challenge');
    assert.ok(challenge);
    assert.notEqual(challenge.sessionId, launched.sessionId);
  });
});
