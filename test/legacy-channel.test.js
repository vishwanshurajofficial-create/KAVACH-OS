'use strict';

// Phase G1: the legacy psK channel is contained.
//
// The legacy channel authenticates a key, not a process. These tests assert
// that it can no longer reach protected content, write into a managed
// session's evidence, or take another session's identity - using a raw client
// that asks for exactly those things with a valid psK.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';

// The pinned-helper store is machine state: keep it in a temp path so a test
// never writes to the real ~/.kavach.
if (!process.env.KAVACH_HELPER_PIN) {
  process.env.KAVACH_HELPER_PIN = path.join(os.tmpdir(), `kavach-helper-pin-${process.pid}.json`);
  process.env.KAVACH_RUN_DIR = path.join(os.tmpdir(), `kavach-helper-run-${process.pid}`);
}

const FIXTURE = fileURLToPath(new URL('./fixtures/raw-legacy-client.mjs', import.meta.url));
const PSK = 'legacy-channel-synthetic-psk';

describe('legacy channel containment', () => {
  let dir;
  let core;
  let socketPath;
  let managedSessionId;
  let outsider;

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-legacy-'));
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
    fs.writeFileSync(path.join(dir, 'allowed.txt'), 'ALLOWED-CONTENT');

    // A real managed session the legacy client will try to touch.
    outsider = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: 'ignore' });
    managedSessionId = core.registerManagedSession({ pid: outsider.pid }).sessionId;
  });

  after(() => {
    try { outsider.kill('SIGKILL'); } catch (_) { /* gone */ }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function legacy(method, params = {}, key = PSK) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [FIXTURE, socketPath, method, JSON.stringify(params), key], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      let err = '';
      child.stdout.on('data', (d) => { out += d; });
      child.stderr.on('data', (d) => { err += d; });
      child.on('error', reject);
      child.on('close', () => {
        try { resolve(JSON.parse(out.trim().split('\n').pop())); } catch (e) { reject(new Error(`${e.message}: ${err}`)); }
      });
    });
  }

  test('a legacy client cannot read protected content', async () => {
    const response = await legacy('readProtected', {
      capability: 'fs.read',
      resource: { type: 'path', value: path.join(dir, 'allowed.txt') },
    });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);
    assert.equal(response.result, undefined);
  });

  test('a legacy client cannot write into a managed session', async () => {
    const response = await legacy('ingestEvent', {
      sessionId: managedSessionId,
      eventType: 'fs.read.result',
      actorType: 'agent',
      actorId: 'agent:0',
      eventId: 'legacy-injection',
      payload: { forged: true },
    });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);

    const rows = core.recorder.db
      .prepare('SELECT event_id FROM events WHERE session_id = ?')
      .all(managedSessionId);
    assert.equal(rows.length, 0, 'nothing landed in the managed session');
  });

  test('a legacy client cannot adopt a managed session with startSession', async () => {
    const response = await legacy('startSession', {
      sessionId: managedSessionId,
      actorType: 'agent',
      actorId: 'agent:0',
    });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);
  });

  test('a legacy client cannot read a managed session chain', async () => {
    const response = await legacy('verifyChain', { sessionId: managedSessionId });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);
  });

  test('a legacy client cannot register a session', async () => {
    const response = await legacy('registerManagedSession', { pid: outsider.pid });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);
  });

  test('compatibility telemetry into an unmanaged session still works', async () => {
    const response = await legacy('ingestEvent', {
      sessionId: 'legacy-own-session',
      eventType: 'plugin.loaded',
      actorType: 'plugin',
      actorId: 'kilo-plugin',
      eventId: 'legacy-telemetry-1',
      payload: { project: 'test' },
    });
    assert.equal(response.result.status, 'inserted');
    const verification = await legacy('verifyChain', { sessionId: 'legacy-own-session' });
    assert.equal(verification.result.valid, true);
  });

  test('an unclassified method is refused rather than defaulting open', async () => {
    const response = await legacy('dropAllEvidence', { sessionId: 'x' });
    assert.match(response.error, /KAVACH_LEGACY_DENIED/);
  });

  test('a legacy client still gets policy decisions but no bytes', async () => {
    const response = await legacy('evaluatePolicy', {
      capability: 'fs.read',
      resource: { type: 'path', value: path.join(dir, 'allowed.txt') },
    });
    assert.equal(response.result.decision, 'ALLOW');
    assert.equal(response.result.content, undefined);
  });

  test('the wrong key is still refused before any classification', async () => {
    const response = await legacy('health', {}, 'not-the-key');
    assert.match(response.error, /unauthori/i);
  });
});
