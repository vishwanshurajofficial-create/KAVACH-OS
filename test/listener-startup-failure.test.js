'use strict';

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { FlightRecorder } from '../src/core/flight-recorder.js';
import { KavachCore } from '../src/core/kavach-core.js';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const SYNTHETIC_PSK = 'synthetic-test-psk';

function makeTestDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'events.db');
}

function makeTestSocket() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'kavach-core.sock');
}

function cleanup(filePath) {
  try { fs.unlinkSync(filePath); } catch (_) {}
  const dir = path.dirname(filePath);
  try { fs.rmdirSync(dir); } catch (_) {}
}

// Deterministic startup-failure test using temporary Unix socket

describe('Listener Startup Failure', () => {
  test('fails gracefully when socket is occupied', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();

    // Create and start a server on the intended socket path
    const testServer = net.createServer();
    await new Promise((resolve, reject) => {
      testServer.once('error', reject);
      testServer.listen(socketPath, resolve);
    });

    // Now attempt to start a KavachCore instance on the same socket path
    const core = new KavachCore({
      workspaceRoot: '/tmp',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;

    let startupError = null;
    let recorderWasClosed = false;

    try {
      await core.start();
      assert.fail('Expected startup to fail');
    } catch (err) {
      startupError = err;
    }

    // Verify startup failed with meaningful error
    assert.ok(startupError, 'Core startup should have thrown an error');
    assert.match(startupError.message, /listen|bind|address already in use|socket path in use/, 
      `Error should indicate socket binding failure, got: ${startupError.message}`);

    // Verify recorder was closed despite startup failure
    recorderWasClosed = !core.recorder.isOpen();
    assert.ok(recorderWasClosed, 'Recorder should have been closed on startup failure');

    // Verify IPC server was stopped
    assert.ok(!core.ipcServer.isReady(), 'IPC server should not be ready after startup failure');

    // Cleanup
    core.stop();
    testServer.close();
    await new Promise(resolve => testServer.once('close', resolve));
    cleanup(dbPath);
    cleanup(socketPath);
  });

  test('does not crash on socket bind error', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();

    // Create and start a server on the intended socket path
    const testServer = net.createServer();
    await new Promise((resolve, reject) => {
      testServer.once('error', reject);
      testServer.listen(socketPath, resolve);
    });

    const core = new KavachCore({
      workspaceRoot: '/tmp',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;

    try {
      await core.start();
      assert.fail('Expected startup to fail');
    } catch (err) {
      assert.ok(err, 'Should catch startup error');
      assert.ok(process.exitCode === null || process.exitCode === undefined, 'Process should not be in an invalid state');
    }

    // Ensure core cleanup didn't crash
    core.stop();
    testServer.close();
    await new Promise(resolve => testServer.once('close', resolve));
    cleanup(dbPath);
    cleanup(socketPath);
  });
});
