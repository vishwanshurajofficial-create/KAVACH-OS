'use strict';

// SR-2.2 Stage 1.3: the production state directory is not movable, the IPC
// socket is not inside it, and the managed profile cannot write either.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { createResponseSigner } from '../src/ipc/core-signing.js';
import { productionKavachHome } from '../src/core/kavach-home.js';
import { pinPath, provisionHelperPin } from '../src/native/helper-integrity.js';
import { buildProfile, isAvailable, unstableAncestors } from '../src/native/kavach-sandbox.js';

const REPO = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

function tempRoot(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `kavach-stage13-${label}-`));
}

function cleanEnv(home) {
  const env = { ...process.env, HOME: home };
  for (const key of [
    'KAVACH_TEST_ISOLATION', 'NODE_TEST_CONTEXT', 'KAVACH_REAL_HOME', 'KAVACH_HOME',
    'KAVACH_DB_PATH', 'KAVACH_IPC_SOCKET', 'KAVACH_RUN_DIR', 'KAVACH_UNSUPPORTED_EXTERNAL_DB',
  ]) delete env[key];
  return env;
}

function runServer(env) {
  return spawnSync(process.execPath, ['src/server.js'], {
    cwd: REPO, encoding: 'utf8', env, timeout: 30000,
  });
}

test('trust is canonical even when the database path is not', () => {
  const root = tempRoot('trust');
  try {
    const db = path.join(root, 'relocated', 'events.db');
    const previous = process.env.KAVACH_DB_PATH;
    process.env.KAVACH_DB_PATH = db;
    try {
      assert.equal(pinPath(), path.join(productionKavachHome(), 'trust.json'));
    } finally {
      if (previous === undefined) delete process.env.KAVACH_DB_PATH; else process.env.KAVACH_DB_PATH = previous;
    }
    // This test asserts canonical trust without starting a Core; inject a
    // throwaway signer so constructing it cannot create a key in real state.
    const key = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
    const core = new KavachCore({
      dbPath: db,
      psk: 'stage13-psk',
      responseSigner: createResponseSigner(key),
    });
    assert.equal(core.peerAuth.pin, path.join(productionKavachHome(), 'trust.json'));
    assert.equal(core.recorder.dbPath, db);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the production server refuses an external database unless explicitly unsupported', () => {
  const home = tempRoot('server');
  try {
    const external = path.join(home, 'external', 'events.db');
    const socket = path.join(home, 'sock', 'core.sock');
    const refused = runServer({ ...cleanEnv(home), KAVACH_DB_PATH: external, KAVACH_IPC_SOCKET: socket });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /refusing to move the production database out of the KAVACH state directory/);
    assert.match(refused.stderr, /KAVACH_UNSUPPORTED_EXTERNAL_DB=1/);
    assert.equal(fs.existsSync(path.join(home, '.kavach', 'events.db')), false);

    const unsupported = runServer({
      ...cleanEnv(home),
      KAVACH_DB_PATH: external,
      KAVACH_UNSUPPORTED_EXTERNAL_DB: '1',
      KAVACH_IPC_SOCKET: socket,
    });
    assert.equal(unsupported.status, 1);
    assert.match(unsupported.stderr, /PSK/);
    assert.doesNotMatch(unsupported.stderr, /refusing to move the production database/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('the server refuses a socket inside the state directory', () => {
  const home = tempRoot('socket-state');
  try {
    const result = runServer({
      ...cleanEnv(home),
      KAVACH_IPC_SOCKET: path.join(home, '.kavach', 'core.sock'),
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /must stay outside the KAVACH state directory/);
    assert.equal(fs.existsSync(path.join(home, '.kavach')), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('a live socket is owner-only, outside state, and removed on stop', async () => {
  const root = tempRoot('socket-live');
  try {
    const pin = path.join(root, 'trust.json');
    const db = path.join(root, 'events.db');
    const socketDir = path.join(root, 'sock');
    const socket = path.join(socketDir, 'core.sock');
    fs.mkdirSync(socketDir, { recursive: true, mode: 0o700 });
    provisionHelperPin({ pin });

    const core = new KavachCore({ dbPath: db, pin, psk: 'stage13-psk' });
    core.ipcServer.socketPath = socket;
    await core.start();
    try {
      const st = fs.statSync(socket);
      assert.equal(st.uid, process.getuid());
      assert.equal(st.mode & 0o777, 0o600);
      assert.equal(fs.statSync(socketDir).mode & 0o777, 0o700);
      assert.deepEqual(fs.readdirSync(socketDir), ['core.sock']);
      assert.equal(fs.existsSync(path.join(socketDir, 'events.db')), false);
      assert.equal(fs.existsSync(path.join(socketDir, 'trust.json')), false);
    } finally {
      core.stop();
    }
    assert.equal(fs.existsSync(socket), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('a writable ancestor is reported as instability', () => {
  const root = tempRoot('ancestor');
  try {
    const protectedRoot = path.join(root, 'protected');
    fs.mkdirSync(protectedRoot);
    const unstable = unstableAncestors(protectedRoot);
    const realRoot = fs.realpathSync(root);
    assert.ok(unstable.includes(realRoot), `expected ${realRoot} in ${JSON.stringify(unstable)}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the managed profile denies writes to trust and evidence', { skip: !isAvailable() ? 'sandbox-exec unavailable' : false }, () => {
  const child = String.raw`
    const fs = require('node:fs');
    const out = [];
    for (const p of process.argv.slice(1)) {
      try { fs.writeFileSync(p, 'tampered'); out.push('ok'); }
      catch (err) { out.push(err.code || String(err.message)); }
    }
    process.stdout.write(JSON.stringify(out));
  `;
  const root = tempRoot('write');
  try {
    const control = path.join(root, 'control');
    const state = path.join(root, 'state');
    for (const dir of [control, state]) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(dir, 'trust.json'), 'original');
      fs.writeFileSync(path.join(dir, 'events.db'), 'original');
    }
    const controlOut = spawnSync(process.execPath, ['-e', child, path.join(control, 'trust.json'), path.join(control, 'events.db')], { encoding: 'utf8' });
    assert.deepEqual(JSON.parse(controlOut.stdout), ['ok', 'ok']);

    const profile = buildProfile([state]);
    const sandboxed = spawnSync('/usr/bin/sandbox-exec', [
      '-p', profile, process.execPath, '-e', child,
      path.join(state, 'trust.json'), path.join(state, 'events.db'),
    ], { encoding: 'utf8' });
    assert.deepEqual(JSON.parse(sandboxed.stdout), ['EPERM', 'EPERM']);
    assert.equal(fs.readFileSync(path.join(state, 'trust.json'), 'utf8'), 'original');
    assert.equal(fs.readFileSync(path.join(state, 'events.db'), 'utf8'), 'original');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
