'use strict';

// P2-1: the state directory, the evidence database and the IPC socket must not
// be adopted from a permissive mode, a symlink or another user's entry. These
// are cooperative checks: a same-UID process can still swap a path between the
// lstat/chmod and the later open/link/unlink, and that TOCTOU limit is
// documented rather than claimed away.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  ensureOwnerOnlyDir,
  ensureOwnerOnlyFile,
  ensureSocketDir,
} from '../src/core/kavach-home.js';
import { FlightRecorder } from '../src/core/flight-recorder.js';
import { IPCServer, provisionPSK, readPSK } from '../src/ipc/ipc-server.js';

const mode = (target) => fs.lstatSync(target).mode & 0o7777;

function makeRoot() {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-perms-')));
}

function cleanup(root) {
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {}
}

describe('P2-1 — owner-only state, database and socket paths', () => {
  it('creates a missing state directory 0700 and refuses a permissive custom one unless hardening is allowed', () => {
    const root = makeRoot();
    try {
      const missing = path.join(root, 'new-state');
      ensureOwnerOnlyDir(missing, 'test state directory');
      assert.equal(mode(missing), 0o700);

      const permissive = path.join(root, 'permissive');
      fs.mkdirSync(permissive, { mode: 0o755 });
      fs.chmodSync(permissive, 0o755);
      assert.throws(
        () => ensureOwnerOnlyDir(permissive, 'test state directory'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /owner-only \(mode 0700\)/.test(err.message),
      );
      assert.equal(mode(permissive), 0o755, 'a custom directory must not be chmodded behind the operator\'s back');

      ensureOwnerOnlyDir(permissive, 'test state directory', { harden: true });
      assert.equal(mode(permissive), 0o700);
    } finally {
      cleanup(root);
    }
  });

  it('rejects symlinked state directories and files instead of following them', () => {
    const root = makeRoot();
    try {
      const realDir = path.join(root, 'real-dir');
      fs.mkdirSync(realDir, { mode: 0o700 });
      const linkedDir = path.join(root, 'linked-dir');
      fs.symlinkSync(realDir, linkedDir);
      assert.throws(
        () => ensureOwnerOnlyDir(linkedDir, 'test state directory'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /symbolic link/.test(err.message),
      );

      const realFile = path.join(root, 'real-file');
      fs.writeFileSync(realFile, 'not state', { mode: 0o600 });
      const linkedFile = path.join(root, 'linked-file');
      fs.symlinkSync(realFile, linkedFile);
      assert.throws(
        () => ensureOwnerOnlyFile(linkedFile, 'test state file'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /symbolic link/.test(err.message),
      );
    } finally {
      cleanup(root);
    }
  });

  it('rejects a directory or file owned by another uid', () => {
    const root = makeRoot();
    const original = process.getuid;
    try {
      const dir = path.join(root, 'owned');
      fs.mkdirSync(dir, { mode: 0o700 });
      const file = path.join(root, 'owned.db');
      fs.writeFileSync(file, '', { mode: 0o600 });
      process.getuid = () => original() + 1;
      assert.throws(
        () => ensureOwnerOnlyDir(dir, 'test state directory'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /not owned by the current user/.test(err.message),
      );
      assert.throws(
        () => ensureOwnerOnlyFile(file, 'test state file'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /not owned by the current user/.test(err.message),
      );
    } finally {
      process.getuid = original;
      cleanup(root);
    }
  });

  it('the flight recorder refuses a permissive directory and a symlinked database before opening it', () => {
    const root = makeRoot();
    try {
      const permissive = path.join(root, 'permissive-db');
      fs.mkdirSync(permissive, { mode: 0o755 });
      fs.chmodSync(permissive, 0o755);
      const recorder = new FlightRecorder(path.join(permissive, 'events.db'));
      assert.throws(
        () => recorder.open(),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /owner-only/.test(err.message),
      );
      assert.equal(fs.existsSync(path.join(permissive, 'events.db')), false, 'no database may be created in a refused directory');

      const target = path.join(root, 'target.db');
      fs.writeFileSync(target, 'do not touch', { mode: 0o600 });
      const linked = path.join(root, 'events.db');
      fs.symlinkSync(target, linked);
      const symlinked = new FlightRecorder(linked);
      assert.throws(
        () => symlinked.open(),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /symbolic link/.test(err.message),
      );
      assert.equal(fs.readFileSync(target, 'utf8'), 'do not touch', 'a symlink target must not be opened or rewritten');
    } finally {
      cleanup(root);
    }
  });

  it('the flight recorder creates a 0600 database and restricts an existing permissive one', () => {
    const root = makeRoot();
    try {
      const dir = path.join(root, 'state');
      fs.mkdirSync(dir, { mode: 0o700 });
      const dbPath = path.join(dir, 'events.db');
      fs.writeFileSync(dbPath, '', { mode: 0o644 });
      fs.chmodSync(dbPath, 0o644);

      const recorder = new FlightRecorder(dbPath);
      recorder.open();
      try {
        assert.equal(mode(dbPath), 0o600);
        for (const suffix of ['-wal', '-shm']) {
          if (fs.existsSync(`${dbPath}${suffix}`)) assert.equal(mode(`${dbPath}${suffix}`), 0o600);
        }
      } finally {
        recorder.close();
      }
      assert.equal(mode(dbPath), 0o600, 'the database stays 0600 after close');
    } finally {
      cleanup(root);
    }
  });

  it('PSK provisioning/reading refuses permissive paths, hardens the file and rejects symlinks', () => {
    const root = makeRoot();
    try {
      const permissive = path.join(root, 'permissive-home');
      fs.mkdirSync(permissive, { mode: 0o755 });
      fs.chmodSync(permissive, 0o755);
      assert.throws(
        () => provisionPSK(path.join(permissive, 'ipc-psk')),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /owner-only/.test(err.message),
      );
      assert.equal(fs.existsSync(path.join(permissive, 'ipc-psk')), false);

      const dir = path.join(root, 'home');
      fs.mkdirSync(dir, { mode: 0o700 });
      const pskPath = path.join(dir, 'ipc-psk');
      const secret = provisionPSK(pskPath);
      assert.equal(mode(pskPath), 0o600);
      assert.equal(readPSK(pskPath), secret);

      fs.chmodSync(pskPath, 0o644);
      assert.equal(readPSK(pskPath), secret);
      assert.equal(mode(pskPath), 0o600, 'reading the key must not leave it group/other readable');

      const target = path.join(root, 'real-key');
      fs.writeFileSync(target, secret, { mode: 0o600 });
      const link = path.join(root, 'linked-key');
      fs.symlinkSync(target, link);
      assert.throws(
        () => readPSK(link),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /symbolic link/.test(err.message),
      );
    } finally {
      cleanup(root);
    }
  });

  it('socket directory validation accepts a safe symlink target but refuses permissive and non-directory targets', () => {
    const root = makeRoot();
    try {
      const dir = path.join(root, 'socket-dir');
      fs.mkdirSync(dir, { mode: 0o700 });
      const linked = path.join(root, 'socket-link');
      fs.symlinkSync(dir, linked);
      assert.doesNotThrow(() => ensureSocketDir(linked, 'test socket directory'));

      const permissive = path.join(root, 'open-socket-dir');
      fs.mkdirSync(permissive, { mode: 0o755 });
      fs.chmodSync(permissive, 0o755);
      assert.throws(
        () => ensureSocketDir(permissive, 'test socket directory'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /owner-only/.test(err.message),
      );

      const file = path.join(root, 'not-a-dir');
      fs.writeFileSync(file, '', { mode: 0o600 });
      assert.throws(
        () => ensureSocketDir(file, 'test socket directory'),
        (err) => err.code === 'KAVACH_STATE_PERMISSIONS' && /must be a directory/.test(err.message),
      );
    } finally {
      cleanup(root);
    }
  });

  it('IPCServer refuses to bind into a permissive socket directory and publishes no socket', async () => {
    const root = makeRoot();
    const dir = path.join(root, 'open-socket-dir');
    fs.mkdirSync(dir, { mode: 0o755 });
    fs.chmodSync(dir, 0o755);
    const socketPath = path.join(dir, 'core.sock');
    const server = new IPCServer((method) => (method === 'health' ? { status: 'ok' } : null), 'synthetic-perms-psk');
    server.socketPath = socketPath;
    try {
      server.start();
      const startupError = server.getStartupError();
      assert.ok(startupError, 'startup must record the permission failure');
      assert.equal(startupError.code, 'KAVACH_STATE_PERMISSIONS');
      assert.match(startupError.message, /owner-only/);
      assert.equal(server.isReady(), false);
      assert.equal(fs.existsSync(socketPath), false, 'nothing may be published into a refused directory');
      assert.equal(server.socketOwned, false);
      assert.equal(fs.readdirSync(dir).length, 0, 'the failed start must leave no private socket behind');
      assert.equal(mode(dir), 0o755, 'refusal must not chmod the custom directory');
    } finally {
      try { server.stop(); } catch (_) {}
      cleanup(root);
    }
  });
});
