'use strict';

// The test guard that keeps a test run out of the production KAVACH home.
//
// Isolation (test/fixtures/isolate-home.mjs) is what normally keeps tests away
// from ~/.kavach. This file tests the second net: the resolution is refused
// before any mutation, and refused only where it should be.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import {
  GUARD_CODE,
  guardKavachPath,
  productionKavachHome,
  isTestProcess,
} from '../src/core/kavach-home.js';
import { admitHelper, provisionHelperPin } from '../src/native/helper-integrity.js';
import { provisionPSK } from '../src/ipc/ipc-server.js';

const REPO = path.resolve(import.meta.dirname, '..');

function tempRoot(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `kavach-guard-${label}-`));
}

test('guard: a test process is recognised as one', () => {
  assert.equal(isTestProcess(), true);
});

test('guard: the production KAVACH home is refused', () => {
  assert.throws(
    () => guardKavachPath(path.join(productionKavachHome(), 'run'), 'helper run directory'),
    (err) => err.code === GUARD_CODE,
  );
});

test('guard: an isolated root is allowed', () => {
  const root = tempRoot('allowed');
  try {
    assert.equal(guardKavachPath(path.join(root, 'run'), 'helper run directory'), path.join(root, 'run'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('guard: a substituted HOME is not production', () => {
  const standIn = tempRoot('standin');
  const savedHome = process.env.HOME;
  try {
    // A test is allowed to give its children a throwaway HOME and exercise the
    // product default there (test/production.test.js does exactly this). The
    // guard compares against the home this run started in, not the current one.
    process.env.HOME = standIn;
    assert.equal(productionKavachHome(), path.join(process.env.KAVACH_REAL_HOME, '.kavach'));
    assert.equal(
      guardKavachPath(path.join(standIn, '.kavach', 'ipc-psk'), 'IPC shared key'),
      path.join(standIn, '.kavach', 'ipc-psk'),
    );
  } finally {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    fs.rmSync(standIn, { recursive: true, force: true });
  }
});

test('guard: a normal product process is not a test process', () => {
  const home = tempRoot('product');
  try {
    const script = `
      import { guardKavachPath, isTestProcess, productionKavachHome } from ${JSON.stringify(path.join(REPO, 'src/core/kavach-home.js'))};
      const target = productionKavachHome();
      let threw = false;
      try { guardKavachPath(target, 'probe'); } catch (_) { threw = true; }
      process.stdout.write(JSON.stringify({ test: isTestProcess(), threw, target }));
    `;
    const env = { ...process.env, HOME: home };
    delete env.NODE_TEST_CONTEXT;
    delete env.KAVACH_TEST_ISOLATION;
    delete env.KAVACH_REAL_HOME;
    const out = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', env });
    assert.equal(out.status, 0, out.stderr);
    const result = JSON.parse(out.stdout);
    assert.equal(result.test, false);
    assert.equal(result.threw, false);
    assert.equal(result.target, path.join(home, '.kavach'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('guard: the helper run directory is refused before anything is created', () => {
  const fakeHome = tempRoot('helper');
  const saved = process.env.KAVACH_REAL_HOME;
  // The pin now has to exist before admission can reach the run-directory step
  // (verification never creates trust state), so it is provisioned in a scratch
  // directory. The guard this test is about still points into the fake home.
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-guard-pin-'));
  const scratchPin = path.join(scratch, 'helper-pin.json');
  provisionHelperPin({ pin: scratchPin });
  try {
    process.env.KAVACH_REAL_HOME = fakeHome;
    const runDir = path.join(fakeHome, '.kavach', 'run');
    assert.throws(
      () => admitHelper({ pin: scratchPin, run: runDir }),
      (err) => err.code === GUARD_CODE,
    );
    assert.equal(fs.existsSync(runDir), false, 'the run directory must not be created');
  } finally {
    if (saved === undefined) delete process.env.KAVACH_REAL_HOME;
    else process.env.KAVACH_REAL_HOME = saved;
    fs.rmSync(fakeHome, { recursive: true, force: true });
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

test('guard: writing a shared key into the production home is refused before the write', () => {
  const fakeHome = tempRoot('psk');
  const saved = process.env.KAVACH_REAL_HOME;
  try {
    process.env.KAVACH_REAL_HOME = fakeHome;
    const pskPath = path.join(fakeHome, '.kavach', 'ipc-psk');
    assert.throws(() => provisionPSK(pskPath), (err) => err.code === GUARD_CODE);
    assert.equal(fs.existsSync(pskPath), false, 'no key file may be written');
  } finally {
    if (saved === undefined) delete process.env.KAVACH_REAL_HOME;
    else process.env.KAVACH_REAL_HOME = saved;
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});
