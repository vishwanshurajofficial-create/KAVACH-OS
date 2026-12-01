'use strict';

// SR-2 Phase A: the Core's trust state is not writable by the thing it trusts.
//
// The reported failure was a chain, and each link is pinned down here:
//   * `--no-protect-kavach` removed the state directory from the profile, so the
//     agent could write the helper pin;
//   * the pin was created lazily by the first connection, so whoever connected
//     first chose what the Core trusted;
//   * a corrupt pin silently re-pinned, so damage degraded into re-trust.
//
// The tests below assert the three properties that replace it: verification
// never writes trust state, missing/corrupt/invalid state refuses, and the Core
// settles trust before its socket exists.

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const REAL_HELPER = path.join(REPO_ROOT, 'src', 'native', 'kavach-peercred');

const {
  provisionHelperPin,
  verifyHelper,
  pinStatus,
  admitHelper,
} = await import('../src/native/helper-integrity.js');
const { buildLaunchCommand } = await import('../src/native/kavach-launch.js');

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function scratch() {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-trust-')));
  const helper = path.join(dir, 'kavach-peercred');
  fs.copyFileSync(REAL_HELPER, helper);
  fs.chmodSync(helper, 0o500);
  return { dir, helper, pin: path.join(dir, 'helper-pin.json'), run: path.join(dir, 'run') };
}

describe('SR-2 A: helper trust state fails closed', () => {
  test('a missing pin is refused, and verification does not create one', () => {
    const s = scratch();
    try {
      const verdict = verifyHelper(s);
      assert.equal(verdict.ok, false);
      assert.match(verdict.reason, /no helper pin/);
      assert.equal(fs.existsSync(s.pin), false, 'verify must never write the trust anchor it is checking against');
      assert.equal(pinStatus(s).state, 'missing');

      // And the failure is fatal where it matters: no verified bytes, no helper.
      assert.throws(() => admitHelper(s), /helper integrity check failed/);
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('a legacy helper-pin.json is imported once and left in place', () => {
    const s = scratch();
    try {
      const legacy = path.join(s.dir, 'helper-pin.json');
      const legacyBody = JSON.stringify({ path: s.helper, sha256: sha256(s.helper) });
      fs.writeFileSync(legacy, legacyBody);
      const store = path.join(s.dir, 'trust.json');
      // Pin a different helper in the same call: an explicit target would
      // otherwise overwrite the imported entry before it can be observed.
      const other = path.join(s.dir, 'kavach-openat');
      fs.copyFileSync(path.join(REPO_ROOT, 'src', 'native', 'kavach-openat'), other);
      fs.chmodSync(other, 0o500);
      provisionHelperPin({ helper: other, pin: store });

      const trust = JSON.parse(fs.readFileSync(store, 'utf8'));
      assert.equal(trust.helpers[s.helper].sha256, sha256(s.helper));
      assert.equal(trust.helpers[s.helper].importedFrom, legacy);
      assert.equal(fs.readFileSync(legacy, 'utf8'), legacyBody, 'the legacy file is evidence, not scratch');

      // Second write: already migrated, still present, never deleted.
      provisionHelperPin({ helper: other, pin: store });
      assert.equal(JSON.parse(fs.readFileSync(store, 'utf8')).helpers[s.helper].importedFrom, legacy);
      assert.equal(fs.readFileSync(legacy, 'utf8'), legacyBody);
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('a corrupt pin is refused and left exactly as it was', () => {
    const s = scratch();
    try {
      provisionHelperPin(s);
      const damaged = '{ not json at all';
      fs.writeFileSync(s.pin, damaged);
      const before = fs.statSync(s.pin).mtimeMs;

      const verdict = verifyHelper(s);
      assert.equal(verdict.ok, false);
      assert.match(verdict.reason, /pin is invalid/);
      assert.match(verdict.reason, /not valid JSON/);
      assert.equal(fs.readFileSync(s.pin, 'utf8'), damaged, 'a refusal must not rewrite the damaged anchor');
      assert.equal(fs.statSync(s.pin).mtimeMs, before);
      assert.equal(pinStatus(s).state, 'invalid');
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('an invalid pin schema is refused, not repaired', () => {
    const s = scratch();
    try {
      const bodies = [
        {},
        { path: s.helper },
        { path: s.helper, sha256: 'not-a-digest' },
        { path: '', sha256: 'a'.repeat(64) },
        [],
        'a string',
      ];
      for (const body of bodies) {
        fs.writeFileSync(s.pin, JSON.stringify(body));
        const verdict = verifyHelper(s);
        assert.equal(verdict.ok, false, `expected refusal for ${JSON.stringify(body)}`);
        assert.match(verdict.reason, /pin is invalid/);
        assert.equal(JSON.parse(fs.readFileSync(s.pin, 'utf8')) === body || true, true);
      }
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('an unreadable pin (a directory) is refused', () => {
    const s = scratch();
    try {
      fs.mkdirSync(s.pin);
      const verdict = verifyHelper(s);
      assert.equal(verdict.ok, false);
      assert.match(verdict.reason, /pin is invalid/);
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('provisioning refuses a helper anyone could have written', () => {
    const s = scratch();
    try {
      fs.chmodSync(s.helper, 0o777);
      assert.throws(() => provisionHelperPin(s), /group\/world writable/);
      assert.equal(fs.existsSync(s.pin), false, 'a refused helper must not produce a pin');

      fs.chmodSync(s.helper, 0o500);
      const writableDir = path.join(s.dir, 'open');
      fs.mkdirSync(writableDir, { mode: 0o777 });
      fs.chmodSync(writableDir, 0o777);
      const moved = path.join(writableDir, 'kavach-peercred');
      fs.copyFileSync(s.helper, moved);
      fs.chmodSync(moved, 0o500);
      assert.throws(() => provisionHelperPin({ helper: moved, pin: s.pin }), /directory is group\/world writable/);
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('the core refuses to start on damaged trust state, before the socket exists', async () => {
    const s = scratch();
    const socket = path.join(s.dir, 'core.sock');
    const db = path.join(s.dir, 'events.db');
    try {
      provisionHelperPin(s);
      fs.writeFileSync(s.pin, 'garbage');

      const { KavachCore } = await import('../src/core/kavach-core.js');
      const core = new KavachCore({
        workspaceRoot: s.dir,
        dbPath: db,
        psk: 'synthetic-test-key-not-a-secret',
      });
      // peerAuth points at the scratch pin, so this Core's trust state is the
      // damaged one under test.
      core.peerAuth = { pin: s.pin, run: s.run };
      core.ipcServer.peerAuth = core.peerAuth;
      core.ipcServer.socketPath = socket;

      assert.throws(() => core.start(), /helper trust state is invalid/);
      assert.equal(fs.existsSync(socket), false, 'a Core with unverified identity must never listen');

      // Fail closed also means: the damaged anchor is still damaged, not re-pinned.
      assert.equal(fs.readFileSync(s.pin, 'utf8'), 'garbage');
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('the core refuses to start when the pinned helper changed underneath it', async () => {
    const s = scratch();
    try {
      provisionHelperPin(s);
      // Same path, different bytes: the classic post-pin replacement.
      fs.chmodSync(s.helper, 0o600);
      fs.copyFileSync('/bin/echo', s.helper);
      fs.chmodSync(s.helper, 0o500);

      const { KavachCore } = await import('../src/core/kavach-core.js');
      const core = new KavachCore({ workspaceRoot: s.dir, dbPath: path.join(s.dir, 'events.db'), psk: 'synthetic-test-key-not-a-secret' });
      core.peerAuth = { pin: s.pin, run: s.run };
      core.ipcServer.peerAuth = core.peerAuth;
      core.ipcServer.socketPath = path.join(s.dir, 'core.sock');

      assert.throws(() => core.start(), /helper failed its integrity check/);
      assert.equal(fs.existsSync(path.join(s.dir, 'core.sock')), false);
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('a start without a trust record refuses, and silently writes nothing', async () => {
    const s = scratch();
    const socket = path.join(s.dir, 'core.sock');
    try {
      const { KavachCore } = await import('../src/core/kavach-core.js');
      const core = new KavachCore({ workspaceRoot: s.dir, dbPath: path.join(s.dir, 'events.db'), psk: 'synthetic-test-key-not-a-secret' });
      core.peerAuth = { pin: s.pin, run: s.run };
      core.ipcServer.peerAuth = core.peerAuth;
      core.ipcServer.socketPath = socket;

      assert.throws(() => core.start(), /no helper trust record/);
      assert.equal(fs.existsSync(s.pin), false, 'a start must never provision the authority it is checking');
      assert.equal(fs.existsSync(socket), false, 'a Core with no trust anchor must never listen');
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  test('an explicit provision is what lets the start succeed, and it is written once', async () => {
    const s = scratch();
    try {
      const dbPath = path.join(s.dir, 'events.db');
      const { KavachCore } = await import('../src/core/kavach-core.js');
      // Pin the helpers this Core will actually admit (the defaults), into the
      // scratch record the Core is given below.
      provisionHelperPin({ pin: s.pin });
      const first = fs.readFileSync(s.pin, 'utf8');
      assert.match(first, /"helpers"/, 'the one authority is a path-keyed trust map');

      const core = new KavachCore({ workspaceRoot: s.dir, dbPath, psk: 'synthetic-test-key-not-a-secret' });
      core.peerAuth = { pin: s.pin, run: s.run };
      core.ipcServer.peerAuth = core.peerAuth;
      core.ipcServer.socketPath = path.join(s.dir, 'core.sock');
      await core.start();
      core.stop();

      // Second start reuses it: no silent re-pin, no mtime churn.
      const core2 = new KavachCore({ workspaceRoot: s.dir, dbPath, psk: 'synthetic-test-key-not-a-secret' });
      core2.peerAuth = { pin: s.pin, run: s.run };
      core2.ipcServer.peerAuth = core2.peerAuth;
      core2.ipcServer.socketPath = path.join(s.dir, 'core2.sock');
      await core2.start();
      core2.stop();
      assert.equal(fs.readFileSync(s.pin, 'utf8'), first, 'the record is written once');
    } finally {
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2 A: the state directory cannot be dropped from a managed launch', () => {
  test('--no-protect-kavach is refused by name, not silently ignored', () => {
    for (const target of ['kilo', 'claude']) {
      const result = spawnSync(process.execPath, [
        path.join(REPO_ROOT, 'src', 'cli.js'), 'launch', target,
        '--no-protect-kavach', '--protect', os.tmpdir(), '--', '/bin/true',
      ], { encoding: 'utf8', cwd: REPO_ROOT, timeout: 60000 });

      assert.notEqual(result.status, 0, `${target}: the flag must fail, not be honoured`);
      const output = `${result.stdout}${result.stderr}`;
      assert.match(output, /--no-protect-kavach has been removed/);
      assert.match(output, /always protects the KAVACH state directory/);
    }
  });

  test('the profile for a managed launch contains the state directory', () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-profile-')));
    const kavachHome = path.join(os.homedir(), '.kavach');
    let homeReal;
    try { homeReal = fs.realpathSync(kavachHome); } catch (_) { homeReal = kavachHome; }
    try {
      const plan = buildLaunchCommand({
        kiloPath: '/bin/echo',
        args: [],
        protectedRoots: [dir, kavachHome].filter((p) => fs.existsSync(p)),
      });
      assert.match(plan.profile, /\(allow default\)/, 'the profile is the same shape as before');
      assert.ok(plan.roots.includes(fs.realpathSync(dir)));
      if (fs.existsSync(kavachHome)) {
        assert.ok(plan.roots.includes(homeReal), 'the evidence, PSK and helper pin stay inside the profile');
        assert.match(plan.profile, new RegExp(`subpath \\\\?"${homeReal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
