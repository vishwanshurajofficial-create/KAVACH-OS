'use strict';

// Phase G2: the helper the Core trusts to identify peers must itself be
// trustworthy.
//
// Each case builds its own helper copy, pin file and run directory, so nothing
// here reads or writes the real ~/.kavach.

import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

import {
  admitHelper,
  verifyHelper,
  provisionHelperPin,
  inspectHelper,
} from '../src/native/helper-integrity.js';
import { peerIdentity, helperStatus } from '../src/ipc/peer-identity.js';
import { sandboxedArgv, isAvailable as sandboxAvailable } from '../src/native/kavach-sandbox.js';

const REAL_HELPER = fileURLToPath(new URL('../src/native/kavach-peercred', import.meta.url));

function sha(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

describe('helper integrity', () => {
  let dir;
  let helper;
  let pin;
  let run;

  beforeEach(() => {
    dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-helper-')));
    helper = path.join(dir, 'kavach-peercred');
    pin = path.join(dir, 'helper-pin.json');
    run = path.join(dir, 'run');
    fs.copyFileSync(REAL_HELPER, helper);
    fs.chmodSync(helper, 0o500);
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test('a valid helper is admitted and its verified bytes are what run', () => {
    // Verification never creates trust state: the pin is provisioned first, by
    // whoever owns this Core, exactly as `kavach provision-helper-pin` does.
    provisionHelperPin({ helper, pin });
    const verdict = verifyHelper({ helper, pin, run });
    assert.equal(verdict.ok, true, verdict.reason);
    assert.equal(verdict.pinned, true, 'trust comes from the pin, never from inspecting whatever is on disk');
    assert.equal(verdict.sha256, sha(helper));

    const admitted = admitHelper({ helper, pin, run });
    assert.equal(admitted.ok, true);
    assert.notEqual(admitted.execPath, admitted.canonicalPath, 'the source path is not what gets executed');
    assert.equal(sha(admitted.execPath), admitted.sha256, 'the copy is the pinned bytes');
    assert.equal(fs.statSync(admitted.execPath).mode & 0o777, 0o500);

    // And it really runs: it identifies the peer of a live socket.
    const socket = `/tmp/kavach-helper-${process.pid}.sock`;
    try { fs.unlinkSync(socket); } catch (_) { /* fresh */ }
    const server = net.createServer(() => { /* accepted below */ });
    return new Promise((resolve, reject) => {
      server.once('connection', (conn) => {
        try {
          const identity = peerIdentity(conn._handle.fd, { helper, pin, run });
          assert.equal(identity.pid, process.pid);
          assert.ok(identity.start > 0);
          conn.destroy();
          server.close();
          resolve();
        } catch (err) {
          server.close();
          reject(err);
        }
      });
      server.listen(socket, () => {
        const client = net.createConnection(socket);
        client.on('error', reject);
        client.on('connect', () => client.end());
      });
    }).finally(() => { try { fs.unlinkSync(socket); } catch (_) { /* gone */ } });
  });

  test('a missing helper fails closed', () => {
    fs.unlinkSync(helper);
    const verdict = verifyHelper({ helper, pin, run });
    assert.equal(verdict.ok, false);
    assert.match(verdict.reason, /helper unavailable/);
    assert.throws(() => admitHelper({ helper, pin, run }), /helper integrity check failed/);
  });

  test('a helper modified after pinning is refused', () => {
    provisionHelperPin({ helper, pin });
    const original = fs.readFileSync(helper);
    const tampered = Buffer.concat([original, Buffer.from('\0')]);
    fs.chmodSync(helper, 0o600);
    fs.writeFileSync(helper, tampered);
    fs.chmodSync(helper, 0o500);

    const verdict = verifyHelper({ helper, pin, run });
    assert.equal(verdict.ok, false);
    assert.match(verdict.reason, /digest does not match the pinned digest/);

    // The Core-side effect: no managed connection can be authenticated while
    // the helper cannot be trusted.
    assert.equal(helperStatus({ helper, pin, run }).ok, false);
    assert.throws(() => peerIdentity(0, { helper, pin, run }), /integrity check failed/);
  });

  test('a helper anyone can modify is refused even when the digest matches', () => {
    provisionHelperPin({ helper, pin });
    fs.chmodSync(helper, 0o777);
    const verdict = verifyHelper({ helper, pin, run });
    assert.equal(verdict.ok, false);
    assert.match(verdict.reason, /group\/world writable/);
  });

  test('a pinned path that now resolves elsewhere is refused', () => {
    provisionHelperPin({ helper, pin });
    const moved = path.join(dir, 'elsewhere', 'kavach-peercred');
    fs.mkdirSync(path.dirname(moved), { recursive: true, mode: 0o700 });
    fs.copyFileSync(helper, moved);
    fs.chmodSync(moved, 0o500);
    // Same bytes, different path: the identity is the pinned file, not the name.
    const verdict = verifyHelper({ helper: moved, pin, run });
    assert.equal(verdict.ok, false);
    assert.match(verdict.reason, /path changed since it was pinned/);
  });

  test('a helper the agent can replace inside the sandbox is not reachable that way', (t) => {
    if (!sandboxAvailable()) return t.skip('sandbox-exec unavailable');
    provisionHelperPin({ helper, pin });

    // The agent's profile denies writes under the helper's directory too.
    const overwrite = sandboxedArgv({ command: '/bin/cp', args: ['/usr/bin/true', helper], protectedRoots: [dir] });
    const overwriteResult = spawnSync(overwrite.command, overwrite.args, { encoding: 'utf8' });
    assert.notEqual(overwriteResult.status, 0, 'overwriting the helper must not succeed');
    assert.match(`${overwriteResult.stderr}`, /Operation not permitted/);

    const rename = sandboxedArgv({
      command: '/bin/mv',
      args: [helper, `${helper}.moved`],
      protectedRoots: [dir],
    });
    const renameResult = spawnSync(rename.command, rename.args, { encoding: 'utf8' });
    assert.notEqual(renameResult.status, 0, 'renaming the helper must not succeed');
    assert.match(`${renameResult.stderr}`, /Operation not permitted/);

    const unlink = sandboxedArgv({ command: '/bin/rm', args: ['-f', helper], protectedRoots: [dir] });
    const unlinkResult = spawnSync(unlink.command, unlink.args, { encoding: 'utf8' });
    assert.notEqual(unlinkResult.status, 0, 'unlinking the helper must not succeed');
    assert.equal(sha(helper), verifyHelper({ helper, pin, run }).sha256, 'the helper bytes are unchanged');
    assert.equal(fs.existsSync(`${helper}.moved`), false);
  });

  test('replacing the file concurrently never admits bytes that are not pinned', async () => {
    provisionHelperPin({ helper, pin });
    const pinned = sha(helper);
    const replacement = path.join(dir, 'replacement');
    fs.copyFileSync('/usr/bin/true', replacement);
    fs.chmodSync(replacement, 0o500);

    let stop = false;
    const swapper = (async () => {
      while (!stop) {
        try {
          fs.renameSync(replacement, helper);
          fs.copyFileSync(REAL_HELPER, replacement);
          fs.chmodSync(replacement, 0o500);
          fs.renameSync(helper, path.join(dir, 'swapped-away'));
          fs.renameSync(replacement, helper);
        } catch (_) { /* the point is to race, not to succeed */ }
        await new Promise((resolve) => setImmediate(resolve));
      }
    })();

    const outcomes = [];
    for (let i = 0; i < 40; i += 1) {
      try {
        const admitted = admitHelper({ helper, pin, run });
        outcomes.push({ ok: true, sha: sha(admitted.execPath) });
      } catch (err) {
        outcomes.push({ ok: false, error: err.message });
      }
      await new Promise((resolve) => setImmediate(resolve));
    }
    stop = true;
    await swapper;

    assert.ok(outcomes.length === 40);
    for (const outcome of outcomes) {
      // Either it refused, or it executed exactly the pinned bytes. There is no
      // third outcome where foreign bytes were admitted.
      if (outcome.ok) assert.equal(outcome.sha, pinned);
      else assert.match(outcome.error, /integrity check failed/);
    }
    assert.ok(outcomes.some((o) => o.ok), 'the race must not simply always fail');
  });

  test('the Core-side status reports a reason instead of throwing', () => {
    fs.unlinkSync(helper);
    const status = helperStatus({ helper, pin, run });
    assert.equal(status.ok, false);
    assert.ok(status.reason.length > 0);
  });

  test('inspection reports the directory mode that the decision depends on', () => {
    fs.chmodSync(dir, 0o777);
    const info = inspectHelper(helper);
    assert.equal(info.dirMode & 0o022, 0o022);
    assert.equal(verifyHelper({ helper, pin, run }).ok, false);
  });
});
