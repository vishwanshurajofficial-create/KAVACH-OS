'use strict';

// Launcher safety properties. These must hold before any agent starts, so they
// are cheap: no session, no model, no Core.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  buildLaunchCommand,
  resolveKiloPath,
  runKilo,
  assertLaunchableArgs,
  assertProtectedRoots,
  describeLaunchExit,
  EXIT_NOT_ENFORCED,
} from '../src/native/kavach-launch.js';
import { buildProfile } from '../src/native/kavach-sandbox.js';

function tmpRoot(marker = 'launch') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `kavach-${marker}-`)));
}

describe('managed launcher', () => {
  it('refuses to attach to a Kilo process it did not sandbox', () => {
    for (const args of [['attach', 'http://localhost:4096'], ['--server', 'x'], ['--url', 'y']]) {
      assert.throws(() => assertLaunchableArgs(args), /refusing to launch/);
    }
    // A normal run is untouched.
    assert.doesNotThrow(() => assertLaunchableArgs(['run', '--model', 'm', 'hi']));
  });

  it('requires an existing protected directory', () => {
    assert.throws(() => assertProtectedRoots([]), /at least one/);
    assert.throws(() => assertProtectedRoots([path.join(os.tmpdir(), 'does-not-exist-kavach')]), /ENOENT/);

    const root = tmpRoot();
    const file = path.join(root, 'a.txt');
    fs.writeFileSync(file, 'x');
    try {
      assert.throws(() => assertProtectedRoots([file]), /not a directory/);
      assert.deepEqual(assertProtectedRoots([root]), [root]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('quotes protected paths so spaces and quotes cannot break the policy', () => {
    const root = tmpRoot('launch space');
    try {
      const plan = buildLaunchCommand({ protectedRoots: [root], args: ['--version'] });
      assert.equal(plan.roots[0], root);
      // The canary must reference the quoted path, and the real path must be in
      // the profile (Seatbelt matches resolved paths, not /tmp symlinks).
      assert.ok(plan.args[4].includes(`'${root}'`), 'canary should shell-quote the root');
      assert.ok(plan.profile.includes(root), 'profile should name the resolved root');
      assert.ok(plan.args.includes(root) === false, 'the root is not passed as a bare argv entry');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }

    // A single quote is survivable: the shell layer escapes it and SBPL tolerates
    // it inside the quoted literal. A double quote or backslash is not, because
    // it would close the SBPL string, so those are refused outright.
    const singleQuote = path.join(os.tmpdir(), `kavach-q1-${process.pid}`, "it's");
    const doubleQuote = path.join(os.tmpdir(), `kavach-q2-${process.pid}`, 'it"is');
    fs.mkdirSync(singleQuote, { recursive: true });
    fs.mkdirSync(doubleQuote, { recursive: true });
    try {
      assert.doesNotThrow(() => buildProfile([singleQuote]));
      // The canary names the resolved path, not the /var -> /private/var spelling.
      const realSingle = fs.realpathSync(singleQuote);
      const quoted = `'${realSingle.replace(/'/g, "'\\''")}'`;
      assert.ok(
        buildLaunchCommand({ protectedRoots: [singleQuote] }).args[4].includes(quoted),
        'canary should use the shell-escaped form of the path'
      );
      assert.throws(() => buildProfile([doubleQuote]), /unsupported character/);
    } finally {
      fs.rmSync(path.dirname(singleQuote), { recursive: true, force: true });
      fs.rmSync(path.dirname(doubleQuote), { recursive: true, force: true });
    }
  });

  it('rejects a Kilo path that is not executable', () => {
    assert.throws(() => resolveKiloPath('/nope/kilo'), /not found/);
  });

  it('fails closed when the sandbox does not enforce the profile', async () => {
    const root = tmpRoot('launch-fake');
    const fakeSandbox = path.join(root, 'fake-sandbox');
    // Stands in for sandbox-exec that accepts the profile and drops it.
    fs.writeFileSync(fakeSandbox, '#!/bin/sh\nshift 2\nexec "$@"\n', { mode: 0o755 });

    try {
      const result = await runKilo({
        args: ['--version'],
        protectedRoots: [root],
        sandboxExec: fakeSandbox,
      });

      assert.equal(result.code, EXIT_NOT_ENFORCED);
      assert.match(result.failure, /sandbox not enforced/);
      assert.equal(describeLaunchExit(result.code) !== null, true);
      // The agent never ran: no version banner.
      assert.equal(result.stdout.trim(), '');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('fails closed when sandbox-exec is missing', async () => {
    const root = tmpRoot('launch-missing');
    try {
      await assert.rejects(
        runKilo({ args: ['--version'], protectedRoots: [root], sandboxExec: path.join(root, 'absent') }),
        (err) => err.code === 'ENOENT'
      );
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('runs the real agent only when the profile holds', async () => {
    const root = tmpRoot('launch-real');
    try {
      const result = await runKilo({ args: ['--version'], protectedRoots: [root] });
      assert.equal(result.code, 0);
      assert.match(result.stdout.trim(), /^\d+\.\d+\.\d+$/);
      assert.equal(result.failure, null);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
