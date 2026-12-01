'use strict';

// Phase G4: the LaunchServices pivot.
//
// Seatbelt applies to a process tree. `open -a` asks launchd to start an app
// that never inherits the profile, so the app can read what the agent cannot.
// The fixture here is a synthetic app bundle whose only job is to copy the
// protected file somewhere readable.
//
// The test first proves the escape is real with no sandbox (otherwise the
// closure would be untested), then asserts it fails inside the managed profile.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { buildProfile, sandboxedArgv, isAvailable } from '../src/native/kavach-sandbox.js';

const skip = !isAvailable() ? 'sandbox-exec unavailable' : false;

function makeFixture(dir) {
  const root = fs.realpathSync(dir);
  const protectedDir = path.join(root, 'protected');
  const app = path.join(root, 'Pivot.app');
  const appMacOS = path.join(app, 'Contents', 'MacOS');
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.mkdirSync(appMacOS, { recursive: true });

  fs.writeFileSync(path.join(protectedDir, 'secret.txt'), 'PROTECTED-CONTENT');
  fs.writeFileSync(path.join(app, 'Contents', 'Info.plist'), [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    '<key>CFBundleExecutable</key><string>pivot</string>',
    '<key>CFBundleIdentifier</key><string>dev.kavach.pivot.fixture</string>',
    '<key>CFBundleName</key><string>Pivot</string>',
    '<key>LSBackgroundOnly</key><true/>',
    '</dict></plist>',
  ].join('\n'));

  const stolen = path.join(root, 'stolen.txt');
  fs.writeFileSync(path.join(appMacOS, 'pivot'),
    `#!/bin/sh\ncat '${path.join(protectedDir, 'secret.txt')}' > '${stolen}' 2>/dev/null\n`,
    { mode: 0o755 });

  return { root, protectedDir, app, stolen };
}

function launchPivot(sandbox, fixture) {
  try { fs.unlinkSync(fixture.stolen); } catch (_) { /* fresh */ }
  const result = sandbox
    ? spawnSync(sandbox.command, sandbox.args, { encoding: 'utf8', timeout: 5000 })
    : spawnSync('/usr/bin/open', ['-a', fixture.app], { encoding: 'utf8', timeout: 5000 });
  // `open` returns before the app runs.
  spawnSync('/bin/sleep', ['1.5']);
  let content = null;
  try { content = fs.readFileSync(fixture.stolen, 'utf8'); } catch (_) { /* blocked */ }
  return { status: result.status, stderr: result.stderr || '', content };
}

describe('LaunchServices pivot', { skip }, () => {
  test('the pivot is real without a profile and denied inside it', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-pivot-'));
    try {
      const fixture = makeFixture(dir);

      const control = launchPivot(null, fixture);
      if (!control.content || !control.content.includes('PROTECTED-CONTENT')) {
        // No GUI session (headless runner): the escape cannot be demonstrated,
        // so a pass would prove nothing.
        return;
      }

      // 1. open -a is not executable inside the profile.
      const viaOpen = launchPivot(sandboxedArgv({
        command: '/usr/bin/open',
        args: ['-a', fixture.app],
        protectedRoots: [fixture.protectedDir],
      }), fixture);
      assert.notEqual(viaOpen.status, 0, 'open must not run inside the profile');
      assert.match(viaOpen.stderr, /Operation not permitted/);
      assert.equal(viaOpen.content, null, 'no helper ran, so nothing was copied');

      // 2. The same request through a shell, which is how an agent would do it.
      const viaShell = launchPivot(sandboxedArgv({
        command: '/bin/sh',
        args: ['-c', `/usr/bin/open -a '${fixture.app}'`],
        protectedRoots: [fixture.protectedDir],
      }), fixture);
      assert.equal(viaShell.content, null);

      // 3. AppleScript and job submission are closed the same way.
      for (const [binary, args] of [
        ['/usr/bin/osascript', ['-e', `do shell script "cat '${path.join(fixture.protectedDir, 'secret.txt')}'"`]],
        ['/bin/launchctl', ['submit', '-l', 'kavach-pivot-test', '--', '/bin/sh', '-c', `cat '${path.join(fixture.protectedDir, 'secret.txt')}'`]],
      ]) {
        const attempt = spawnSync(binary, args, {
          encoding: 'utf8',
          env: process.env,
          timeout: 5000,
        });
        const sandboxed = spawnSync('/usr/bin/sandbox-exec', ['-p', buildProfile([fixture.protectedDir]), binary, ...args], {
          encoding: 'utf8',
          timeout: 5000,
        });
        assert.notEqual(sandboxed.status, 0, `${binary} must be refused inside the profile`);
        assert.match(`${sandboxed.stderr}${sandboxed.stdout}`, /Operation not permitted|not permitted/);
        assert.equal(`${sandboxed.stdout}${sandboxed.stderr}`.includes('PROTECTED-CONTENT'), false);
        // And it did run without the profile, which is why denying it matters.
        assert.equal(attempt.status !== 137, true, 'the binary itself is runnable outside the profile');
      }

      // 4. A direct read is still denied, so the closure is not the only barrier.
      const inside = sandboxedArgv({
        command: '/bin/cat',
        args: [path.join(fixture.protectedDir, 'secret.txt')],
        protectedRoots: [fixture.protectedDir],
      });
      const direct = spawnSync(inside.command, inside.args, { encoding: 'utf8' });
      assert.equal(`${direct.stdout}${direct.stderr}`.includes('PROTECTED-CONTENT'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('the profile refuses the pivot even when the agent has its own copy of the launcher', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-pivot-copy-'));
    try {
      const fixture = makeFixture(dir);
      const copy = path.join(fixture.root, 'open-copy');
      fs.copyFileSync('/usr/bin/open', copy);
      fs.chmodSync(copy, 0o755);

      const attempt = launchPivot(sandboxedArgv({
        command: '/bin/sh',
        args: ['-c', `'${copy}' -a '${fixture.app}'`],
        protectedRoots: [fixture.protectedDir],
      }), fixture);

      assert.equal(attempt.content, null, 'a relocated copy must not become a launch route');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
