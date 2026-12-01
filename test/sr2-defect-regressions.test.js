'use strict';

// SR-2 Phase B: one test per reported defect, asserting the corrected behaviour
// and recording what the original behaviour was.
//
//   F3  policy glob: `secret-*` was a regex quantifier (deny rules under-matched)
//   F4  launch binary: any executable path was accepted
//   F5  hook output: an unwritable stdout exited 1 (non-blocking) instead of 2
//   F6  attach guard: `--server=<url>` slipped past the equals-less check
//   F7  checkpoint: label/id were interpolated into a shell

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const { matchesGlob } = await import('../src/core/policy-engine.js');
const { assertLaunchableArgs, assertAgentBinaryIntegrity, buildLaunchCommand } = await import('../src/native/kavach-launch.js');
const { BLOCKING_EXIT, writeOrBlock } = await import('../src/native/hook-verdict.js');

describe('SR-2 F3: a glob wildcard is a wildcard, not a regex quantifier', () => {
  // Original behaviour (proven before the fix):
  //   matchesGlob('/root/secret-*.txt', '/root/secret-a.txt') === false
  //   matchesGlob('/root/*.env',       '/root/prod.env')      === false
  // i.e. a deny rule named the files it was written to deny and missed them.
  test('a mid-segment star matches what it names and nothing else', () => {
    assert.equal(matchesGlob('/root/secret-*.txt', '/root/secret-a.txt'), true, 'a deny rule must cover the file it names');
    assert.equal(matchesGlob('/root/secret-*.txt', '/root/secret.txt'), false, 'and must not cover a different file');
    assert.equal(matchesGlob('/root/*.env', '/root/prod.env'), true);
    assert.equal(matchesGlob('/root/*.env', '/root/.env'), true);
    assert.equal(matchesGlob('/workspace/src/*.ts', '/workspace/src/app.ts'), true);
  });

  test('a star does not cross a path separator', () => {
    assert.equal(matchesGlob('/root/*.env', '/root/a/b.env'), false);
    assert.equal(matchesGlob('/root/*', '/root/a/b'), false);
  });

  test('`**` still spans segments and the existing patterns are unchanged', () => {
    assert.equal(matchesGlob('/root/**', '/root/a/b.txt'), true);
    assert.equal(matchesGlob('/root/**', '/root'), false, 'unchanged: ** requires a child');
    assert.equal(matchesGlob('/workspace/src/secrets/**', '/workspace/src/secrets/x/y'), true);
    assert.equal(matchesGlob('npm', 'npm'), true, 'a bare command pattern is an exact match');
    assert.equal(matchesGlob('/root/file?-1.txt', '/root/fileA-1.txt'), true, '? is one character, not a quantifier');
  });

  test('a policy deny rule now actually denies', async () => {
    const { PolicyEngine } = await import('../src/core/policy-engine.js');
    const engine = new PolicyEngine({ workspaceRoot: '/workspace' });
    engine.addPolicy({
      capabilities: ['fs.read'],
      allow: [{ pattern: '/workspace/**' }],
      deny: [{ pattern: '/workspace/*.env' }],
    });
    const denied = engine.evaluate({ capability: 'fs.read', resource: { type: 'path', value: '/workspace/prod.env' } });
    assert.equal(denied.decision, 'DENY', 'the deny rule must win for the file it names');
    const allowed = engine.evaluate({ capability: 'fs.read', resource: { type: 'path', value: '/workspace/app.ts' } });
    assert.equal(allowed.decision, 'ALLOW');
  });
});

describe('SR-2 F4: a launch binary must be one nobody else could have written', () => {
  // Original behaviour: resolveKiloPath() accepted any X_OK path, so a launch
  // credential could name a file in a shared directory.
  test('a world-writable binary is refused', () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-bin-')));
    try {
      const evil = path.join(dir, 'kilo');
      fs.copyFileSync('/bin/echo', evil);
      fs.chmodSync(evil, 0o777);
      assert.throws(() => assertAgentBinaryIntegrity(evil), /group\/world writable/);
      assert.throws(() => buildLaunchCommand({ kiloPath: evil, args: [], protectedRoots: [dir] }), /group\/world writable/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a non-executable file is refused, and an ordinary executable is accepted', () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-bin-')));
    try {
      const notExec = path.join(dir, 'kilo');
      fs.copyFileSync('/bin/echo', notExec);
      fs.chmodSync(notExec, 0o644);
      assert.throws(() => assertAgentBinaryIntegrity(notExec), /not executable/);

      fs.chmodSync(notExec, 0o755);
      assert.equal(assertAgentBinaryIntegrity(notExec), notExec, 'a normal build is still launchable');
      assert.equal(assertAgentBinaryIntegrity('/bin/echo'), '/bin/echo');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a binary owned by another account is refused, root-owned is trusted', () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-bin-')));
    try {
      const mine = path.join(dir, 'kilo');
      fs.copyFileSync('/bin/echo', mine);
      fs.chmodSync(mine, 0o755);
      // Same file, viewed as if the Core ran as a different uid.
      assert.throws(() => assertAgentBinaryIntegrity(mine, { uid: process.getuid() + 1 }), /owned by uid/);
      // A root-owned system binary is what a normal install looks like.
      assert.equal(assertAgentBinaryIntegrity('/bin/echo', { uid: process.getuid() }), '/bin/echo');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2 F5: an unwritable answer blocks the tool', () => {
  // Original behaviour: exit(1). Claude Code blocks only on 2, so the tool ran
  // on an unanswered question. /dev/full does not exist on this platform, so the
  // decision itself is asserted rather than a synthetic EBADF.
  test('the blocking exit code is 2', () => {
    assert.equal(BLOCKING_EXIT, 2);
  });

  test('a write failure returns the blocking exit code instead of a generic one', () => {
    const result = writeOrBlock({ a: 1 }, () => { throw new Error('EBADF'); });
    assert.deepEqual(result, { written: false, blockingExit: 2 });
  });

  test('a successful write returns written, and the payload is the verdict', () => {
    const written = [];
    const result = writeOrBlock({ hookSpecificOutput: { permissionDecision: 'deny' } }, (t) => written.push(t));
    assert.deepEqual(result, { written: true });
    assert.match(written[0], /"permissionDecision":"deny"/);
  });

  test('end to end: no Core still produces a deny on stdout', () => {
    const result = spawnSync(process.execPath, [path.join(REPO_ROOT, 'src/native/kavach-claude-hook.js')], {
      input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 't1' }),
      encoding: 'utf8',
      env: { ...process.env, KAVACH_IPC_SOCKET: '/nonexistent/kavach-core.sock', KAVACH_HOOK_TIMEOUT_MS: '500' },
      timeout: 60000,
    });
    assert.equal(result.status, 0, 'a normal denial is a successful hook run');
    const decision = JSON.parse(result.stdout);
    assert.equal(decision.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(decision.hookSpecificOutput.permissionDecisionReason, /Core unavailable/);
  });
});

describe('SR-2 F6: the attach guard sees `--flag=value`', () => {
  // Original behaviour: only whole argv tokens were matched, so
  // `kilo --server=https://foreign` passed the guard that exists to refuse it.
  test('equals forms are refused', () => {
    for (const arg of ['--server=http://x', '--attach=abc', '--url=http://x', '--server-url=http://x']) {
      assert.throws(() => assertLaunchableArgs([arg]), /refusing to launch/, arg);
    }
  });

  test('separated and bare forms are still refused', () => {
    for (const arg of ['--server', '--attach', 'attach', '--url', '--server-url']) {
      assert.throws(() => assertLaunchableArgs([arg]), /refusing to launch/, arg);
    }
  });

  test('ordinary runtime flags are untouched', () => {
    const args = ['run', '--model', 'x', '--workspace=/tmp/w', '--no-attach-mode'];
    assert.deepEqual(assertLaunchableArgs(args), args);
  });
});

describe('SR-2 F7: a checkpoint label is data, not shell syntax', () => {
  // Original behaviour: execSync(`git tag "${tagName}" ...`) — a label
  // containing `"` or `$(...)` ran as a command in the Core's own shell.
  const SENTINEL = path.join(os.tmpdir(), `kavach-sr2-pwned-${process.pid}`);

  test('the checkpoint engine contains no shell invocation at all', () => {
    const source = fs.readFileSync(path.join(REPO_ROOT, 'src/core/checkpoint-engine.js'), 'utf8');
    assert.equal(/execSync\s*\(/.test(source), false, 'no execSync anywhere in the checkpoint engine');
    assert.equal(/child_process/.test(source) && /exec\s*\(\s*`/.test(source), false);
  });

  test('a metacharacter label neither executes nor corrupts the checkpoint', async () => {
    try { fs.unlinkSync(SENTINEL); } catch (_) { /* fresh */ }
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-cp-')));
    const workspace = path.join(dir, 'ws');
    fs.mkdirSync(workspace);
    fs.writeFileSync(path.join(workspace, 'app.js'), 'console.log(1);\n');

    // Ref-legal, shell-dangerous: if this reached a shell it would `touch` the
    // sentinel with the redirect rather than as an argument.
    const label = `a$(touch>${SENTINEL})`;

    const { CheckpointEngine } = await import('../src/core/checkpoint-engine.js');
    const engine = new CheckpointEngine({ checkpointRoot: path.join(dir, 'checkpoints'), projectId: 'p' });
    try {
      let created = null;
      let refusedByGit = null;
      try {
        created = engine.createCheckpoint({ label, workspacePath: workspace });
      } catch (err) {
        // The literal label may be rejected by git's own ref rules. That is a
        // refusal, not execution, and the assertion below is the one that counts.
        refusedByGit = err.message;
      }
      assert.equal(fs.existsSync(SENTINEL), false, 'the label must never reach a shell');
      if (created) {
        assert.equal(created.label, label, 'the label is stored verbatim');
        assert.match(created.commitHash, /^[0-9a-f]{40}$/);
      } else {
        assert.match(refusedByGit, /git|ref|tag/i, 'a refusal must come from git, not from a shell');
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
