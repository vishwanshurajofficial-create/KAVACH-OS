'use strict';

// SR-2.2 Stage 2B: the staged client is readable and executable, never
// writable. These tests use a disposable HOME and real Seatbelt where the
// profile is available; no test touches the operator's ~/.kavach-stage.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { provisionHelperPin } from '../src/native/helper-integrity.js';
import { buildProfile, isAvailable } from '../src/native/kavach-sandbox.js';
import {
  CLIENT_ENTRYPOINTS,
  cleanupStageSession,
  cleanupStaleStageSessions,
  createStageSession,
  markStageActive,
  defaultStageRoot,
  resolveClientClosure,
  sealStageSession,
  stageLayout,
  verifyStageSession,
  writeStageGeneratedFile,
} from '../src/runtime/stage.js';
import {
  assertManagedClaudeArgs,
  buildStagedClaudeConfig,
} from '../src/runtime/adapters/claude-code.js';

const REPO = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const EXPECTED_CLOSURE = [
  'src/core/kavach-home.js',
  'src/ipc/core-signing.js',
  'src/ipc/ipc-server.js',
  'src/ipc/managed-channel.js',
  'src/ipc/peer-identity.js',
  // P1A-4: the bridge verifies service responses against a trust anchor, so its
  // closure carries the trust-epoch verifier and the service state it validates.
  'src/ipc/service-trust.js',
  'src/ipc/trust-epoch.js',
  'src/native/helper-integrity.js',
  'src/native/hook-verdict.js',
  'src/native/kavach-claude-hook.js',
  'src/native/kavach-mcp-serve.js',
  'src/runtime/service-principal.js',
  'src/runtime/service-state.js',
  // P1A5-1/8: the bridge arms its admission watchdog and scrubs its manual
  // environment from the launch contract module (pure functions, node builtins).
  'src/runtime/spawner.js',
];
const MCP_ENTRY = 'src/native/kavach-mcp-serve.js';

function tempHome(label) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `kavach-stage2b-${label}-`)));
  const home = path.join(root, 'home');
  fs.mkdirSync(home, { mode: 0o700 });
  return { root, home: fs.realpathSync(home) };
}

async function withHome(home, fn) {
  const previous = process.env.HOME;
  process.env.HOME = home;
  try { return await fn(); } finally {
    if (previous === undefined) delete process.env.HOME; else process.env.HOME = previous;
  }
}

function withHomeSync(home, fn) {
  const previous = process.env.HOME;
  process.env.HOME = home;
  try { return fn(); } finally {
    if (previous === undefined) delete process.env.HOME; else process.env.HOME = previous;
  }
}

function chmodTree(target, dirMode = 0o700, fileMode = 0o600) {
  const stat = fs.lstatSync(target);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    fs.chmodSync(target, dirMode);
    for (const name of fs.readdirSync(target)) chmodTree(path.join(target, name), dirMode, fileMode);
  } else {
    fs.chmodSync(target, fileMode);
  }
}

function makeStage(home) {
  return withHomeSync(home, () => createStageSession({ home }));
}

function sealStage(stage) {
  return withHomeSync(path.dirname(path.dirname(stage.dir)), () => {
    const settings = writeStageGeneratedFile(stage.dir, 'settings.json', '{"hooks":{}}');
    const mcp = writeStageGeneratedFile(stage.dir, 'mcp.json', '{"mcpServers":{}}');
    const verified = sealStageSession(stage.dir, { 'settings.json': settings, 'mcp.json': mcp });
    return { ...stage, files: verified.expectedFiles };
  });
}

function cleanup(home, stage) {
  if (stage) withHomeSync(home, () => cleanupStageSession(stage.dir, { home }));
}

test('the Claude closure is the exact static import closure of its two entrypoints', () => {
  const closure = resolveClientClosure({ repoRoot: REPO });
  assert.deepEqual(closure.files, EXPECTED_CLOSURE);
  assert.deepEqual(closure.external, []);
  assert.deepEqual([...CLIENT_ENTRYPOINTS].sort(), ['src/native/kavach-claude-hook.js', 'src/native/kavach-mcp-serve.js']);
});

test('the stage root is a real direct child of canonical HOME and is not rotated', () => {
  const { root, home } = tempHome('root');
  try {
    const first = makeStage(home);
    const second = makeStage(home);
    assert.equal(first.root, defaultStageRoot({ home }));
    assert.equal(path.dirname(first.root), home);
    const rootStat = fs.lstatSync(first.root);
    assert.equal(rootStat.isSymbolicLink(), false);
    assert.equal(rootStat.isDirectory(), true);
    assert.equal(fs.realpathSync(first.root), first.root);
    assert.equal(rootStat.mode & 0o777, 0o700);
    assert.notEqual(first.dir, second.dir);
    assert.equal(fs.lstatSync(first.root).ino, rootStat.ino);
    cleanup(home, first);
    assert.equal(fs.lstatSync(first.root).ino, rootStat.ino);
    assert.equal(fs.existsSync(second.dir), true);
    cleanup(home, second);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the stage is sealed, hash-verified, and each destination has its own inode', () => {
  const { root, home } = tempHome('seal');
  let stage = null;
  try {
    stage = makeStage(home);
    const sealed = sealStage(stage);
    stage = sealed;
    const verified = withHomeSync(home, () => verifyStageSession({ root: sealed.root, dir: sealed.dir, expectedFiles: sealed.files }));
    assert.deepEqual(verified.closure, EXPECTED_CLOSURE);
    for (const rel of EXPECTED_CLOSURE) {
      const dest = path.join(sealed.dir, ...rel.split('/'));
      const source = path.join(REPO, ...rel.split('/'));
      const destStat = fs.lstatSync(dest);
      const sourceStat = fs.lstatSync(source);
      assert.equal(destStat.isFile(), true);
      assert.equal(destStat.isSymbolicLink(), false);
      assert.equal(destStat.nlink, 1);
      assert.notEqual(`${destStat.dev}:${destStat.ino}`, `${sourceStat.dev}:${sourceStat.ino}`);
      assert.equal(destStat.mode & 0o222, 0);
    }
    assert.equal(fs.lstatSync(sealed.dir).mode & 0o777, 0o500);
  } finally {
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('missing, extra, modified, symlinked, and hard-linked staged files are rejected', () => {
  const { root, home } = tempHome('copy');
  try {
    const cases = [
      ['missing', (dir) => fs.unlinkSync(path.join(dir, EXPECTED_CLOSURE[0])), /missing/],
      ['extra', (dir) => fs.writeFileSync(path.join(dir, 'extra.js'), 'x'), /extra/],
      ['modified', (dir) => fs.writeFileSync(path.join(dir, EXPECTED_CLOSURE[0]), 'x'), /writable|does not match/],
      ['symlink', (dir) => {
        const target = path.join(dir, EXPECTED_CLOSURE[0]);
        fs.unlinkSync(target);
        fs.symlinkSync(path.join(REPO, EXPECTED_CLOSURE[0]), target);
      }, /symlink/],
      ['hardlink', (dir) => {
        const target = path.join(dir, EXPECTED_CLOSURE[0]);
        fs.unlinkSync(target);
        fs.linkSync(path.join(REPO, EXPECTED_CLOSURE[0]), target);
      }, /hard-linked/],
    ];
    for (const [label, mutate, pattern] of cases) {
      const stage = sealStage(makeStage(home));
      chmodTree(stage.dir);
      mutate(stage.dir);
      assert.throws(
        () => withHomeSync(home, () => verifyStageSession({ root: stage.root, dir: stage.dir, expectedFiles: stage.files })),
        pattern,
        label,
      );
      cleanup(home, stage);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('a source that disagrees with the manifest is refused before it is staged', () => {
  const { root, home } = tempHome('manifest');
  try {
    const repo = path.join(root, 'repo');
    fs.cpSync(path.join(REPO, 'src'), path.join(repo, 'src'), { recursive: true });
    const source = JSON.parse(fs.readFileSync(path.join(REPO, 'release-manifest.json'), 'utf8'));
    const files = source.files.filter((row) => EXPECTED_CLOSURE.includes(row.path));
    files[0] = { ...files[0], sha256: '0'.repeat(64) };
    const manifestPath = path.join(root, 'release-manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify({ ...source, files }));
    assert.throws(
      () => withHomeSync(home, () => createStageSession({ home, repoRoot: repo, manifestPath })),
      /does not match the release manifest/,
    );
    assert.deepEqual(fs.readdirSync(defaultStageRoot({ home })), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('generated files are exclusive and no-follow', () => {
  const { root, home } = tempHome('generated');
  let stage = null;
  try {
    stage = makeStage(home);
    const outside = path.join(root, 'outside');
    fs.writeFileSync(outside, 'unchanged');
    fs.symlinkSync(outside, path.join(stage.dir, 'settings.json'));
    assert.throws(() => writeStageGeneratedFile(stage.dir, 'settings.json', '{}'), /EEXIST/);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'unchanged');
    cleanup(home, stage);
    stage = sealStage(makeStage(home));
    assert.throws(() => writeStageGeneratedFile(stage.dir, 'settings.json', '{}'));
  } finally {
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('a symlinked or missing stage root fails closed', () => {
  const { root, home } = tempHome('root-fail');
  try {
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.symlinkSync(outside, path.join(home, '.kavach-stage'));
    assert.throws(() => withHomeSync(home, () => createStageSession({ home })), /real directory|symlink/);
    fs.unlinkSync(path.join(home, '.kavach-stage'));
    assert.throws(() => withHomeSync(home, () => verifyStageSession({ root: path.join(home, '.kavach-stage'), dir: path.join(home, '.kavach-stage', 'a'.repeat(32)) })), /missing/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the real Seatbelt profile permits stage reads but denies stage and state writes', { skip: !isAvailable() ? 'sandbox-exec unavailable' : false }, () => {
  const { root, home } = tempHome('seatbelt');
  let stage = null;
  try {
    stage = sealStage(makeStage(home));
    const state = path.join(home, '.kavach');
    fs.mkdirSync(state, { mode: 0o700 });
    fs.writeFileSync(path.join(state, 'trust.json'), 'secret');
    const helper = path.join(state, 'helper');
    fs.writeFileSync(helper, '#!/bin/sh\nexit 0\n', { mode: 0o700 });
    const child = String.raw`
      const fs = require('node:fs');
      const path = require('node:path');
      const [stage, stageRoot, hook, stateFile, helper] = process.argv.slice(1);
      const out = {};
      try { out.read = fs.readFileSync(hook, 'utf8').startsWith('#!'); } catch (err) { out.read = err.code || err.message; }
      try { fs.writeFileSync(path.join(stage, 'x'), 'x'); out.write = 'ok'; } catch (err) { out.write = err.code || err.message; }
      try { fs.writeFileSync(path.join(stageRoot, 'root-x'), 'x'); out.rootWrite = 'ok'; } catch (err) { out.rootWrite = err.code || err.message; }
      try { fs.chmodSync(stageRoot, 0o700); out.rootChmod = 'ok'; } catch (err) { out.rootChmod = err.code || err.message; }
      try { fs.writeFileSync(hook, 'x'); out.hook = 'ok'; } catch (err) { out.hook = err.code || err.message; }
      try { fs.chmodSync(hook, 0o644); out.chmodHook = 'ok'; } catch (err) { out.chmodHook = err.code || err.message; }
      try { fs.chmodSync(stage, 0o700); out.chmodStage = 'ok'; } catch (err) { out.chmodStage = err.code || err.message; }
      try { fs.renameSync(hook, path.join(stage, 'moved')); out.rename = 'ok'; } catch (err) { out.rename = err.code || err.message; }
      try { fs.unlinkSync(hook); out.unlink = 'ok'; } catch (err) { out.unlink = err.code || err.message; }
      try { fs.writeFileSync(stateFile, 'x'); out.stateWrite = 'ok'; } catch (err) { out.stateWrite = err.code || err.message; }
      try { fs.readFileSync(stateFile); out.stateRead = 'ok'; } catch (err) { out.stateRead = err.code || err.message; }
      try { fs.statSync(stateFile); out.stateMeta = 'ok'; } catch (err) { out.stateMeta = err.code || err.message; }
      try {
        const run = require('node:child_process').spawnSync(helper, []);
        out.exec = run.error ? (run.error.code || run.error.message) : (run.status === 0 ? 'ok' : 'status:' + run.status);
      } catch (err) { out.exec = err.code || err.message; }
      process.stdout.write(JSON.stringify(out));
    `;
    const profile = buildProfile([state], [state], [stage.root]);
    const run = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, process.execPath, '-e', child,
      stage.dir, stage.root, path.join(stage.dir, ...MCP_ENTRY.split('/')), path.join(state, 'trust.json'), helper],
    { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(run.stdout);
    assert.equal(report.read, true);
    assert.equal(report.write, 'EPERM');
    assert.equal(report.rootWrite, 'EPERM');
    assert.equal(report.rootChmod, 'EPERM');
    assert.equal(report.hook, 'EPERM');
    assert.equal(report.chmodHook, 'EPERM');
    assert.equal(report.chmodStage, 'EPERM');
    assert.equal(report.rename, 'EPERM');
    assert.equal(report.unlink, 'EPERM');
    assert.equal(report.stateWrite, 'EPERM');
    assert.equal(report.stateRead, 'EPERM');
    assert.equal(report.stateMeta, 'EPERM');
    assert.notEqual(report.exec, 'ok');
    const stageRule = profile.split('\n').find((line) => line.includes(stage.root));
    assert.match(stageRule, /^\(deny file-write\* /);
    assert.doesNotMatch(stageRule, /file-read-data/);
  } finally {
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Core verifies the staged closure and applies the read-only stage root', { skip: !isAvailable() ? 'sandbox-exec unavailable' : false }, async () => {
  const { root, home } = tempHome('core');
  const previousHome = process.env.HOME;
  process.env.HOME = home;
  let stage = null;
  let core = null;
  try {
    stage = sealStage(makeStage(home));
    fs.mkdirSync(path.join(home, '.kavach'), { mode: 0o700 });
    const pin = path.join(home, 'trust.json');
    provisionHelperPin({ pin });
    core = new KavachCore({
      dbPath: path.join(home, 'events.db'),
      pin,
      psk: 'stage2b-psk',
      isolatedTestDb: true,
    });
    core.ipcServer.socketPath = path.join(home, 'core.sock');
    const child = String.raw`
      const fs = require('node:fs');
      const path = require('node:path');
      const [stage, hook] = process.argv.slice(1);
      const out = {};
      try { out.read = fs.readFileSync(hook, 'utf8').startsWith('#!'); } catch (err) { out.read = err.code || err.message; }
      try { fs.writeFileSync(path.join(stage, 'x'), 'x'); out.write = 'ok'; } catch (err) { out.write = err.code || err.message; }
      try { fs.writeFileSync(hook, 'x'); out.hook = 'ok'; } catch (err) { out.hook = err.code || err.message; }
      process.stdout.write(JSON.stringify(out));
      setTimeout(() => {}, 500);
    `;
    const launched = core.launchAgent({
      kiloPath: process.execPath,
      args: ['-e', child, stage.dir, path.join(stage.dir, ...MCP_ENTRY.split('/'))],
      protectedRoots: [path.join(home, '.kavach')],
      readOnlyRoots: [stage.root],
      stage: { root: stage.root, dir: stage.dir, files: stage.files },
      cwd: home,
      env: { HOME: home },
      runtime: { id: 'claude-code', version: 'test' },
    });
    const exit = await core.waitForAgent(launched.pid);
    assert.equal(exit.code, 0, exit.stderr);
    const report = JSON.parse(exit.stdout.trim());
    assert.equal(report.read, true);
    assert.equal(report.write, 'EPERM');
    assert.equal(report.hook, 'EPERM');
    assert.deepEqual(launched.readOnlyRoots, [stage.root]);
    assert.equal(launched.stage.dir, stage.dir);
    assert.throws(() => core.launchAgent({
      kiloPath: process.execPath,
      args: ['-e', 'process.exit(0)'],
      protectedRoots: [path.join(home, '.kavach')],
      stage: { root: stage.root, dir: path.join(stage.root, 'b'.repeat(32)), files: {} },
      cwd: home,
    }), /missing/);
  } finally {
    if (core) core.stop();
    if (previousHome === undefined) delete process.env.HOME; else process.env.HOME = previousHome;
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Claude settings and MCP config use only absolute staged paths', () => {
  const { root, home } = tempHome('claude');
  let stage = null;
  try {
    stage = sealStage(makeStage(home));
    const layout = stageLayout(stage.dir);
    const config = buildStagedClaudeConfig({ stageDir: stage.dir, nodePath: '/usr/local/bin/node' });
    assert.equal(config.hookScript, layout.hookScript);
    assert.equal(config.serverScript, layout.serverScript);
    assert.equal(config.settingsPath, layout.settingsPath);
    assert.equal(config.mcpPath, layout.mcpPath);
    const command = config.settings.hooks.PreToolUse[0].hooks[0].command;
    assert.match(command, /^"\/usr\/local\/bin\/node" ".*kavach-stage.*kavach-claude-hook\.js"$/);
    assert.equal(config.mcp.mcpServers.kavach.args[0], layout.serverScript);
    assert.equal(path.isAbsolute(config.settingsPath), true);
    assert.equal(JSON.stringify(config.settings).includes('KAVACH_CORE_PUBLIC_KEY'), false);
    assert.equal(JSON.stringify(config.mcp).includes('KAVACH_CORE_PUBLIC_KEY'), false);
    assert.doesNotThrow(() => assertManagedClaudeArgs(['--settings', layout.settingsPath, '--mcp-config', layout.mcpPath, '--strict-mcp-config', '--setting-sources', '']));
    assert.throws(() => assertManagedClaudeArgs(['--settings', 'a', '--settings', 'b', '--mcp-config', 'c', '--strict-mcp-config', '--setting-sources', '']), /exactly once/);
    assert.throws(() => assertManagedClaudeArgs(['--settings', 'a', '--mcp-config', 'c']), /exactly once/);
  } finally {
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('A2 residual: same-UID code outside the profile can still unseal the stage', () => {
  const { root, home } = tempHome('a2');
  let stage = null;
  try {
    stage = sealStage(makeStage(home));
    assert.equal(fs.lstatSync(stage.dir).mode & 0o777, 0o500);
    // The owner needs no exploit to chmod its own directory. This is why Stage
    // 2B is A1-scoped: the profile stops the agent, not a same-UID process.
    fs.chmodSync(stage.dir, 0o700);
    fs.writeFileSync(path.join(stage.dir, 'a2-replaced'), 'x');
    assert.throws(
      () => withHomeSync(home, () => verifyStageSession({ root: stage.root, dir: stage.dir, expectedFiles: stage.files })),
      /extra/,
    );
  } finally {
    cleanup(home, stage);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('stale sessions are reclaimed only when they are not active', () => {
  const { root, home } = tempHome('stale');
  let active = null;
  try {
    active = sealStage(makeStage(home));
    // An interrupted build leaves an unsealed session; it is stale too.
    const stale = makeStage(home);
    const result = withHomeSync(home, () => cleanupStaleStageSessions({
      home,
      activeDirs: [active.dir],
      olderThanMs: 0,
      now: Date.now() + 60_000,
    }));
    assert.deepEqual(result.removed, [stale.dir]);
    assert.equal(fs.existsSync(stale.dir), false);
    assert.equal(fs.existsSync(active.dir), true);
    assert.equal(fs.existsSync(active.root), true);
  } finally {
    cleanup(home, active);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('a live stage marker stops the production sweep even without a caller list', () => {
  const { root, home } = tempHome('live-marker');
  let active = null;
  let stale = null;
  try {
    active = sealStage(makeStage(home));
    withHomeSync(home, () => markStageActive(active.dir, { home }));
    stale = makeStage(home);
    const result = withHomeSync(home, () => cleanupStaleStageSessions({
      home,
      activeDirs: [],
      olderThanMs: 0,
      now: Date.now() + 60_000,
    }));
    assert.deepEqual(result.removed, [stale.dir]);
    assert.equal(fs.existsSync(stale.dir), false);
    assert.equal(fs.existsSync(active.dir), true);
    assert.equal(fs.existsSync(path.join(active.root, '.active', path.basename(active.dir))), true);
  } finally {
    cleanup(home, active);
    cleanup(home, stale);
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('cleanup never follows a symlink and records a failed cleanup', () => {
  const { root, home } = tempHome('cleanup-fail');
  let stage = null;
  try {
    stage = makeStage(home);
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'keep'), 'keep');
    const link = path.join(stage.root, 'c'.repeat(32));
    fs.symlinkSync(outside, link);
    const result = withHomeSync(home, () => cleanupStageSession(link, { home }));
    assert.equal(result.removed, false);
    assert.equal(fs.readFileSync(path.join(outside, 'keep'), 'utf8'), 'keep');
    const log = fs.readFileSync(path.join(stage.root, 'cleanup-failures.jsonl'), 'utf8');
    assert.match(log, /real directory|symlink/);
    fs.unlinkSync(link);
    cleanup(home, stage);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});