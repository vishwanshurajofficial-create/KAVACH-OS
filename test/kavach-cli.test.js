// KAVACH CLI command-surface tests. Everything runs with disposable HOMEs and
// never touches real user state. No test installs anything or needs root.

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(REPO, 'bin', 'kavach.js');

let home;

function run(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, KAVACH_REAL_HOME: home, ...env },
    timeout: 300000,
  });
}

before(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-cli-home-'));
  fs.mkdirSync(path.join(home, '.kavach'), { recursive: true });
});

after(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('kavach CLI commands', () => {
  it('--version prints the pinned version and --json is machine-readable', () => {
    const plain = run(['--version']);
    assert.equal(plain.status, 0);
    assert.match(plain.stdout, /^kavach \d+\.\d+\.\d+\n$/);
    const json = run(['--json', '--version']);
    assert.equal(json.status, 0);
    const parsed = JSON.parse(json.stdout);
    assert.equal(parsed.name, 'kavach');
    assert.match(parsed.version, /^\d+\.\d+\.\d+$/);
    assert.equal(parsed.platform, 'darwin-arm64');
  });

  it('help lists every command and per-command help works', () => {
    const help = run(['help']);
    assert.equal(help.status, 0);
    for (const cmd of ['doctor', 'status', 'demo', 'update', 'uninstall', 'launch']) {
      assert.ok(help.stdout.includes(cmd), `help mentions ${cmd}`);
    }
    assert.ok(help.stdout.includes('NO-GO'), 'help carries the security positioning');
    const launchHelp = run(['help', 'launch']);
    assert.equal(launchHelp.status, 0);
    assert.match(launchHelp.stdout, /never silently falls back/i);
  });

  it('unknown commands are a usage error', () => {
    const res = run(['definitely-not-a-command']);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /unknown command/);
  });

  it('doctor runs read-only diagnostics with classified results', () => {
    const json = run(['--json', 'doctor']);
    const parsed = JSON.parse(json.stdout);
    assert.ok(Array.isArray(parsed.checks) && parsed.checks.length >= 10);
    for (const check of parsed.checks) {
      assert.ok(['PASS', 'WARN', 'FAIL', 'UNSUPPORTED'].includes(check.status), `${check.id} classified`);
    }
    const ids = parsed.checks.map((c) => c.id);
    for (const required of ['platform.os', 'platform.arch', 'node.version', 'cli.install', 'helpers.built', 'claude.cli', 'runtime.mode', 'policy', 'evidence', 'sandbox']) {
      assert.ok(ids.includes(required), `doctor checks ${required}`);
    }
    // On the supported development platform everything must pass or warn.
    assert.equal(parsed.summary.fail, false);
  });

  it('status reports install, mode and state without touching them (paths redacted)', () => {
    const json = run(['--json', 'status']);
    const parsed = JSON.parse(json.stdout);
    assert.match(parsed.mode, /A1/);
    assert.equal(typeof parsed.state.policy, 'boolean');
    assert.equal(parsed.state.kavachHome, '~/.kavach');
    assert.ok(!json.stdout.includes(home), 'raw home path must not appear in JSON output');
  });

  it('demo demonstrates the security properties and cleans up', () => {
    const res = run(['demo']);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    for (const marker of ['signed ALLOW verifies', 'signed DENY verifies', 'default-deny', 'tampered evidence fails verification', 'IPC audit passes', 'cleanup']) {
      assert.ok(res.stdout.includes(marker), `demo shows: ${marker}`);
    }
    assert.match(res.stdout, /DEMO PASS/);
  });

  it('launch refuses service mode and never falls back to A1', () => {
    const res = run(['launch', 'claude', '--mode', 'service']);
    assert.equal(res.status, 3);
    assert.match(res.stderr, /refusing to fall back to A1|not available/);
    assert.ok(!res.stdout.includes('mode: A1'), 'A1 must not have been started');
  });

  it('launch reports a missing Claude CLI as a prerequisite failure', () => {
    const res = run(['launch', 'claude', '--mode', 'a1'], { PATH: '/usr/bin:/bin', KAVACH_CLAUDE_BIN: '' });
    assert.equal(res.status, 3);
    assert.match(res.stderr, /Claude CLI not found/);
  });

  it('update requires an explicit pinned version', () => {
    const res = run(['update']);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /requires an explicit --version/);
  });

  it('uninstall refuses a non-installer build', () => {
    const res = run(['uninstall']);
    assert.equal(res.status, 3);
    assert.match(res.stderr, /not installer-managed/);
  });
});
