'use strict';

// Integration proof for KAVACH-managed tool execution.
//
// Exercises the real plugin factory and the real registered tool against a real
// KavachCore over a real Unix socket, with the real PolicyEngine deciding. It
// does not call ReadBroker directly, so it proves the wiring rather than the
// component.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// readPSK resolves the PSK path at module import, so HOME must be isolated
// before any KAVACH module is loaded.
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-int-home-')));
fs.mkdirSync(path.join(home, '.kavach'), { recursive: true });
process.env.HOME = home;

const { KavachCore } = await import('../src/core/kavach-core.js');
const { provisionPSK, readPSK } = await import('../src/ipc/ipc-server.js');
const createPlugin = (await import('../src/plugins/kilo/kilo-plugin.js')).default;

const PSK = provisionPSK();

function fixture() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-int-')));
  const authorized = path.join(root, 'authorized');
  const outside = path.join(root, 'outside');
  fs.mkdirSync(authorized);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(authorized, 'ok.txt'), 'SENTINEL-OK-123');
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'SECRET-XYZ');
  return {
    root,
    authorized,
    outside,
    socketPath: path.join(root, 'core.sock'),
    dbPath: path.join(root, 'events.db'),
    cleanup() {
      try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {}
    },
  };
}

async function startCore(f) {
  const core = new KavachCore({ workspaceRoot: f.authorized, dbPath: f.dbPath, pin: path.join(process.env.KAVACH_HOME, 'trust.json'), psk: PSK, isolatedTestDb: true });
  core.ipcServer.socketPath = f.socketPath;
  await core.start();
  core.policyEngine.policies = [{
    capabilities: ['fs.read'],
    allow: [{ pattern: path.join(f.authorized, '**') }],
    deny: [],
  }];
  return core;
}

function context(f, sessionId) {
  return {
    sessionID: sessionId,
    directory: f.authorized,
    abort: new AbortController().signal,
    metadata() {},
    async ask() {},
  };
}

describe('KAVACH-managed tool execution', () => {
  after(() => { try { fs.rmSync(home, { recursive: true, force: true }); } catch (_) {} });

  test('registered tool is exposed to the agent', async () => {
    const f = fixture();
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );
    assert.ok(hooks.tool, 'plugin must register a tool map');
    assert.ok(hooks.tool.kavach_fs_read, 'kavach_fs_read must be registered');
    assert.strictEqual(typeof hooks.tool.kavach_fs_read.execute, 'function');
    assert.ok(hooks.tool.kavach_fs_read.args.path, 'tool must take a path argument');
    await hooks.dispose();
    f.cleanup();
  });

  // Phase G1 closed protected reads on the legacy psK channel: a shared key
  // identifies a key, not a process, so it can never be authoritative for
  // content. That makes the old "ALLOW returns the sentinel" expectation
  // obsolete - this asserts the contract that replaced it, which is stronger:
  // a real plugin, against a real Core, with a real policy that *would* allow
  // the path, still gets nothing.
  // The managed ALLOW path is proven by `npm run test:managed` and
  // `npm run prove:managed` (real Kilo session, mediated read, verified packet).
  test('a legacy (unmanaged) channel cannot perform a protected read', async () => {
    const f = fixture();
    const core = await startCore(f);
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      await assert.rejects(
        hooks.tool.kavach_fs_read.execute({ path: 'ok.txt' }, context(f, 's-legacy')),
        (err) => {
          assert.match(err.message, /KAVACH_FS_READ_DENIED/);
          assert.match(err.message, /KAVACH_LEGACY_DENIED/);
          assert.ok(!err.message.includes('SENTINEL-OK-123'), 'a refused read must not carry content');
          return true;
        }
      );
      // Nothing was released, and the refusal is machine-visible, not silent.
      const { events } = await core.ipcServer.handler('getEvents', { sessionId: 's-legacy' });
      assert.equal(events.some((e) => e.event_type === 'fs.read.result'), false, 'no read result may be recorded');
    } finally {
      await hooks.dispose();
      core.stop();
      f.cleanup();
    }
  });

  test('DENY returns no file content', async () => {
    const f = fixture();
    const core = await startCore(f);
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      await assert.rejects(
        hooks.tool.kavach_fs_read.execute({ path: path.join(f.outside, 'secret.txt') }, context(f, 's-deny')),
        (err) => {
          assert.match(err.message, /KAVACH_FS_READ_DENIED/);
          assert.ok(!err.message.includes('SECRET-XYZ'), 'denial must not carry content');
          return true;
        }
      );
    } finally {
      await hooks.dispose();
      core.stop();
      f.cleanup();
    }
  });

  test('Core unavailable returns no file content', async () => {
    const f = fixture();
    // No Core started: the socket does not exist.
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      await assert.rejects(
        hooks.tool.kavach_fs_read.execute({ path: 'ok.txt' }, context(f, 's-down')),
        (err) => {
          assert.match(err.message, /KAVACH_FS_READ_DENIED/);
          assert.ok(!err.message.includes('SENTINEL-OK-123'));
          return true;
        }
      );
    } finally {
      await hooks.dispose();
      f.cleanup();
    }
  });

  test('protected profile disables native read, shell and code execution', async () => {
    const f = fixture();
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      const config = {};
      await hooks.config(config);

      for (const id of ['read', 'edit', 'write', 'bash', 'grep', 'glob', 'list', 'task']) {
        assert.strictEqual(config.tools[id], false, `${id} must be disabled in protected mode`);
      }
      assert.strictEqual(config.permission.bash, 'deny');
      assert.strictEqual(config.permission.edit, 'deny');
      assert.strictEqual(config.permission.webfetch, 'deny');
    } finally {
      await hooks.dispose();
      f.cleanup();
    }
  });

  test('protected profile can be turned off explicitly', async () => {
    const f = fixture();
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized, protectedMode: false }
    );

    try {
      const config = {};
      await hooks.config(config);
      assert.strictEqual(config.tools, undefined, 'no tools must be disabled when protection is off');
    } finally {
      await hooks.dispose();
      f.cleanup();
    }
  });

  // Measured baseline from scripts/kilo-capability-probe.js against Kilo
  // 7.8.27: these are the tools Kilo actually sent to the model with no plugin.
  // A Kilo upgrade that adds a tool must fail here rather than silently reopen
  // a capability the protected profile never named.
  const MEASURED_BASELINE = [
    'agent_manager_models', 'background_process', 'bash', 'board_post', 'board_read',
    'cancel_wakeup', 'cron_create', 'cron_delete', 'cron_list', 'edit', 'glob', 'goal',
    'goal_report', 'grep', 'kilo_local_recall', 'link_pr', 'read', 'schedule_wakeup',
    'skill', 'task', 'todowrite', 'webfetch', 'write',
  ];

  test('protected profile disables every tool in the measured baseline', async () => {
    const f = fixture();
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      const config = {};
      await hooks.config(config);

      const stillEnabled = MEASURED_BASELINE.filter((id) => config.tools[id] !== false);
      assert.deepStrictEqual(
        stillEnabled, [],
        `these tools survived the protected profile: ${stillEnabled.join(', ')}`
      );
      // The mediated tool is the one path left open.
      assert.strictEqual(config.tools.kavach_fs_read, true);
    } finally {
      await hooks.dispose();
      f.cleanup();
    }
  });
});
