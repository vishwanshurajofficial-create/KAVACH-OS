'use strict';

// Integration proof for KAVACH-managed tool execution.
//
// Exercises the real plugin factory and the real registered tool against a real
// KavachCore over a real Unix socket, with the real PolicyEngine deciding. It
// does not call ReadBroker directly, so it proves the wiring rather than the
// component.
//
// Protected reads are managed-only (Phase G1: the psK identifies a key, not a
// process), so the mediated tool runs in a child the Core admits through
// registerManagedSession, the same shape the launcher uses. The unmanaged psK
// path is exercised separately for telemetry and for the fail-closed refusal of
// a protected read.

import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// readPSK resolves the PSK path at module import, so HOME must be isolated
// before any KAVACH module is loaded.
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-int-home-')));
fs.mkdirSync(path.join(home, '.kavach'), { recursive: true });
process.env.HOME = home;

const { KavachCore } = await import('../src/core/kavach-core.js');
const { provisionPSK } = await import('../src/ipc/ipc-server.js');
const createPlugin = (await import('../src/plugins/kilo/kilo-plugin.js')).default;

const PSK = provisionPSK();
const PLUGIN_CHILD = fileURLToPath(new URL('./fixtures/kilo-plugin-child.mjs', import.meta.url));

function fixture() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-int-')));
  const authorized = path.join(root, 'authorized');
  const outside = path.join(root, 'outside');
  fs.mkdirSync(authorized);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(authorized, 'ok.txt'), 'SENTINEL-OK-123');
  fs.writeFileSync(path.join(authorized, 'denied.txt'), 'DENIED-SENTINEL-456');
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
  const core = new KavachCore({ workspaceRoot: f.authorized, dbPath: f.dbPath, psk: PSK });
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

// Runs the real plugin in a child the Core binds to a session, then returns the
// Core-assigned session and the tool results. The plugin never receives the
// session id: the broker adopts the identity from the managed handshake.
async function runManagedPlugin(core, f, spec) {
  const child = spawn(process.execPath, [PLUGIN_CHILD, JSON.stringify({
    socketPath: f.socketPath,
    authorizedRoot: f.authorized,
    directory: f.authorized,
    ...spec,
  })], { stdio: ['ignore', 'pipe', 'pipe'] });

  const session = core.registerManagedSession({ pid: child.pid });
  let out = '';
  let err = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { err += d; });

  const parsed = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', () => {
      try {
        resolve(JSON.parse(out.trim().split('\n').pop()));
      } catch (e) {
        reject(new Error(`${e.message}: ${out}${err}`));
      }
    });
  });
  if (parsed.fatal) throw new Error(`kilo plugin child failed: ${parsed.fatal}`);
  return { session, ...parsed };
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

  test('ALLOW returns the sentinel through the real policy engine', async () => {
    const f = fixture();
    const core = await startCore(f);

    try {
      const { session, results } = await runManagedPlugin(core, f, { requests: [{ path: 'ok.txt' }] });
      assert.strictEqual(results.length, 1);
      const [first] = results;
      assert.strictEqual(first.ok, true, first.error);
      assert.strictEqual(first.result.output, 'SENTINEL-OK-123');

      // The decision and result are recorded under the Core-assigned session,
      // not one the plugin or the test chose.
      const { events } = await core.ipcServer.handler('getEvents', { sessionId: session.sessionId });
      const types = events.map((e) => e.event_type);
      assert.ok(types.includes('runtime.capability'), 'the Core must record the contract decision');
      assert.ok(types.includes('fs.read.decision'), 'the broker must record the decision');
      assert.ok(types.includes('fs.read.result'), 'the broker must record the result');
      assert.strictEqual((await core.ipcServer.handler('verifyChain', { sessionId: session.sessionId })).valid, true);
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  test('DENY returns no file content', async () => {
    const f = fixture();
    const core = await startCore(f);
    // Allow the tree, deny one file: the denial comes from policy, not from the
    // file being absent or outside the root.
    core.policyEngine.policies = [{
      capabilities: ['fs.read'],
      allow: [{ pattern: path.join(f.authorized, '**') }],
      deny: [
        { pattern: path.join(f.authorized, 'denied.txt') },
        { pattern: fs.realpathSync(path.join(f.authorized, 'denied.txt')) },
      ],
    }];

    try {
      const { session, results } = await runManagedPlugin(core, f, { requests: [{ path: 'denied.txt' }] });
      assert.strictEqual(results.length, 1);
      const [first] = results;
      assert.strictEqual(first.ok, false, 'a denied read must not succeed');
      assert.match(first.error, /KAVACH_FS_READ_DENIED/);
      assert.ok(!first.error.includes('DENIED-SENTINEL-456'), 'denial must not carry content');

      // Nothing in the evidence may contain the denied bytes either.
      const { events } = await core.ipcServer.handler('getEvents', { sessionId: session.sessionId });
      assert.ok(events.some((e) => e.event_type === 'runtime.capability'));
      assert.ok(events.every((e) => !e.payload_json.includes('DENIED-SENTINEL-456')));
    } finally {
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

  test('unmanaged plugin uses the PSK for telemetry but cannot read protected content', async () => {
    const f = fixture();
    const core = await startCore(f);
    const hooks = await createPlugin(
      { project: { id: 'p', name: 'p' }, directory: f.authorized, worktree: f.authorized, serverUrl: new URL('http://x') },
      { ipcSocket: f.socketPath, authorizedRoot: f.authorized }
    );

    try {
      // Telemetry reaches the Core over the psK channel under the session id
      // the plugin chose for an unmanaged run.
      await hooks.event({ event: { type: 'integration-probe' } });
      const { events } = await core.ipcServer.handler('getEvents', { sessionId: f.authorized });
      assert.ok(events.some((e) => e.event_type === 'plugin.loaded'));
      assert.ok(events.some((e) => e.event_type === 'session.event'));

      // A protected read is managed-only. The psK channel is refused by the
      // Core, and the tool surfaces that as a denial with no content, so the
      // plugin never depends on a legacy read or a launch side effect.
      await assert.rejects(
        hooks.tool.kavach_fs_read.execute({ path: 'ok.txt' }, context(f, 's-legacy')),
        (err) => {
          assert.match(err.message, /KAVACH_FS_READ_DENIED/);
          assert.match(err.message, /KAVACH_LEGACY_DENIED/);
          assert.ok(!err.message.includes('SENTINEL-OK-123'));
          return true;
        }
      );
    } finally {
      await hooks.dispose();
      core.stop();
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
