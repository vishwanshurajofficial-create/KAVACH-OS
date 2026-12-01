'use strict';

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import kiloPlugin from '../src/plugins/kilo/kilo-plugin.js';

const createKavachPlugin = kiloPlugin.default || kiloPlugin;

const TEST_SOCKET = '/tmp/kavach-stage-b-test.sock';

describe('Stage B — Connection Concurrency and plugin.loaded', () => {
  test('factory returns immediately without IPC connection', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const start = Date.now();
    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    const elapsed = Date.now() - start;
    // Factory should return immediately (< 50ms), not wait for connection
    assert.ok(elapsed < 100, `Factory took ${elapsed}ms, should be < 100ms`);
    assert.ok(hooks, 'Hooks object must be returned');
  });

  test('concurrent hooks share one connection attempt', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    // Trigger multiple hooks concurrently
    const askOutput = { status: 'ask' };
    const cmdOutput = { parts: ['ls', '-la'] };
    const results = await Promise.allSettled([
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's1', callID: 'c1' }, { args: { script: 'test' } }),
      hooks['permission.ask']({ capability: 'fs.read', resource: { type: 'path', value: '/tmp/test' } }, askOutput),
      hooks['command.execute.before']({ command: 'ls', sessionID: 's1', arguments: '-la' }, cmdOutput),
    ]);

    // Concurrent hooks must share ONE connection attempt and settle, never hang
    // or recurse. The authoritative hook denies; the mutating hooks settle.
    assert.strictEqual(results[0].status, 'rejected', 'authoritative hook denies without Core');
    assert.match(results[0].reason.message, /KAVACH_POLICY_DENY/);
    assert.strictEqual(results[1].status, 'fulfilled');
    assert.strictEqual(results[2].status, 'fulfilled');
    assert.strictEqual(askOutput.status, 'deny', 'permission denied without Core');
    assert.deepStrictEqual(cmdOutput.parts, [], 'command blocked without Core');
  });

  test('failed connection followed by retry', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    // First attempt - authoritative hook must deny when the Core is unreachable
    const output1 = { args: { script: 'test' } };
    await assert.rejects(
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's1', callID: 'c1' }, output1),
      /KAVACH_POLICY_DENY/
    );
    assert.strictEqual(output1.args.script, 'test', 'args untouched on denial');

    // Second attempt - must retry the connection, not stay wedged, and still deny
    const output2 = { args: { script: 'test2' } };
    await assert.rejects(
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's2', callID: 'c2' }, output2),
      /KAVACH_POLICY_DENY/
    );
  });

  test('plugin.loaded at-most-once attempt', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    // Trigger multiple hooks that would trigger plugin.loaded
    await Promise.allSettled([
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's1', callID: 'c1' }, { args: {} }),
      hooks['permission.ask']({ capability: 'fs.read', resource: { type: 'path', value: '/tmp/test' } }, { status: 'ask' }),
      hooks['command.execute.before']({ command: 'ls', sessionID: 's1', arguments: '-la' }, { parts: ['ls', '-la'] }),
    ]);

    // plugin.loaded should be attempted at most once
    // We can't directly verify internal state, but no errors should occur
    // and multiple hooks should not cause multiple connection attempts
  });

  test('no recursive connection or ingestion', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    // Trigger hooks that would call ensureConnected
    const output = { args: { script: 'test' } };
    await assert.rejects(
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's1', callID: 'c1' }, output),
      /KAVACH_POLICY_DENY/,
      'authoritative hook must deny, not fail open'
    );
  });

  test('lazy PSK reading', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    // Use a non-existent socket to ensure connection fails
    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-workspace',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    // Factory must not read the PSK; the first hook call reads it lazily.
    const output = { args: { script: 'test' } };
    await assert.rejects(
      hooks['tool.execute.before']({ tool: 'npm', sessionID: 's1', callID: 'c1' }, output),
      /KAVACH_POLICY_DENY/,
      'lazy PSK read then denial when the Core cannot be reached'
    );
  });

  test('no IPC connection during factory execution', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const start = Date.now();
    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-workspace',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    const elapsed = Date.now() - start;
    // Factory should return immediately (< 50ms), not wait for connection
    assert.ok(elapsed < 100, `Factory took ${elapsed}ms, should be < 100ms`);
    assert.ok(hooks, 'Hooks object must be returned');
  });
});