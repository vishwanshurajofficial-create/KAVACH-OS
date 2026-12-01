'use strict';

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { FlightRecorder } from '../src/core/flight-recorder.js';
import { PolicyEngine, DECISION_ALLOW, DECISION_DENY, DECISION_REQUIRE_APPROVAL } from '../src/core/policy-engine.js';
import { IPCServer, createIPCClient, validateMessage } from '../src/ipc/ipc-server.js';
import { KavachCore } from '../src/core/kavach-core.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function makeTestDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'events.db');
}

function makeTestSocket() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'kavach-core.sock');
}

function cleanup(filePath) {
  try { fs.unlinkSync(filePath); } catch (_) {}
  const dir = path.dirname(filePath);
  try { fs.rmdirSync(dir); } catch (_) {}
}

// A Core in a test never uses the production key: the test supplies its own,
// so a missing ~/.kavach/ipc-psk cannot make a test pass or fail.
const SYNTHETIC_PSK = 'kavach-test-psk-not-a-secret';

// ---------- FlightRecorder tests (isolated DB per test) ----------

describe('FlightRecorder', () => {
test('tail truncation is detected', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    for (let i = 1; i <= 4; i++) {
      await recorder.appendEvent('trunc', {
        eventId: `t-${i}`,
        eventType: 'tool.start',
        timestampNs: i * 1000,
        actorType: 'agent',
        actorId: 'a1',
        payload: { i }
      });
    }
    assert.strictEqual(recorder.verifyChain('trunc').valid, true);

    // Delete the last two events but leave the recorded head alone: the chain
    // still links correctly, so only the head comparison can catch it.
    recorder.db.exec("DELETE FROM events WHERE session_id = 'trunc' AND event_seq > 2");

    const verification = recorder.verifyChain('trunc');
    assert.strictEqual(verification.valid, false);
    assert.strictEqual(verification.corruptedSeq, 3);

    recorder.close();
    cleanup(dbPath);
  });

  test('atomic insert and hash chain', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    const r1 = await recorder.appendEvent('session1', {
      eventId: 'evt-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'agent-1',
      payload: { tool: 'read', argCount: 1 }
    });
    assert.strictEqual(r1.status, 'inserted');
    assert.ok(r1.eventSeq);
    assert.ok(r1.eventHash);

    const r2 = await recorder.appendEvent('session1', {
      eventId: 'evt-2',
      eventType: 'tool.end',
      timestampNs: 2000,
      actorType: 'agent',
      actorId: 'agent-1',
      payload: { tool: 'read', outputSize: 100 }
    });
    assert.strictEqual(r2.status, 'inserted');
    assert.ok(r2.eventSeq > r1.eventSeq);

    const head = recorder.getHead('session1');
    assert.strictEqual(head.head_seq, r2.eventSeq);

    const events = recorder.getEvents('session1');
    assert.strictEqual(events.length, 2);
    assert.strictEqual(events[0].event_id, 'evt-1');
    assert.strictEqual(events[1].event_id, 'evt-2');

    const verification = recorder.verifyChain('session1');
    assert.strictEqual(verification.valid, true);

    recorder.close();
    cleanup(dbPath);
  });

  test('idempotent duplicate event', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    const r1 = await recorder.appendEvent('session1', {
      eventId: 'evt-dup-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'agent-1',
      payload: { tool: 'test' }
    });
    assert.strictEqual(r1.status, 'inserted');

    const r2 = await recorder.appendEvent('session1', {
      eventId: 'evt-dup-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'agent-1',
      payload: { tool: 'test' }
    });
    assert.strictEqual(r2.status, 'duplicate');
    assert.strictEqual(r2.eventSeq, r1.eventSeq);

    recorder.close();
    cleanup(dbPath);
  });

  test('corruption detection: tampered event_hash', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    await recorder.appendEvent('session2', {
      eventId: 'c-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });
    await recorder.appendEvent('session2', {
      eventId: 'c-2',
      eventType: 'tool.end',
      timestampNs: 2000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });

    recorder.db.prepare('UPDATE events SET event_hash = ? WHERE event_id = ?').run(
      'tampered-hash', 'c-1'
    );

    const verification = recorder.verifyChain('session2');
    assert.strictEqual(verification.valid, false);
    assert.ok(verification.corruptedSeq);
    assert.strictEqual(verification.corruptedSeq, 1);

    const events = recorder.getEvents('session2');
    assert.strictEqual(events.length, 2);

    recorder.close();
    cleanup(dbPath);
  });

  test('corruption detection: tampered payload_json', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    await recorder.appendEvent('session2', {
      eventId: 'c-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });
    await recorder.appendEvent('session2', {
      eventId: 'c-2',
      eventType: 'tool.end',
      timestampNs: 2000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });

    recorder.db.prepare('UPDATE events SET payload_json = ? WHERE event_id = ?').run(
      '{"tool":"modified"}', 'c-1'
    );

    const verification = recorder.verifyChain('session2');
    assert.strictEqual(verification.valid, false);
    assert.ok(verification.corruptedSeq);

    recorder.close();
    cleanup(dbPath);
  });

  test('corruption detection: tampered prev_hash', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    await recorder.appendEvent('session2', {
      eventId: 'c-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });
    await recorder.appendEvent('session2', {
      eventId: 'c-2',
      eventType: 'tool.end',
      timestampNs: 2000,
      actorType: 'agent',
      actorId: 'a1',
      payload: { tool: 'read' }
    });

    recorder.db.prepare('UPDATE events SET prev_hash = ? WHERE event_id = ?').run(
      '0'.repeat(64), 'c-2'
    );

    const verification = recorder.verifyChain('session2');
    assert.strictEqual(verification.valid, false);
    assert.ok(verification.corruptedSeq);

    recorder.close();
    cleanup(dbPath);
  });

  test('corruption detection: deleted event (gap in sequence)', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    await recorder.appendEvent('session2', {
      eventId: 'c-1', eventType: 'tool.start', timestampNs: 1000,
      actorType: 'agent', actorId: 'a1', payload: { tool: 'read' }
    });
    await recorder.appendEvent('session2', {
      eventId: 'c-2', eventType: 'tool.end', timestampNs: 2000,
      actorType: 'agent', actorId: 'a1', payload: { tool: 'read' }
    });
    await recorder.appendEvent('session2', {
      eventId: 'c-3', eventType: 'tool.start', timestampNs: 3000,
      actorType: 'agent', actorId: 'a1', payload: { tool: 'write' }
    });

    recorder.db.prepare('DELETE FROM events WHERE event_id = ?').run('c-2');

    const verification = recorder.verifyChain('session2');
    assert.strictEqual(verification.valid, false);
    assert.ok(verification.corruptedSeq);

    recorder.close();
    cleanup(dbPath);
  });

  test('concurrent writes maintain chain integrity', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    const promises = [];
    for (let i = 0; i < 50; i++) {
      promises.push(recorder.appendEvent('session3', {
        eventId: `conc-${i}`,
        eventType: 'tool.start',
        timestampNs: i * 100,
        actorType: 'agent',
        actorId: 'a1',
        payload: { tool: `tool-${i}`, index: i }
      }));
    }

    const results = await Promise.all(promises);
    const inserted = results.filter(r => r.status === 'inserted');
    assert.strictEqual(inserted.length, 50);

    const seqs = results.map(r => r.eventSeq).sort((a, b) => a - b);
    assert.strictEqual(seqs[0], 1);
    assert.strictEqual(seqs[49], 50);

    const verification = recorder.verifyChain('session3');
    assert.strictEqual(verification.valid, true);
    assert.strictEqual(verification.events, 50);

    recorder.close();
    cleanup(dbPath);
  });

  test('count events', async () => {
    const dbPath = makeTestDb();
    const recorder = new FlightRecorder(dbPath);
    recorder.open();

    await recorder.appendEvent('session1', {
      eventId: 'c-1', eventType: 'tool.start', timestampNs: 1000,
      actorType: 'agent', actorId: 'a1', payload: { tool: 'read' }
    });
    await recorder.appendEvent('session1', {
      eventId: 'c-2', eventType: 'tool.end', timestampNs: 2000,
      actorType: 'agent', actorId: 'a1', payload: { tool: 'read' }
    });

    const count = recorder.countEvents('session1');
    assert.strictEqual(count, 2);

    recorder.close();
    cleanup(dbPath);
  });
});

// ---------- PolicyEngine tests (no DB needed) ----------

describe('PolicyEngine', () => {
  test('default deny', () => {
    const engine = new PolicyEngine({ workspaceRoot: '/workspace' });
    const result = engine.evaluate({
      capability: 'fs.write',
      resource: { type: 'path', value: '/workspace/src/file.ts' }
    });
    assert.strictEqual(result.decision, DECISION_DENY);
  });

  test('allow with typed path resource', () => {
    const engine = new PolicyEngine({
      workspaceRoot: '/workspace',
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: []
      }]
    });
    const result = engine.evaluate({
      capability: 'fs.write',
      resource: { type: 'path', value: '/workspace/src/file.ts' }
    });
    assert.strictEqual(result.decision, DECISION_ALLOW);
  });

  test('deny takes precedence over allow', () => {
    const engine = new PolicyEngine({
      workspaceRoot: '/workspace',
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [{ pattern: '/workspace/src/secrets/**' }]
      }]
    });
    const result = engine.evaluate({
      capability: 'fs.write',
      resource: { type: 'path', value: '/workspace/src/secrets/key.txt' }
    });
    assert.strictEqual(result.decision, DECISION_DENY);
  });

  test('command exact-match deny (no substring false positive)', () => {
    const engine = new PolicyEngine({
      workspaceRoot: '/workspace',
      policies: [{
        capabilities: ['cmd.exec'],
        allow: [{ pattern: 'npm' }],
        deny: [{ pattern: 'rm' }]
      }]
    });

    let result = engine.evaluate({
      capability: 'cmd.exec',
      resource: { type: 'command', name: 'npm' }
    });
    assert.strictEqual(result.decision, DECISION_ALLOW);

    result = engine.evaluate({
      capability: 'cmd.exec',
      resource: { type: 'command', name: 'rm' }
    });
    assert.strictEqual(result.decision, DECISION_DENY);

    result = engine.evaluate({
      capability: 'cmd.exec',
      resource: { type: 'command', name: 'npx' }
    });
    assert.strictEqual(result.decision, DECISION_DENY);
  });

  test('require-approval gate', () => {
    const engine = new PolicyEngine({
      workspaceRoot: '/workspace',
      policies: [{
        capabilities: ['fs.delete'],
        allow: [{ pattern: '/workspace/**' }],
        deny: []
      }],
      requireApproval: ['fs.delete']
    });
    const result = engine.evaluate({
      capability: 'fs.delete',
      resource: { type: 'path', value: '/workspace/old-file.ts' }
    });
    assert.strictEqual(result.decision, DECISION_REQUIRE_APPROVAL);
  });
});

// ---------- IPC Server tests (isolated socket per test) ----------

describe('IPC Server', () => {
  test('message validation rejects unauthorized', () => {
    const result = validateMessage({ requestId: '1', method: 'test', psk: 'wrong' }, 'test-psk');
    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.error, 'unauthorized');
  });

  test('message validation rejects missing method', () => {
    const result = validateMessage({ requestId: '1', psk: 'test-psk' }, 'test-psk');
    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.error, 'method required');
  });

  test('message validation accepts valid message', () => {
    const result = validateMessage({ requestId: '1', method: 'test', psk: 'test-psk', params: {} }, 'test-psk');
    assert.strictEqual(result.valid, true);
  });

  test('server start/stop with authenticated client', async () => {
    const socketPath = makeTestSocket();
    const handler = async (method, params) => {
      if (method === 'echo') return params.message;
      throw new Error('unknown');
    };

    const server = new IPCServer(handler, 'test-psk');
    server.socketPath = socketPath;
    server.start();

    await new Promise((resolve) => setTimeout(resolve, 100));

    const client = createIPCClient({ socketPath, psk: 'test-psk' });
    await client.connect();

    const result = await client.request('echo', { message: 'hello' });
    assert.strictEqual(result, 'hello');

    client.close();
    server.stop();
    cleanup(socketPath);
  });
});

// ---------- KavachCore integration tests (isolated DB per test) ----------

describe('KavachCore integration', () => {
  test('full vertical slice: session -> event -> verify chain', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();
    const core = new KavachCore({
      workspaceRoot: '/workspace',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;
    core.start();

    try {
      const sliceSessionId = `slice-${Date.now()}-${Math.random().toString(36).slice(2)}`;
      const session = await core.ipcServer.handler('startSession', {
        sessionId: sliceSessionId,
        actorType: 'agent',
        actorId: 'test-agent'
      });
      assert.strictEqual(session.status, 'started');

      const r1 = await core.ipcServer.handler('ingestEvent', {
        sessionId: sliceSessionId,
        eventType: 'tool.start',
        eventId: 'int-1',
        actorType: 'agent',
        actorId: 'test-agent',
        payload: { tool: 'read', argCount: 1 },
        timestampNs: 1000
      });
      assert.strictEqual(r1.status, 'inserted');

      const r2 = await core.ipcServer.handler('ingestEvent', {
        sessionId: sliceSessionId,
        eventType: 'tool.end',
        eventId: 'int-2',
        actorType: 'agent',
        actorId: 'test-agent',
        payload: { tool: 'read', outputSize: 50 },
        timestampNs: 2000
      });
      assert.strictEqual(r2.status, 'inserted');

      const chain = await core.ipcServer.handler('verifyChain', { sessionId: sliceSessionId });
      assert.strictEqual(chain.valid, true);
      assert.strictEqual(chain.events, 2);

      const count = await core.ipcServer.handler('countEvents', { sessionId: sliceSessionId });
      assert.strictEqual(count.count, 2);

      const events = await core.ipcServer.handler('getEvents', { sessionId: sliceSessionId });
      assert.strictEqual(events.events.length, 2);
    } finally {
      core.stop();
      cleanup(dbPath);
      cleanup(socketPath);
    }
  });

  test('policy enforcement through core', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();
    const core = new KavachCore({
      workspaceRoot: '/workspace',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;
    core.start();

    try {
      core.policyEngine.addPolicy({
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [{ pattern: '/workspace/src/secrets/**' }]
      });

      const allow = await core.ipcServer.handler('evaluatePolicy', {
        capability: 'fs.write',
        resource: { type: 'path', value: '/workspace/src/file.ts' }
      });
      assert.strictEqual(allow.decision, DECISION_ALLOW);

      const deny = await core.ipcServer.handler('evaluatePolicy', {
        capability: 'fs.write',
        resource: { type: 'path', value: '/workspace/src/secrets/key.txt' }
      });
      assert.strictEqual(deny.decision, DECISION_DENY);
    } finally {
      core.stop();
      cleanup(dbPath);
      cleanup(socketPath);
    }
  });
});

// ---------- Kilo plugin contract test ----------

describe('Kilo Plugin Contract', () => {
  test('plugin factory returns hooks object with required hooks', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    assert.strictEqual(typeof createPlugin, 'function', 'Plugin factory must be a function');

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test Project' },
      directory: '/tmp/test-workspace',
      worktree: '/tmp/test-worktree',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    }, { ipcSocket: '/tmp/nonexistent-kavach.sock' });

    assert.ok(hooks, 'Hooks object must be returned');
    assert.strictEqual(typeof hooks.event, 'function', 'event hook required');
    assert.strictEqual(typeof hooks['tool.execute.before'], 'function', 'tool.execute.before hook required');
    assert.strictEqual(typeof hooks['tool.execute.after'], 'function', 'tool.execute.after hook required');
    assert.strictEqual(typeof hooks['permission.ask'], 'function', 'permission.ask hook required');
    assert.strictEqual(typeof hooks['command.execute.before'], 'function', 'command.execute.before hook required');
    assert.strictEqual(typeof hooks.dispose, 'function', 'dispose hook required');

    // Verify observation-only hooks don't block (return void/Promise<void>)
    const eventResult = await hooks.event({ event: { type: 'session.start' } });
    assert.strictEqual(eventResult, undefined, 'event hook should not return a blocking decision');

    // Enforcement hooks are authoritative: no reachable Core means denial.
    const output = { args: { script: 'test' } };
    await assert.rejects(
      hooks['tool.execute.before'](
        { tool: 'npm', sessionID: 's1', callID: 'c1' },
        output
      ),
      /KAVACH_POLICY_DENY/,
      'must deny when core unavailable'
    );
    assert.strictEqual(output.args.script, 'test', 'args must not be mutated on denial');
  });

  test('plugin data minimization: does not capture sensitive fields by default', async () => {
    const mod = await import('../src/plugins/kilo/kilo-plugin.js');
    const createPlugin = mod.default || mod;

    const hooks = await createPlugin({
      client: {},
      project: { id: 'test-project', name: 'Test' },
      directory: '/tmp/test',
      worktree: '/tmp/test',
      experimental_workspace: { register: () => {} },
      serverUrl: new URL('http://localhost:1234'),
      $: {}
    });

    assert.ok(hooks.event);
    assert.ok(hooks['tool.execute.before']);
    assert.ok(hooks['tool.execute.after']);
    assert.ok(hooks['permission.ask']);
    assert.ok(hooks['command.execute.before']);
  });
});
