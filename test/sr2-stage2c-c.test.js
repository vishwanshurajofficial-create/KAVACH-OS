'use strict';

// SR-2 Stage 2C-C: the policy file is versioned, deny-by-default, and read from
// protected state. A missing or invalid file grants nothing; only the separate
// local admin path may validate or install it.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';
import { PolicyEngine } from '../src/core/policy-engine.js';
import {
  POLICY_SCHEMA,
  POLICY_VERSION,
  validatePolicyDocument,
  loadPolicyState,
  installPolicyFile,
  publicPolicyStatus,
} from '../src/core/policy-config.js';

const FIXTURE = fileURLToPath(new URL('./fixtures/raw-managed-client.mjs', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const PSK = 'sr2-stage2c-c-test-psk-not-a-secret';

function document(rules) {
  return { schema: POLICY_SCHEMA, version: POLICY_VERSION, rules };
}

function rule(id, effect, capabilities, resources) {
  return { id, effect, capabilities, resources };
}

function pathResource(pattern) {
  return { type: 'path', pattern };
}

function commandResource(pattern) {
  return { type: 'command', pattern };
}

function engineFor(doc) {
  const checked = validatePolicyDocument(doc);
  assert.equal(checked.ok, true, checked.reason);
  return new PolicyEngine({ policies: checked.policies });
}

describe('SR-2 Stage 2C-C policy configuration', () => {
  let dir;
  let socketSeq = 0;
  const cores = [];

  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2c-c-'));
  });

  after(() => {
    for (const core of cores) {
      try { core.stop(); } catch (_) { /* already stopped */ }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function temp(name) {
    return fs.mkdtempSync(path.join(dir, `${name}-`));
  }

  function write(name, value) {
    const file = path.join(temp(name), 'policy.json');
    fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value, null, 2));
    return file;
  }

  async function startCore(label, policyPath) {
    const state = temp(label);
    const core = new KavachCore({
      workspaceRoot: state,
      authorizedRoot: state,
      dbPath: path.join(state, 'events.db'),
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      policyPath,
      psk: PSK,
      isolatedTestDb: true,
      admissionTimeout: 500,
    });
    socketSeq += 1;
    core.ipcServer.socketPath = path.join(os.tmpdir(), `k2c-${process.pid}-${socketSeq}.sock`);
    await core.start();
    cores.push(core);
    return { core, state };
  }

  function lines(stdout) {
    return stdout.split('\n').filter((line) => line.trim().startsWith('{')).map((line) => JSON.parse(line));
  }

  function idleChild() {
    const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], { stdio: 'ignore' });
    return child;
  }

  function sessionFor(core, pid) {
    for (const session of core.managedSessions.values()) {
      if (session.pid === pid) return session;
    }
    throw new Error(`session for pid ${pid} not found`);
  }

  async function managedCapability(core, roots, operation, resource) {
    const child = spawn(process.execPath, [FIXTURE, core.ipcServer.getSocketPath(), 'request', JSON.stringify({
      method: 'capability',
      params: { requestId: `req-${Date.now()}`, operation, resource },
    })], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    const done = new Promise((resolve) => child.on('close', (code) => resolve({ code, stdout, stderr })));
    const session = core.registerManagedSession({ pid: child.pid, roots });
    const result = await done;
    const received = lines(result.stdout).filter((entry) => entry.received
      && (entry.received.result !== undefined || entry.received.error !== undefined));
    return { session, reply: received.length ? received[received.length - 1].received : null, ...result };
  }

  function makeRoot() {
    return fs.realpathSync(temp('root'));
  }

  test('missing policy is deny-only, not an invented allowlist', async () => {
    const missing = path.join(temp('missing'), 'policy.json');
    const state = loadPolicyState(missing);
    assert.equal(state.status, 'missing');
    assert.equal(state.mode, 'deny-only');
    assert.deepEqual(state.policies, []);
    assert.equal(state.digest, null);

    const { core } = await startCore('missing-core', missing);
    assert.deepEqual(core.policyStatus(), publicPolicyStatus(state));
    const health = await core.ipcServer.handler('health', {});
    assert.deepEqual(health.policy, publicPolicyStatus(state));
    const root = makeRoot();
    const read = await managedCapability(core, [root], 'fs.read', {
      type: 'path', value: path.join(root, 'file.txt'),
    });
    assert.equal(read.reply.result.status, 'DENY');
    assert.equal(read.reply.result.content, undefined);
  });

  test('invalid JSON and unknown schema/version fail closed with distinct status', async () => {
    const cases = [
      ['invalid-json', '{"schema":'],
      ['unknown-schema', document([])],
      ['unknown-version', { ...document([]), version: 99 }],
    ];
    cases[1][1].schema = 'kavach.policy/v2';
    for (const [name, value] of cases) {
      const file = write(name, value);
      const state = loadPolicyState(file);
      assert.equal(state.status, 'invalid', name);
      assert.equal(state.mode, 'deny-only');
      assert.deepEqual(state.policies, []);
      assert.ok(state.reason.length > 0);

      const { core } = await startCore(`${name}-core`, file);
      assert.equal(core.policyStatus().status, 'invalid');
      const root = makeRoot();
      const read = await managedCapability(core, [root], 'fs.read', {
        type: 'path', value: path.join(root, 'file.txt'),
      });
      assert.equal(read.reply.result.status, 'DENY');
      assert.equal(read.reply.result.content, undefined);
    }
  });

  test('unknown operations, malformed selectors, and duplicate rules are rejected', async () => {
    const base = document([rule('allow', 'ALLOW', ['fs.read'], [pathResource('/allowed/**')])]);
    const invalid = [
      { ...base, rules: [rule('x', 'ALLOW', ['fs.write'], [pathResource('/allowed/**')])] },
      { ...base, rules: [rule('x', 'ALLOW', ['fs.read'], [{ type: 'path', pattern: 'relative/**' }])] },
      { ...base, rules: [rule('x', 'ALLOW', ['fs.read'], [{ type: 'path', pattern: '/allowed/../escape' }])] },
      { ...base, rules: [rule('x', 'MAYBE', ['fs.read'], [pathResource('/allowed/**')])] },
      { ...base, rules: [
        rule('x', 'ALLOW', ['fs.read'], [pathResource('/allowed/**')]),
        rule('x', 'DENY', ['fs.read'], [pathResource('/allowed/secret/**')]),
      ] },
      { ...base, rules: [rule('x', 'ALLOW', ['tool.exec'], [commandResource('/bin/sh -c id')])] },
      { ...base, rules: [rule('x', 'ALLOW', ['tool.exec', 'fs.read'], [pathResource('/allowed/**')])] },
      { ...base, schema: 'kavach.policy/v1', extra: true },
    ];
    for (const doc of invalid) {
      const checked = validatePolicyDocument(doc);
      assert.equal(checked.ok, false, JSON.stringify(doc));
      assert.ok(checked.reason.length > 0);
    }

    const checked = validatePolicyDocument(base);
    assert.equal(checked.ok, true);
    assert.match(checked.digest, /^[a-f0-9]{64}$/);
  });

  test('deny overrides allow deterministically; narrow ALLOW does not widen', () => {
    const doc = document([
      rule('allow-root', 'ALLOW', ['fs.read'], [pathResource('/allowed/**')]),
      rule('deny-secret', 'DENY', ['fs.read'], [pathResource('/allowed/secret/**')]),
      rule('allow-read-tool', 'ALLOW', ['tool.exec'], [commandResource('Read')]),
      rule('deny-bash-tool', 'DENY', ['tool.exec'], [commandResource('Bash')]),
    ]);
    const engine = engineFor(doc);
    const pathDecision = (value) => engine.evaluate({ capability: 'fs.read', resource: { type: 'path', value } });
    const toolDecision = (name) => engine.evaluate({ capability: 'tool.exec', resource: { type: 'command', name } });

    assert.equal(pathDecision('/allowed/file.txt').decision, 'ALLOW');
    assert.equal(pathDecision('/allowed/secret/hash.txt').decision, 'DENY');
    assert.equal(pathDecision('/outside/file.txt').decision, 'DENY');
    assert.equal(toolDecision('Read').decision, 'ALLOW');
    assert.equal(toolDecision('Bash').decision, 'DENY');
    assert.equal(toolDecision('Write').decision, 'DENY');
    assert.equal(engine.evaluate({ capability: 'fs.write', resource: { type: 'path', value: '/allowed/x' } }).decision, 'DENY');

    const conflict = engineFor(document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource('/allowed/file.txt')]),
      rule('deny', 'DENY', ['fs.read'], [pathResource('/allowed/file.txt')]),
    ]));
    assert.equal(conflict.evaluate({ capability: 'fs.read', resource: { type: 'path', value: '/allowed/file.txt' } }).decision, 'DENY');
  });

  test('a configured allow is bound to evidence with schema, version and digest', async () => {
    const root = makeRoot();
    const file = path.join(root, 'readable.txt');
    fs.writeFileSync(file, 'POLICY-ALLOWED');
    const source = write('allow', document([
      rule('allow-root', 'ALLOW', ['fs.read'], [pathResource(`${root}/**`)]),
    ]));
    const { core } = await startCore('allow-core', source);
    const loaded = core.policyStatus();
    assert.equal(loaded.status, 'configured');
    assert.equal(loaded.mode, 'configured');
    assert.match(loaded.digest, /^[a-f0-9]{64}$/);

    const read = await managedCapability(core, [root], 'fs.read', { type: 'path', value: file });
    assert.equal(read.reply.result.status, 'ALLOW');
    assert.equal(read.reply.result.content, 'POLICY-ALLOWED');

    const events = await core.ipcServer.handler('getEvents', { sessionId: read.session.sessionId });
    const event = events.events.find((entry) => entry.event_type === 'runtime.capability');
    assert.ok(event);
    const payload = JSON.parse(event.payload_json);
    assert.equal(payload.policySchema, POLICY_SCHEMA);
    assert.equal(payload.policyVersion, POLICY_VERSION);
    assert.equal(payload.policyDigest, loaded.digest);
    assert.equal(payload.policyStatus, 'configured');
    assert.equal(payload.policyMode, 'configured');

    // Health is machine-readable and does not imply a loaded allowlist when the
    // file has no rules.
    const empty = write('empty', document([]));
    const emptyState = loadPolicyState(empty);
    assert.equal(emptyState.status, 'configured');
    assert.equal(emptyState.mode, 'deny-only');
    assert.deepEqual(emptyState.policies, []);
  });

  test('a running session keeps its policy snapshot when the file changes', async () => {
    const root = makeRoot();
    const file = path.join(root, 'file.txt');
    fs.writeFileSync(file, 'SNAPSHOT');
    const allow = write('snapshot-allow', document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource(`${root}/**`)]),
    ]));
    const { core } = await startCore('snapshot-core', allow);
    const beforeChild = idleChild();
    core.registerManagedSession({ pid: beforeChild.pid, roots: [root] });
    const before = sessionFor(core, beforeChild.pid);
    const oldDigest = before.policy.digest;
    assert.ok(oldDigest);

    const deny = write('snapshot-deny', document([
      rule('deny', 'DENY', ['fs.read'], [pathResource(`${root}/**`)]),
    ]));
    installPolicyFile(deny, core.policyPath);
    assert.equal(core.policyStatus().digest, oldDigest, 'Core does not silently reload policy');

    const context = { session: before };
    const prior = core._protectedRead({ capability: 'fs.read', resource: { type: 'path', value: file } }, context);
    assert.equal(prior.decision, 'ALLOW');
    assert.equal(prior.content, 'SNAPSHOT');

    const afterChild = idleChild();
    core.registerManagedSession({ pid: afterChild.pid, roots: [root] });
    const after = sessionFor(core, afterChild.pid);
    assert.equal(after.policy.digest, oldDigest);
    beforeChild.kill('SIGKILL');
    afterChild.kill('SIGKILL');
  });

  test('the agent cannot install or replace policy through managed IPC or parameters', async () => {
    const root = makeRoot();
    const allow = write('agent-policy', document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource(`${root}/**`)]),
    ]));
    const { core } = await startCore('agent-core', allow);
    const original = fs.readFileSync(core.policyPath, 'utf8');

    for (const method of ['installPolicy', 'policy.install', 'setPolicy', 'writePolicy']) {
      const child = spawn(process.execPath, [FIXTURE, core.ipcServer.getSocketPath(), 'request', JSON.stringify({
        method,
        params: {
          admin: true,
          internal: true,
          policyPath: path.join(temp('forged'), 'policy.json'),
          policy: document([]),
        },
      })], { stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      child.stdout.on('data', (chunk) => { stdout += chunk; });
      core.registerManagedSession({ pid: child.pid, roots: [root] });
      await new Promise((resolve) => child.on('close', resolve));
      const reply = lines(stdout).filter((entry) => entry.received && entry.received.error).at(-1);
      assert.ok(reply, `${method} should be refused`);
    }
    assert.equal(fs.readFileSync(core.policyPath, 'utf8'), original);
    assert.equal(core.policyStatus().digest, loadPolicyState(allow).digest);

    // A request parameter cannot select a different policy path either.
    const child = idleChild();
    core.registerManagedSession({ pid: child.pid, roots: [root], policyPath: '/tmp/forged.json' });
    const session = sessionFor(core, child.pid);
    assert.equal(session.policy.digest, core.policyStatus().digest);
    child.kill('SIGKILL');
  });

  test('env and cwd cannot substitute the protected policy path', async () => {
    const state = temp('env-state');
    const forged = write('env-forged', document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource('/**')]),
    ]));
    const previous = process.env.KAVACH_POLICY_PATH;
    process.env.KAVACH_POLICY_PATH = forged;
    try {
      const core = new KavachCore({
        workspaceRoot: state,
        authorizedRoot: state,
        dbPath: path.join(state, 'events.db'),
        pin: path.join(state, 'trust.json'),
        psk: PSK,
        isolatedTestDb: true,
      });
      assert.equal(core.policyPath, path.join(state, 'policy.json'));
      assert.equal(core.policyStatus().status, 'missing');
      assert.deepEqual(core.policyEngine.policies, []);
      core.stop();
    } finally {
      if (previous === undefined) delete process.env.KAVACH_POLICY_PATH;
      else process.env.KAVACH_POLICY_PATH = previous;
    }
  });

  test('partial or invalid installs leave no permissive fallback', () => {
    const state = temp('install-state');
    const destination = path.join(state, '.kavach', 'policy.json');
    const valid = write('install-valid', document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource('/allowed/**')]),
    ]));
    const invalid = write('install-invalid', '{"schema":');

    const installed = installPolicyFile(valid, destination);
    assert.equal(installed.status, 'installed');
    const first = loadPolicyState(destination);
    assert.equal(first.status, 'configured');
    assert.equal(installed.digest, first.digest);

    const auditPath = path.join(state, '.kavach', 'policy-audit.jsonl');
    const audit = fs.readFileSync(auditPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(audit.length, 1);
    assert.equal(audit[0].action, 'policy.install');
    assert.equal(audit[0].digest, first.digest);
    assert.match(audit[0].timestamp, /^\d{4}-/);

    assert.throws(() => installPolicyFile(invalid, destination), /not a valid/);
    const after = loadPolicyState(destination);
    assert.equal(after.status, 'configured');
    assert.equal(after.digest, first.digest);
    assert.equal(fs.readFileSync(auditPath, 'utf8').trim().split('\n').length, 1);

    const link = path.join(state, '.kavach', 'policy-link.json');
    fs.symlinkSync(destination, link);
    assert.equal(loadPolicyState(link).status, 'invalid');
    assert.throws(() => installPolicyFile(valid, link), /not a regular file/);
    assert.equal(loadPolicyState(destination).digest, first.digest);
  });

  test('the admin CLI validates, installs and reports the fixed protected path', async () => {
    const home = temp('cli-home');
    const source = write('cli-source', document([
      rule('allow', 'ALLOW', ['fs.read'], [pathResource('/allowed/**')]),
    ]));
    const env = {
      ...process.env,
      HOME: home,
      KAVACH_REAL_HOME: home,
      KAVACH_POLICY_PATH: path.join(temp('cli-forged'), 'policy.json'),
    };
    // This child is the operator of a throwaway home, not a test process writing
    // into the real state directory; the guard must not be armed at a fixture.
    delete env.NODE_TEST_CONTEXT;
    delete env.KAVACH_TEST_ISOLATION;
    const run = (args) => new Promise((resolve) => {
      const child = spawn(process.execPath, [CLI, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk) => { stdout += chunk; });
      child.stderr.on('data', (chunk) => { stderr += chunk; });
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });

    const checked = await run(['policy', 'validate', source]);
    assert.equal(checked.code, 0, checked.stderr);
    assert.equal(JSON.parse(checked.stdout).valid, true);

    const forged = path.join(temp('cli-path-forged'), 'policy.json');
    const installed = await run(['policy', 'install', source, '--path', forged, '--yes']);
    assert.equal(installed.code, 0, installed.stderr);
    const destination = path.join(home, '.kavach', 'policy.json');
    assert.equal(JSON.parse(installed.stdout).path, destination);
    assert.equal(fs.existsSync(forged), false);
    assert.equal(loadPolicyState(destination).status, 'configured');

    const status = await run(['policy', 'status']);
    assert.equal(status.code, 0, status.stderr);
    const statusJson = JSON.parse(status.stdout);
    assert.equal(statusJson.path, destination);
    assert.equal(statusJson.status, 'configured');
    assert.equal(statusJson.digest, loadPolicyState(destination).digest);

    const mismatch = await run(['policy', 'install', source]);
    assert.notEqual(mismatch.code, 0);
  });
});
