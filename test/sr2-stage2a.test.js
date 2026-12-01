import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { KavachCore } from '../src/core/kavach-core.js';
import { createIPCClient } from '../src/ipc/ipc-server.js';
import { CORE_PUBLIC_KEY_ENV, createResponseSigner, signResponse, verifyResponse } from '../src/ipc/core-signing.js';
import { buildProfile } from '../src/native/kavach-sandbox.js';
import { isAvailable, processIdentity } from '../src/ipc/peer-identity.js';
import { admitHelper, helperPath, provisionHelperPin } from '../src/native/helper-integrity.js';
import { buildManagedSettings, buildManagedMcpConfig } from '../src/runtime/adapters/claude-code.js';

const REPO = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const HOOK = path.join(REPO, 'src/native/kavach-claude-hook.js');
const SERVER = path.join(REPO, 'src/server.js');
const CLIENT = path.join(REPO, 'test/fixtures/managed-signed-client.mjs');

function scratch() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-stage2a-'));
}

function newSigner() {
  const pem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
  return createResponseSigner(pem);
}

function parseJson(text) {
  try { return JSON.parse(text.trim()); } catch (_) { return null; }
}

async function fakeCore(mode, trusted) {
  const dir = scratch();
  const socketPath = path.join(dir, 'core.sock');
  const attacker = newSigner();
  let captured = null;
  let capturedChallenge = null;
  const sockets = new Set();
  const onConnection = (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    let buffer = '';
    let challenge = null;
    socket.on('data', (chunk) => {
      buffer += chunk;
      for (;;) {
        const newline = buffer.indexOf('\n');
        if (newline < 0) break;
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        if (!line.trim()) continue;
        let msg;
        try { msg = JSON.parse(line); } catch (_) { continue; }
        if (msg.op === 'hello') {
          if (mode === 'replay-challenge' && capturedChallenge) {
            // Replay the entire old challenge, including the old client nonce.
            challenge = capturedChallenge;
            socket.write(JSON.stringify({ v: 2, op: 'challenge', ...challenge }) + '\n');
            continue;
          }
          challenge = {
            connectionId: crypto.randomBytes(16).toString('hex'),
            macKey: crypto.randomBytes(32).toString('hex'),
            nonce: crypto.randomBytes(32).toString('hex'),
            clientNonce: msg.clientNonce,
            sessionId: 'fake-session',
            actorId: 'agent:fake',
          };
          if (mode === 'replay-challenge') capturedChallenge = challenge;
          socket.write(JSON.stringify({ v: 2, op: 'challenge', ...challenge }) + '\n');
          continue;
        }
        if (!challenge || !Number.isInteger(msg.seq)) continue;
        if (mode === 'unsigned-error') {
          socket.write(JSON.stringify({
            v: 2, connectionId: challenge.connectionId, error: 'unsigned error',
          }) + '\n');
          continue;
        }
        const session = { sessionId: challenge.sessionId, actorId: challenge.actorId };
        const result = { status: 'ALLOW', decision: 'ALLOW', reason: 'fake server' };
        const payload = { result };
        let signedPayload = payload;
        if (mode === 'modified') signedPayload = { result: { status: 'DENY', decision: 'DENY', reason: 'signed deny' } };
        const signingSession = mode === 'wrong-session'
          ? { sessionId: 'other-session', actorId: 'agent:other' }
          : session;
        let auth = signResponse(trusted, {
          connectionId: challenge.connectionId,
          session: signingSession,
          nonce: challenge.nonce,
          clientNonce: challenge.clientNonce,
          seq: msg.seq,
          method: msg.method,
          params: msg.params,
          payload: signedPayload,
        });
        if (mode === 'unsigned') auth = undefined;
        if (mode === 'invalid') {
          auth = signResponse(attacker, {
            connectionId: challenge.connectionId,
            session,
            nonce: challenge.nonce,
            clientNonce: challenge.clientNonce,
            seq: msg.seq,
            method: msg.method,
            params: msg.params,
            payload,
          });
          // Claim the trusted key id while carrying the wrong key's signature.
          auth.keyId = trusted.keyId;
        }
        if (mode === 'replay') {
          if (captured) auth = captured;
          else captured = auth;
        }
        const frame = { v: 2, connectionId: challenge.connectionId, seq: msg.seq, ...payload };
        if (auth) frame.auth = auth;
        try { socket.write(JSON.stringify(frame) + '\n'); } catch (_) { /* client gone */ }
      }
    });
  };
  const server = net.createServer(onConnection);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, resolve);
  });
  return {
    socketPath,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function connectFake(mode, trusted) {
  const fake = await fakeCore(mode, trusted);
  const client = createIPCClient({
    socketPath: fake.socketPath,
    managed: true,
    publicKey: trusted.publicKey,
  });
  await client.connect();
  return { fake, client };
}

async function withFakeRejection(mode) {
  const trusted = newSigner();
  const { fake, client } = await connectFake(mode, trusted);
  try {
    await assert.rejects(
      client.request('health', {}),
      /untrusted Core response|not authenticated/,
      `${mode} was accepted`,
    );
    await assert.rejects(
      client.request('health', {}),
      /IPC client is not connected|IPC client is closed/,
      `${mode} did not close the managed connection`,
    );
  } finally {
    client.close();
    await fake.close();
  }
}

test('fake server: an unsigned ALLOW makes the real hook deny', async () => {
  const trusted = newSigner();
  const fake = await fakeCore('unsigned', trusted);
  try {
    const child = spawn(process.execPath, [HOOK], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, KAVACH_IPC_SOCKET: fake.socketPath, [CORE_PUBLIC_KEY_ENV]: trusted.publicKey },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.stdin.end(JSON.stringify({
      hook_event_name: 'PreToolUse',
      tool_name: 'Read',
      tool_input: { file_path: '/tmp/fake-allow' },
      tool_use_id: 'fake-allow-1',
    }));
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 0, `hook crashed: ${stderr}`);
    const output = parseJson(stdout);
    assert.equal(output.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(output.hookSpecificOutput.permissionDecisionReason, /untrusted Core response|not authenticated/i);
  } finally {
    await fake.close();
  }
});

test('client: invalid server signature is refused', async () => withFakeRejection('invalid'));
test('client: an unsigned error closes the managed connection', async () => withFakeRejection('unsigned-error'));
test('client: a replayed challenge is refused before any request', async () => {
  const trusted = newSigner();
  const fake = await fakeCore('replay-challenge', trusted);
  const first = createIPCClient({ socketPath: fake.socketPath, managed: true, publicKey: trusted.publicKey });
  const second = createIPCClient({ socketPath: fake.socketPath, managed: true, publicKey: trusted.publicKey });
  try {
    await first.connect();
    await first.request('health', {});
    first.close();
    await assert.rejects(
      second.connect(),
      /malformed managed challenge/,
      'a replayed challenge was accepted',
    );
  } finally {
    first.close();
    second.close();
    await fake.close();
  }
});

test('client: a replayed signed response is refused on a new connection', async () => {
  const trusted = newSigner();
  const fake = await fakeCore('replay', trusted);
  const first = createIPCClient({ socketPath: fake.socketPath, managed: true, publicKey: trusted.publicKey });
  const second = createIPCClient({ socketPath: fake.socketPath, managed: true, publicKey: trusted.publicKey });
  try {
    await first.connect();
    const result = await first.request('health', {});
    assert.equal(result.status, 'ALLOW');
    first.close();

    await second.connect();
    await assert.rejects(
      second.request('health', {}),
      /untrusted Core response/,
      'a captured response was accepted on a new connection',
    );
  } finally {
    first.close();
    second.close();
    await fake.close();
  }
});
test('client: a response for another session is refused', async () => withFakeRejection('wrong-session'));
test('client: a modified signed decision is refused', async () => withFakeRejection('modified'));

test('verifyResponse: an expired signature fails closed', () => {
  const signer = newSigner();
  const channel = { connectionId: 'connection-1', nonce: 'server-nonce', clientNonce: 'client-nonce' };
  const session = { sessionId: 'session-1', actorId: 'agent:1' };
  const params = { requestId: 'expired-1' };
  const payload = { result: { status: 'ALLOW', decision: 'ALLOW' } };
  const auth = signResponse(signer, {
    connectionId: channel.connectionId,
    session,
    nonce: channel.nonce,
    clientNonce: channel.clientNonce,
    seq: 1,
    method: 'capability',
    params,
    payload,
    now: Date.now() - 60000,
    ttlMs: 1000,
  });
  const check = verifyResponse({
    trusted: { keyObject: signer.publicKeyObject, keyId: signer.keyId },
    auth,
    channel,
    session,
    seq: 1,
    method: 'capability',
    params,
    payload,
  });
  assert.equal(check.ok, false);
  assert.match(check.reason, /expired/);
});

test('client: a missing trust anchor fails before connecting', () => {
  const saved = process.env[CORE_PUBLIC_KEY_ENV];
  delete process.env[CORE_PUBLIC_KEY_ENV];
  try {
    assert.throws(
      () => createIPCClient({ socketPath: path.join(os.tmpdir(), 'absent-kavach.sock'), managed: true }),
      /KAVACH_CORE_PUBLIC_KEY is required/,
    );
  } finally {
    if (saved !== undefined) process.env[CORE_PUBLIC_KEY_ENV] = saved;
  }
});

async function startRealCore(prefix = 'core') {
  const root = scratch();
  const state = path.join(root, 'state');
  fs.mkdirSync(state, { recursive: true, mode: 0o700 });
  const pin = path.join(state, 'trust.json');
  provisionHelperPin({ pin });
  const core = new KavachCore({
    workspaceRoot: root,
    dbPath: path.join(root, 'events.db'),
    pin,
    psk: 'stage2a-synthetic-test-key',
    isolatedTestDb: true,
  });
  core.ipcServer.socketPath = path.join(root, `${prefix}.sock`);
  await core.start();
  core.policyEngine.policies = [{
    capabilities: ['tool.exec'],
    allow: [{ pattern: 'Read' }],
    deny: [],
  }];
  return { root, core };
}

test('Core: a valid signed ALLOW and DENY are accepted by a managed client', async () => {
  const { root, core } = await startRealCore();
  try {
    const ask = async (value, requestId) => {
      const child = spawn(process.execPath, [CLIENT], {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          KAVACH_IPC_SOCKET: core.ipcServer.getSocketPath(),
          [CORE_PUBLIC_KEY_ENV]: core.responsePublicKey,
          KAVACH_TEST_METHOD: 'capability',
          KAVACH_TEST_PARAMS: JSON.stringify({
            requestId,
            operation: 'tool.exec',
            resource: { type: 'command', value },
          }),
        },
      });
      const session = core.registerManagedSession({ pid: child.pid });
      assert.ok(session.sessionId);
      const done = await new Promise((resolve) => {
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => { stdout += d; });
        child.stderr.on('data', (d) => { stderr += d; });
        child.on('close', (code) => resolve({ code, stdout, stderr }));
      });
      assert.equal(done.code, 0, done.stderr);
      const parsed = parseJson(done.stdout);
      assert.equal(parsed.ok, true, parsed.error);
      return parsed.result;
    };
    const allowed = await ask('Read', 'stage2a-allow');
    assert.equal(allowed.status, 'ALLOW');
    const denied = await ask('Bash', 'stage2a-deny');
    assert.equal(denied.status, 'DENY');
  } finally {
    core.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('external DB: managed launch and independent session registration both refuse', () => {
  const root = scratch();
  try {
    const core = new KavachCore({
      workspaceRoot: root,
      dbPath: path.join(root, 'external', 'events.db'),
      pin: path.join(root, 'state', 'trust.json'),
      psk: 'stage2a-synthetic-test-key',
      unsupportedExternalDb: true,
    });
    assert.equal(core.securityStatus, 'unsupported_external_db');
    assert.throws(() => core.launchAgent({ kiloPath: '/bin/echo', args: [] }), /KAVACH_UNSUPPORTED_EXTERNAL_DB/);
    assert.throws(() => core.registerManagedSession({ pid: process.pid }), /KAVACH_UNSUPPORTED_EXTERNAL_DB/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('readiness: unsupported external DB is machine-readable', async (t) => {
  if (!fs.existsSync(helperPath())) { t.skip('native helper is not built'); return; }
  const home = scratch();
  const state = path.join(home, '.kavach');
  fs.mkdirSync(state, { recursive: true, mode: 0o700 });
  const pin = path.join(state, 'trust.json');
  provisionHelperPin({ pin });
  if (!isAvailable({ pin })) { t.skip('native helper is not admissible'); fs.rmSync(home, { recursive: true, force: true }); return; }
  fs.writeFileSync(path.join(state, 'ipc-psk'), crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  const socket = path.join(home, 'sock', 'core.sock');
  const serverEnv = {
    ...process.env,
    HOME: home,
    KAVACH_HOME: home,
    // The product derives its canonical root from the recorded home, not
    // from the mutable HOME alone.
    KAVACH_REAL_HOME: home,
    KAVACH_RUN_DIR: path.join(home, 'helper-run'),
    KAVACH_IPC_SOCKET: socket,
    KAVACH_DB_PATH: path.join(home, 'external', 'events.db'),
    KAVACH_UNSUPPORTED_EXTERNAL_DB: '1',
    KAVACH_WORKSPACE: home,
  };
  // This child is a product process with its own temporary home, not a test
  // process: the production-path guard would mistake that home for real state.
  delete serverEnv.KAVACH_TEST_ISOLATION;
  delete serverEnv.NODE_TEST_CONTEXT;
  const child = spawn(process.execPath, [SERVER], {
    cwd: REPO,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: serverEnv,
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => { stdout += d; });
  child.stderr.on('data', (d) => { stderr += d; });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`readiness timeout: ${stderr}`)), 15000);
      const check = () => {
        if (stdout.includes('KAVACH_CORE_READY')) { clearTimeout(timer); resolve(); }
      };
      child.stdout.on('data', check);
      child.once('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited ${code}: ${stderr}`)); });
    });
    assert.match(stdout, /KAVACH_CORE_READY .* security=unsupported_external_db/);
    assert.match(stderr, /unsupported external database mode/);
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 3000);
        child.once('close', () => { clearTimeout(timer); resolve(); });
      });
    }
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('native helper: the agent cannot execute the admitted state-resident copy, but the Core can', async (t) => {
  if (process.platform !== 'darwin' || !fs.existsSync(helperPath())) { t.skip('Seatbelt/native helper unavailable'); return; }
  const state = scratch();
  const savedRun = process.env.KAVACH_RUN_DIR;
  try {
    process.env.KAVACH_RUN_DIR = state;
    const pin = path.join(state, 'trust.json');
    provisionHelperPin({ pin });
    if (!isAvailable({ pin })) { t.skip('native helper is not admissible'); return; }
    const admitted = admitHelper({ pin });
    assert.ok(admitted.execPath.startsWith(state + path.sep), 'admitted helper copy is not state-resident');

    const script = 'const {spawnSync}=require("node:child_process");'
      + 'const r=spawnSync(process.env.HELPER,["--pid",String(process.pid)],{encoding:"utf8"});'
      + 'process.stdout.write(JSON.stringify({status:r.status,error:r.error&&r.error.code,stderr:(r.stderr||"").trim()}));';
    const profile = buildProfile([state], [state]);
    const sandboxed = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, process.execPath, '-e', script], {
      encoding: 'utf8',
      env: { ...process.env, HELPER: admitted.execPath },
    });
    const result = parseJson(sandboxed.stdout);
    assert.ok(result, `sandbox output missing: ${sandboxed.stderr}`);
    assert.notEqual(result.status, 0, 'the agent executed a state-resident helper');
    assert.match(String(result.error || result.stderr), /EPERM|Operation not permitted/i);

    // Prove the execute denial independently of the read denial: here only the
    // unrelated read root is protected, while state is exec-denied.
    const readable = path.join(state, 'readable');
    fs.mkdirSync(readable, { recursive: true, mode: 0o755 });
    const execOnlyProfile = buildProfile([readable], [state]);
    const execOnly = spawnSync('/usr/bin/sandbox-exec', ['-p', execOnlyProfile, process.execPath, '-e', script], {
      encoding: 'utf8',
      env: { ...process.env, HELPER: admitted.execPath },
    });
    const execOnlyResult = parseJson(execOnly.stdout);
    assert.ok(execOnlyResult, `exec-only sandbox output missing: ${execOnly.stderr}`);
    assert.notEqual(execOnlyResult.status, 0, 'process-exec denial did not cover state');
    assert.match(String(execOnlyResult.error || execOnlyResult.stderr), /EPERM|Operation not permitted/i);

    const identity = processIdentity(process.pid, { pin });
    assert.ok(identity, 'the Core could not execute its admitted helper');
    assert.equal(identity.pid, process.pid);
  } finally {
    if (savedRun === undefined) delete process.env.KAVACH_RUN_DIR;
    else process.env.KAVACH_RUN_DIR = savedRun;
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test('agent-readable launch configuration carries no credential or unauthenticated trust anchor', () => {
  const settings = buildManagedSettings({ hookScript: '/tmp/hook.mjs', nodePath: '/usr/bin/node' });
  const command = settings.hooks.PreToolUse[0].hooks[0].command;
  assert.doesNotMatch(command, /KAVACH_PSK|ipc-psk|psk=|KAVACH_CORE_PUBLIC_KEY/i);
  const mcp = buildManagedMcpConfig({ serverScript: '/tmp/mcp.mjs', nodePath: '/usr/bin/node' });
  assert.deepEqual(mcp.mcpServers.kavach.env, {});
});
