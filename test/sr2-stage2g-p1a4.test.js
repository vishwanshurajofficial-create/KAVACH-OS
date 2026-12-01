'use strict';

// P1A-4: service runtime wiring — spawner protocol, privilege-drop simulation,
// the real service-mode MCP client, admission integration, legacy isolation.
//
// Everything here is unprivileged user space. Peer identities, uids and pids
// are supplied by the test. Privilege-drop results come from an injected
// syscall adapter: simulated validation of the ordering, never OS-level proof.
// Real cross-UID behavior remains NOT RUN.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  createSpawnerListener, runPrivilegeDropSequence, runDropExecChild,
  SPAWNER_FRAME_MAX_BYTES,
} from '../src/runtime/spawner-listener.js';
import { requestLaunch, verifySpawnerEndpoint } from '../src/runtime/spawner-client.js';
import {
  createLaunchSlots, buildChildEnvironment, MANAGED_ENTRYPOINT, ALLOWED_EXECUTABLES,
  SPAWNER_STAGE_ROOT,
} from '../src/runtime/spawner.js';
import { AGENT_UID } from '../src/runtime/service-principal.js';
import { ServiceAdmission } from '../src/ipc/service-admission.js';
import { createResponseVerifier } from '../src/ipc/service-trust.js';
import { createTrustAnchor, signTrustedResponse } from '../src/ipc/trust-epoch.js';
import { createResponseSigner, signResponse } from '../src/ipc/core-signing.js';
import { IPCServer, createIPCClient } from '../src/ipc/ipc-server.js';
import { KavachCore } from '../src/core/kavach-core.js';
import { processIdentity } from '../src/ipc/peer-identity.js';
import { provisionHelperPin } from '../src/native/helper-integrity.js';
import { writeServiceClientConfig, SERVICE_CLIENT_CONFIG_NAME } from '../src/runtime/service-core.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = path.join(REPO, 'test', 'fixtures', 'raw-managed-client.mjs');

// Every child this file spawns. A failing test must not leave a bridge alive:
// its stdio pipes keep the test process from ever exiting.
const spawnedChildren = new Set();
after(() => {
  for (const child of spawnedChildren) {
    try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
});

function tempRoot(prefix = 'kavach-p1a4-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function keyIdOf(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
}

function pemOf(privateKey) {
  return privateKey.export({ type: 'pkcs8', format: 'pem' });
}

function derOf(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

// ---- Suite 1: privilege drop (simulated) ------------------------------------

function recorderSys({ euid = 0, uid = 501, gid = 501, regain = false, leftoverGroups = [] } = {}) {
  const calls = [];
  const state = { euid, uid, gid, egid: gid };
  return {
    calls,
    geteuid: () => state.euid,
    getuid: () => state.uid,
    getgid: () => state.gid,
    getegid: () => state.egid,
    setgroups: (groups) => calls.push(['setgroups', [...groups]]),
    setgid: (g) => { calls.push(['setgid', g]); state.gid = g; state.egid = g; },
    setuid: (u) => {
      calls.push(['setuid', u]);
      if (u === 0 && !regain) throw new Error('EPERM: setuid');
      state.uid = u; state.euid = u;
    },
    getgroups: () => leftoverGroups,
    tryRegainRoot: () => regain,
  };
}

test('privilege drop: the order is setgroups, setgid, setuid, then verification', () => {
  const sys = recorderSys({});
  const result = runPrivilegeDropSequence(sys, { agentUid: 501, agentGid: 501 });
  assert.equal(result.ok, true);
  assert.deepEqual(sys.calls.map((c) => c[0]), ['setgroups', 'setgid', 'setuid']);
  assert.deepEqual(result.steps, [
    'verify-caller', 'setgroups-empty', 'setgid', 'setuid',
    'verify-identity', 'verify-no-regain', 'verify-groups',
  ]);
});

test('privilege drop: every deviation aborts before exec', () => {
  // Not root to begin with.
  assert.throws(() => runPrivilegeDropSequence(recorderSys({ euid: 501 }), { agentUid: 501, agentGid: 501 }), /root/);
  // Privilege can come back.
  assert.throws(() => runPrivilegeDropSequence(recorderSys({ regain: true }), { agentUid: 501, agentGid: 501 }), /succeeded after the drop/);
  // Supplementary groups survived.
  assert.throws(
    () => runPrivilegeDropSequence(recorderSys({ leftoverGroups: [0] }), { agentUid: 501, agentGid: 501 }),
    /supplementary groups/,
  );
  // Wheel group is refused before any transition.
  const sys = recorderSys({});
  assert.throws(() => runPrivilegeDropSequence(sys, { agentUid: 501, agentGid: 0 }), /wheel/);
  assert.deepEqual(sys.calls, []);
});

test('drop-exec child: spec is validated, drop happens before exec, and the spec name is fixed', () => {
  const spec = {
    executable: ALLOWED_EXECUTABLES[0],
    argv: [MANAGED_ENTRYPOINT, '--session', 'a'.repeat(32)],
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', KAVACH_MANAGED: '1' },
    cwd: '/stage/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    agentUid: 501,
    agentGid: 501,
  };
  const order = [];
  const sys = recorderSys({});
  runDropExecChild({
    readSpec: () => JSON.stringify(spec),
    // The real cleanup and the real Seatbelt launch run in the subprocess
    // tests; in-process they would touch the test runner's descriptors.
    closeStray: () => {},
    buildLaunch: (s) => ({ command: s.executable, args: [s.executable, ...s.argv] }),
    sys: {
      ...sys,
      setuid: (u) => { order.push('setuid'); sys.setuid(u); },
      setgid: (g) => { order.push('setgid'); sys.setgid(g); },
      setgroups: (g) => { order.push('setgroups'); sys.setgroups(g); },
    },
    exec: (exe, argv, opts) => order.push(`exec:${exe}:${argv.join(':')}`),
  });
  assert.deepEqual(order.slice(0, 3), ['setgroups', 'setgid', 'setuid']);
  assert.match(order[3], /^exec:/);
  // An incomplete spec is refused before the drop.
  assert.throws(
    () => runDropExecChild({ readSpec: () => JSON.stringify({ executable: 'x' }), sys: recorderSys({}), exec: () => {} }),
    /missing argv/,
  );
});

test('drop-exec child: the real entrypoint refuses to drop when not root (unprivileged smoke)', async () => {
  const child = spawn(process.execPath, [path.join(REPO, 'spawner'), '--drop-exec'], {
    stdio: ['ignore', 'ignore', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin' },
  });
  child.stdio[3].end(JSON.stringify({
    executable: ALLOWED_EXECUTABLES[0], argv: [], env: { PATH: '/usr/bin:/bin' },
    cwd: os.tmpdir(), agentUid: 501, agentGid: 501,
  }));
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const code = await new Promise((resolve) => child.on('close', resolve));
  assert.notEqual(code, 0, 'drop-exec succeeded unprivileged');
  assert.match(stderr, /must start as root/);
});

test('the child environment is built from the allowlist and cannot switch service mode off', () => {
  const env = buildChildEnvironment({
    source: {
      PATH: '/evil', KAVACH_MANAGED: '0', DYLD_INSERT_LIBRARIES: '/evil.dylib',
      NODE_OPTIONS: '--require /evil.js', LANG: 'C',
    },
    home: '/stage/x', tmpdir: '/tmp', sessionId: 'a'.repeat(32),
  });
  assert.equal(env.KAVACH_MANAGED, '1');
  assert.equal(env.PATH, '/usr/bin:/bin:/usr/sbin:/sbin');
  assert.equal(env.LANG, 'C');
  assert.equal(env.DYLD_INSERT_LIBRARIES, undefined);
  assert.equal(env.NODE_OPTIONS, undefined);
});

// ---- Suite 2: the spawner control protocol ----------------------------------

function requestFor(overrides = {}) {
  return {
    v: 1,
    launchRequestId: crypto.randomBytes(16).toString('hex'),
    executable: ALLOWED_EXECUTABLES[0],
    argv: [MANAGED_ENTRYPOINT, '--session', crypto.randomBytes(16).toString('hex')],
    cwd: path.join(overrides.stageRoot ?? SPAWNER_STAGE_ROOT, 'b'.repeat(32)),
    profile: 'managed-v1',
    agentUid: AGENT_UID,
    agentGid: AGENT_UID,
    ticket: crypto.randomBytes(32).toString('hex'),
    ...overrides.overrides,
  };
}

function fakeRootStats(socketPath) {
  return (p) => {
    if (path.resolve(p) === path.resolve(socketPath)) {
      return {
        uid: 0, mode: 0o660,
        isSymbolicLink: () => false, isSocket: () => true, isDirectory: () => false,
      };
    }
    return {
      uid: 0, mode: 0o755,
      isSymbolicLink: () => false, isSocket: () => false, isDirectory: () => true,
    };
  };
}

// macOS tmp paths resolve through /private; the ancestry check compares
// canonical paths, so the tests supply identity resolution over the fake tree.
const fakeRealpath = (p) => path.resolve(p);
// parentProbe is explicit: the real default probe checks the kernel for a live
// root parent, which synthetic test identities deliberately do not have.
const fakeEndpoint = (socketPath) => ({ statOf: fakeRootStats(socketPath), realpathOf: fakeRealpath, parentProbe: () => ({ ok: true }) });

function startTestListener(overrides = {}) {
  const socketPath = path.join(tempRoot(), 'spawner.sock');
  const serviceUid = process.getuid();
  const listener = createSpawnerListener({
    socketPath,
    serviceUid,
    stageRoot: SPAWNER_STAGE_ROOT,
    peerIdentity: () => ({ uid: serviceUid, pid: 12345, start: 1, ppid: 1 }),
    launch: async () => ({
      child: { kill() {} },
      identity: { uid: AGENT_UID, pid: 4242, start: 77, ppid: 0 },
      clearTimer() {},
    }),
    ...overrides,
  });
  return { listener, socketPath, serviceUid };
}

test('spawner protocol: a valid request produces a report bound to the request', async () => {
  const { listener, socketPath } = startTestListener();
  await listener.listen();
  try {
    const request = requestFor();
    const result = await requestLaunch({ socketPath, request, ...fakeEndpoint(socketPath) });
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.report.launchRequestId, request.launchRequestId);
    assert.equal(result.report.ticket, request.ticket);
    assert.equal(result.report.peer.uid, AGENT_UID);
    assert.equal(result.report.peer.ppid, process.pid);
  } finally {
    await listener.close();
  }
});

test('spawner protocol: a peer that is not the service uid is refused', async () => {
  const { listener, socketPath } = startTestListener({
    peerIdentity: () => ({ uid: process.getuid() + 1, pid: 1, start: 1, ppid: 1 }),
  });
  await listener.listen();
  try {
    const result = await requestLaunch({ socketPath, request: requestFor(), ...fakeEndpoint(socketPath) });
    assert.equal(result.ok, false);
    assert.equal(result.code, 'PEER_NOT_SERVICE');
  } finally {
    await listener.close();
  }
});

test('spawner protocol: unknown fields, malformed frames and oversized frames are refused', async () => {
  const { listener, socketPath } = startTestListener();
  await listener.listen();
  const raw = async (text) => {
    const socket = net.createConnection(socketPath);
    const answer = new Promise((resolve) => {
      let data = '';
      socket.on('data', (chunk) => { data += chunk; });
      socket.on('close', () => resolve(data));
    });
    socket.write(text);
    return answer;
  };
  try {
    const unknown = JSON.parse(await raw(`${JSON.stringify({ ...requestFor(), extra: 1 })}\n`));
    assert.equal(unknown.code, 'REQUEST_FIELD_UNKNOWN');
    const malformed = JSON.parse(await raw('not-json\n'));
    assert.equal(malformed.code, 'REQUEST_MALFORMED');
    const oversized = JSON.parse(await raw(`${'x'.repeat(SPAWNER_FRAME_MAX_BYTES + 1)}\n`));
    assert.equal(oversized.code, 'FRAME_TOO_LARGE');
  } finally {
    await listener.close();
  }
});

test('spawner protocol: a ticket is single-use and concurrency is bounded', async () => {
  const held = [];
  const { listener, socketPath } = startTestListener({
    slots: createLaunchSlots({ limit: 1 }),
    launch: () => new Promise((resolve) => held.push(resolve)),
  });
  await listener.listen();
  try {
    const ticket = crypto.randomBytes(32).toString('hex');
    const first = requestLaunch({ socketPath, request: requestFor({ overrides: { ticket } }), ...fakeEndpoint(socketPath) });
    const busy = await requestLaunch({ socketPath, request: requestFor(), ...fakeEndpoint(socketPath) });
    assert.equal(busy.ok, false);
    assert.equal(busy.code, 'SPAWNER_BUSY');
    held[0]({ child: { kill() {} }, identity: { uid: AGENT_UID, pid: 1, start: 1 }, clearTimer() {} });
    assert.equal((await first).ok, true);
    const replay = await requestLaunch({ socketPath, request: requestFor({ overrides: { ticket } }), ...fakeEndpoint(socketPath) });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'TICKET_REPLAYED');
  } finally {
    await listener.close();
  }
});

async function cannedServer(reply) {
  const socketPath = path.join(tempRoot(), 'canned.sock');
  const server = net.createServer((socket) => {
    socket.once('data', () => {
      if (reply === 'close') { socket.destroy(); return; }
      if (reply === 'never') return;
      socket.end(`${JSON.stringify(reply)}\n`);
    });
  });
  await new Promise((resolve) => server.listen(socketPath, resolve));
  return { server, socketPath, close: () => new Promise((r) => server.close(r)) };
}

test('spawner client: timeout and disconnect fail closed', async () => {
  const never = await cannedServer('never');
  try {
    const result = await requestLaunch({
      socketPath: never.socketPath, request: requestFor(),
      ...fakeEndpoint(never.socketPath), timeoutMs: 200,
    });
    assert.equal(result.ok, false);
    assert.equal(result.code, 'SPAWNER_TIMEOUT');
  } finally {
    await never.close();
  }
  const closed = await cannedServer('close');
  try {
    const result = await requestLaunch({
      socketPath: closed.socketPath, request: requestFor(),
      ...fakeEndpoint(closed.socketPath), timeoutMs: 2000,
    });
    assert.equal(result.ok, false);
    assert.equal(result.code, 'SPAWNER_DISCONNECT');
  } finally {
    await closed.close();
  }
});

test('spawner client: a cross-paired or inconsistent report is refused', async () => {
  const request = requestFor();
  const cases = [
    ['REPORT_REQUEST_MISMATCH', { ok: true, report: { v: 1, launchRequestId: 'c'.repeat(32), ticket: request.ticket, peer: { uid: AGENT_UID, pid: 1, start: 1, ppid: 2 } } }],
    ['REPORT_TICKET_MISMATCH', { ok: true, report: { v: 1, launchRequestId: request.launchRequestId, ticket: 'a'.repeat(64), peer: { uid: AGENT_UID, pid: 1, start: 1, ppid: 2 } } }],
    ['REPORT_UID_MISMATCH', { ok: true, report: { v: 1, launchRequestId: request.launchRequestId, ticket: request.ticket, peer: { uid: 0, pid: 1, start: 1, ppid: 2 } } }],
    ['REPORT_PARENT_UNVERIFIED', { ok: true, report: { v: 1, launchRequestId: request.launchRequestId, ticket: request.ticket, peer: { uid: AGENT_UID, pid: 1, start: 1, ppid: 2 } } }, { parentProbe: () => ({ ok: false, reason: 'parent is gone' }) }],
  ];
  for (const [expected, reply, extra = {}] of cases) {
    const canned = await cannedServer(reply);
    try {
      const result = await requestLaunch({
        socketPath: canned.socketPath, request, ...fakeEndpoint(canned.socketPath),
        // ppid 2 would normally pass the sanity probe; the last case injects
        // the failure, and the uid case fails earlier.
        parentProbe: expected === 'REPORT_PARENT_UNVERIFIED' ? extra.parentProbe : () => ({ ok: true }),
        timeoutMs: 2000,
      });
      assert.equal(result.ok, false, expected);
      assert.equal(result.code, expected);
    } finally {
      await canned.close();
    }
  }
});

test('spawner client: the endpoint must be root-owned and unwritable by others', () => {
  const socketPath = '/library/kavach/priv/spawner.sock';
  const endpoint = (statOf) => verifySpawnerEndpoint({ socketPath, statOf, realpathOf: fakeRealpath });
  const good = fakeRootStats(socketPath);
  assert.equal(endpoint(good).ok, true);
  const agentOwned = (p) => (path.resolve(p) === path.resolve(socketPath)
    ? { uid: 501, mode: 0o660, isSymbolicLink: () => false, isSocket: () => true, isDirectory: () => false }
    : good(p));
  assert.equal(endpoint(agentOwned).code, 'SOCKET_NODE_OWNER');
  const symlink = (p) => (path.resolve(p) === path.resolve(socketPath)
    ? { uid: 0, mode: 0o660, isSymbolicLink: () => true, isSocket: () => true, isDirectory: () => false }
    : good(p));
  assert.equal(endpoint(symlink).code, 'SOCKET_NODE_SYMLINK');
  const writableDir = (p) => (path.resolve(p) === path.resolve(path.dirname(socketPath))
    ? { uid: 0, mode: 0o777, isSymbolicLink: () => false, isSocket: () => false, isDirectory: () => true }
    : good(p));
  assert.equal(endpoint(writableDir).code, 'SOCKET_DIR_WRITABLE');
  assert.equal(endpoint(() => { throw new Error('ENOENT'); }).code, 'SOCKET_MISSING');
});

// ---- Suite 3: the service-mode MCP client under test ------------------------

function trustKeys() {
  const current = crypto.generateKeyPairSync('ed25519');
  return {
    current,
    anchor: createTrustAnchor({ epoch: 1, publicKey: current.publicKey }),
    signer: createResponseSigner(pemOf(current.privateKey)),
  };
}

// A disposable service-mode Core with a protected root and one secret. The
// response key is the Core's own (the pinned trust record the test harness
// provisions), so the injected-signer consistency check in KavachCore applies
// exactly as in production.
async function serviceRig({ signMode = 'epoch' } = {}) {
  const tmp = tempRoot();
  const authorizedRoot = path.join(tmp, 'protected');
  fs.mkdirSync(authorizedRoot, { recursive: true });
  fs.writeFileSync(path.join(authorizedRoot, 'secret.txt'), 'PROTECTED-SERVICE-CONTENT\n');
  const holder = {};
  const core = new KavachCore({
    workspaceRoot: tmp,
    authorizedRoot,
    stateDir: path.join(tmp, 'state'),
    dbPath: path.join(tmp, 'state', 'events.db'),
    pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
    psk: 'p1a4-test-psk-not-a-secret',
    isolatedTestDb: true,
    ...(signMode === 'epoch' ? { signResponse: (s, fields) => signTrustedResponse(holder.anchor, s, fields) } : {}),
    socketPath: path.join(tmp, 'core.sock'),
    socketMode: 0o600,
    admissionTimeout: 500,
  });
  core.policyEngine.policies = [{ capabilities: ['fs.read'], allow: [{ pattern: '**' }], deny: [] }];
  try {
    await core.start();
  } catch (err) {
    try { core.stop(); } catch (_) { /* never started */ }
    throw err;
  }
  const anchor = createTrustAnchor({ epoch: 1, publicKey: core.responsePublicKey });
  holder.anchor = anchor;
  return { core, anchor, tmp, authorizedRoot };
}

function stageDirFor(tmp, sessionId) {
  const dir = path.join(tmp, 'stage', sessionId);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.symlinkSync(path.join(REPO, 'src'), path.join(dir, 'src')); } catch (_) { /* exists */ }
  return dir;
}

// Drives the real kavach-mcp-serve over its MCP stdio.
function spawnBridge({ stageDir, env = {} } = {}) {
  const child = spawn(process.execPath, ['src/native/kavach-mcp-serve.js', '--session', 'a'.repeat(32)], {
    cwd: stageDir,
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  spawnedChildren.add(child);
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const closed = new Promise((resolve) => child.on('close', (code) => resolve(code)));
  return {
    child,
    closed,
    stderr: () => stderr,
    call: (method, params) => new Promise((resolve, reject) => {
      const id = Math.floor(Math.random() * 1e9);
      const check = setInterval(() => {
        const lines = stdout.split('\n').filter((line) => line.trim().startsWith('{'));
        for (const line of lines) {
          const msg = JSON.parse(line);
          if (msg.id === id) {
            clearInterval(check);
            clearTimeout(timer);
            resolve(msg);
          }
        }
      }, 20);
      const timer = setTimeout(() => {
        clearInterval(check);
        reject(new Error(`mcp ${method} timed out; stderr=${stderr()}`));
      }, 8000);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    }),
    close: () => { try { child.stdin.end(); } catch (_) { /* closed */ } },
  };
}

async function fsRead(bridge, target) {
  const reply = await bridge.call('tools/call', {
    name: 'kavach_fs_read', arguments: { path: target },
  });
  return reply.result;
}

test('service client: real round trip — signed ALLOW and signed DENY', async () => {
  const rig = await serviceRig();
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath() })({ sessionId, stageDir });
    const bridge = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    rig.core.registerManagedSession({ pid: bridge.child.pid, roots: [rig.authorizedRoot] });
    const allow = await fsRead(bridge, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(allow.isError, false);
    assert.equal(allow.content[0].text, 'PROTECTED-SERVICE-CONTENT\n');
    const deny = await fsRead(bridge, '/etc/hosts');
    assert.equal(deny.isError, true);
    assert.match(deny.content[0].text, /denied/i);
    bridge.close();
    await bridge.closed;
  } finally {
    rig.core.stop();
  }
});

test('service client: forged bindings are rejected through the real client', async () => {
  // Each case is a Core whose signing strategy lies about exactly one bound
  // field — the shape of a substituted or compromised signer. The client under
  // test is the production kavach-mcp-serve.
  const { current, anchor, signer } = trustKeys();
  const rogueKeys = crypto.generateKeyPairSync('ed25519');
  const rogueAnchor = createTrustAnchor({ epoch: 1, publicKey: rogueKeys.publicKey });
  const rogueSigner = createResponseSigner(pemOf(rogueKeys.privateKey));
  const sessionId = crypto.randomBytes(16).toString('hex');
  const tmp = tempRoot();
  const stageDir = stageDirFor(tmp, sessionId);
  const pin = path.join(tmp, 'helper-trust.json');
  const run = path.join(tmp, 'helper-run');
  provisionHelperPin({ pin, run });

  const manglers = {
    'modified request hash': (f) => ({ ...f, params: { ...f.params, operation: 'tool.exec' } }),
    'modified response hash': (f) => ({ ...f, payload: { status: 'DENY' } }),
    'forged actor': (f) => ({ ...f, session: { ...f.session, actorId: 'root' } }),
    'forged session': (f) => ({ ...f, session: { ...f.session, sessionId: 'f'.repeat(32) } }),
    'forged connection': (f) => ({ ...f, connectionId: 'other-conn' }),
    'replayed sequence': (f) => ({ ...f, seq: f.seq + 5 }),
    'wrong key': (f) => f,
    'legacy domain downgrade': (f) => f,
  };

  for (const [label, mangle] of Object.entries(manglers)) {
    const signing = label === 'wrong key'
      ? (s, fields) => signTrustedResponse(rogueAnchor, rogueSigner, fields)
      : label === 'legacy domain downgrade'
        ? (s, fields) => signResponse(s, fields)
        : (s, fields) => signTrustedResponse(anchor, s, mangle(fields));
    const socketPath = path.join(tempRoot(), 'core.sock');
    const server = new IPCServer(
      () => ({ status: 'ALLOW', content: 'SHOULD-NOT-ARRIVE' }),
      'psk-not-used-by-managed-clients',
      {
        socketPath,
        socketMode: 0o600,
        sessions: new Map(),
        responseSigner: signer,
        signResponse: signing,
        peerAuth: { pin, run },
      },
    );
    server.resolveSession = () => ({ sessionId, actorId: 'agent:1' });
    await server.start();
    writeServiceClientConfig({ anchor, socketPath })({ sessionId, stageDir });
    const bridge = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    const result = await fsRead(bridge, '/protected/secret.txt');
    assert.equal(result.isError, true, `accepted: ${label}`);
    assert.match(JSON.stringify(result), /untrusted Core response/, `wrong failure for: ${label}`);
    bridge.close();
    await bridge.closed;
    server.stop();
  }
});

test('service client: a wrong epoch or expired response is refused', async () => {
  // Wrong epoch: the configuration loads cleanly but names an epoch the Core
  // never signed for, so every response fails verification.
  const rig = await serviceRig();
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath() })({ sessionId, stageDir });
    const file = path.join(stageDir, SERVICE_CLIENT_CONFIG_NAME);
    const config = JSON.parse(fs.readFileSync(file, 'utf8'));
    config.epoch = 2; // the anchor key is unchanged; the epoch is wrong
    fs.rmSync(file, { force: true });
    fs.writeFileSync(file, JSON.stringify(config));
    const bridge = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    rig.core.registerManagedSession({ pid: bridge.child.pid, roots: [rig.authorizedRoot] });
    const result = await fsRead(bridge, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(result.isError, true);
    assert.match(JSON.stringify(result), /untrusted Core response/);
    bridge.close();
    await bridge.closed;
  } finally {
    rig.core.stop();
  }

  // Expired: a perfectly signed envelope whose validity window has passed.
  const { anchor, signer } = trustKeys();
  const verify = createResponseVerifier({ anchor });
  const fields = {
    connectionId: 'c', session: { sessionId: 'a'.repeat(32), actorId: 'agent:1' },
    nonce: 'n'.repeat(32), clientNonce: 'k'.repeat(32),
    seq: 1, method: 'capability', params: { x: 1 }, payload: { status: 'ALLOW' },
  };
  const auth = signTrustedResponse(anchor, signer, fields);
  const result = verify({
    auth, channel: { connectionId: 'c', nonce: 'n'.repeat(32), clientNonce: 'k'.repeat(32) },
    session: fields.session, seq: 1, method: 'capability', params: fields.params, payload: fields.payload,
    now: Date.now() + 24 * 60 * 60 * 1000,
  });
  assert.equal(result.ok, false);
  assert.match(result.reason, /expired|stale|validity|time/i);
});

test('service client: missing or inconsistent trust configuration fails closed', async () => {
  const rig = await serviceRig();
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    // No configuration at all.
    const missing = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    const missingCode = await missing.closed;
    assert.equal(missingCode, 2);
    assert.match(missing.stderr(), /KAVACH_MCP_REFUSED/);
    // Key id that does not match the anchor.
    const badId = {
      v: 1, mode: 'service', socketPath: rig.core.ipcServer.getSocketPath(),
      domain: 'kavach-response-trust-epoch-v1', epoch: 1,
      keyId: 'a'.repeat(32), publicKey: rig.anchor.publicKey, sessionId,
    };
    fs.writeFileSync(path.join(stageDir, SERVICE_CLIENT_CONFIG_NAME), JSON.stringify(badId));
    const mismatched = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    const mismatchedCode = await mismatched.closed;
    assert.equal(mismatchedCode, 2);
    assert.match(mismatched.stderr(), /key id/);
  } finally {
    rig.core.stop();
  }
});

test('service client: agent-controlled environment cannot move the endpoint or the anchor', async () => {
  const rig = await serviceRig();
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath() })({ sessionId, stageDir });
    const bridge = spawnBridge({
      stageDir,
      env: {
        KAVACH_MANAGED: '1',
        // Every classic override points somewhere hostile or nowhere.
        KAVACH_IPC_SOCKET: path.join(rig.tmp, 'evil.sock'),
        KAVACH_CORE_PUBLIC_KEY: 'not-a-key',
      },
    });
    rig.core.registerManagedSession({ pid: bridge.child.pid, roots: [rig.authorizedRoot] });
    const allow = await fsRead(bridge, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(allow.isError, false, JSON.stringify(allow));
    assert.equal(allow.content[0].text, 'PROTECTED-SERVICE-CONTENT\n');
    bridge.close();
    await bridge.closed;
  } finally {
    rig.core.stop();
  }
});

test('service client: a legacy-domain Core is a rejected downgrade, not a fallback', async () => {
  // The same Core shape without the trust-epoch signing strategy answers in the
  // legacy response domain. The service client must refuse it.
  const rig = await serviceRig({ signMode: 'legacy' });
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath() })({ sessionId, stageDir });
    const bridge = spawnBridge({ stageDir, env: { KAVACH_MANAGED: '1' } });
    rig.core.registerManagedSession({ pid: bridge.child.pid, roots: [rig.authorizedRoot] });
    const result = await fsRead(bridge, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /untrusted Core response|stale or non-epoch/);
    bridge.close();
    await bridge.closed;
  } finally {
    rig.core.stop();
  }
});

test('service client: legacy mode ignores a service configuration file (mutual exclusion)', async () => {
  // A genuinely legacy A1 Core. A config file exists, but the spawner marker
  // does not: this is the A1 path and it must not read the service trust.
  const rig = await serviceRig({ signMode: 'legacy' });
  try {
    const sessionId = crypto.randomBytes(16).toString('hex');
    const stageDir = stageDirFor(rig.tmp, sessionId);
    // A config file exists pointing at a dead endpoint; legacy mode must not
    // consult it at all.
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: path.join(rig.tmp, 'nonexistent.sock') })({ sessionId, stageDir });
    const bridge = spawnBridge({
      stageDir,
      env: {
        KAVACH_IPC_SOCKET: rig.core.ipcServer.getSocketPath(),
        KAVACH_CORE_PUBLIC_KEY: rig.core.responsePublicKey,
      },
    });
    rig.core.registerManagedSession({ pid: bridge.child.pid, roots: [rig.authorizedRoot] });
    const allow = await fsRead(bridge, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(allow.isError, false, JSON.stringify(allow));
    bridge.close();
    await bridge.closed;
  } finally {
    rig.core.stop();
  }
});

// ---- Suite 4: admission and launch integration ------------------------------

test('launch integration: request, spawner, report, ticket, exact binding, authorized session', async () => {
  const rig = await serviceRig();
  const stageRoot = path.join(rig.tmp, 'stage');
  fs.mkdirSync(stageRoot, { recursive: true });
  const spawned = [];
  // The launch adapter is the unprivileged stand-in for the root spawner: it
  // creates the child in user space and reports the kernel identity. The
  // privilege transition itself is not exercised here (see suite 1).
  const serviceUid = process.getuid();
  const listener = createSpawnerListener({
    socketPath: path.join(rig.tmp, 'spawner.sock'),
    serviceUid,
    stageRoot,
    peerIdentity: () => ({ uid: serviceUid, pid: process.pid, start: 1, ppid: 1 }),
    launch: async (request) => {
      const child = spawn(process.execPath, request.argv, {
        cwd: request.cwd,
        env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', KAVACH_MANAGED: '1' },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      spawnedChildren.add(child);
      spawned.push(child);
      const identity = processIdentity(child.pid, rig.core.peerAuth);
      return { child, identity: { uid: identity.uid, pid: identity.pid, start: identity.start }, clearTimer() {} };
    },
  });
  await listener.listen();
  try {
    rig.core.legacyChannel = false;
    rig.core.spawner = (request) => requestLaunch({
      socketPath: path.join(rig.tmp, 'spawner.sock'),
      request,
      ...fakeEndpoint(path.join(rig.tmp, 'spawner.sock')),
    });
    // The stage session needs the staged runtime (the src closure) before the
    // child starts, exactly as the stager provides it in production.
    const issueConfig = writeServiceClientConfig({
      anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath(),
    });
    rig.core.writeClientConfig = (loc) => {
      stageDirFor(rig.tmp, loc.sessionId);
      return issueConfig(loc);
    };
    rig.core.stageRoot = stageRoot;
    // The listener lives in this process with the Core; the distinct corePid
    // below is synthetic test data, the same way P1A.2 fixtures supply uids.
    rig.core.admissionFactory = (spawnerPid) => new ServiceAdmission({
      trust: { epoch: 1 }, coreUid: 499, corePid: process.pid + 1, // synthetic test identities, as in the P1A.2 fixtures
      agentUid: AGENT_UID, spawnerPid,
    });

    const launched = await rig.core.launchManagedSession({ roots: [rig.authorizedRoot] });
    assert.equal(launched.peer.uid, AGENT_UID);
    const bridge = {
      child: spawned[0],
      stdin: spawned[0].stdin,
    };
    // The bridge the spawner created connects with its kernel identity, and the
    // session the Core bound is the one it gets: this is the admission.
    const driver = spawnBridgeFor(spawned[0]);
    const allow = await fsRead(driver, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(allow.isError, false, JSON.stringify(allow));
    assert.equal(allow.content[0].text, 'PROTECTED-SERVICE-CONTENT\n');
    assert.ok(rig.core.managedSessionIds.has(launched.sessionId));
    bridge.child.kill('SIGKILL');
  } finally {
    await listener.close();
    rig.core.stop();
  }
});

// Drive an already-spawned child's MCP stdio (same shape as spawnBridge).
function spawnBridgeFor(child) {
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  return {
    child,
    stderr: () => stderr,
    call: (method, params) => new Promise((resolve, reject) => {
      const id = Math.floor(Math.random() * 1e9);
      const check = setInterval(() => {
        const lines = stdout.split('\n').filter((line) => line.trim().startsWith('{'));
        for (const line of lines) {
          const msg = JSON.parse(line);
          if (msg.id === id) {
            clearInterval(check);
            clearTimeout(timer);
            resolve(msg);
          }
        }
      }, 20);
      const timer = setTimeout(() => {
        clearInterval(check);
        reject(new Error(`mcp ${method} timed out; stderr=${stderr}`));
      }, 8000);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    }),
    close: () => { try { child.stdin.end(); } catch (_) { /* closed */ } },
  };
}

test('launch integration: a cross-paired child is never admitted', async () => {
  const rig = await serviceRig();
  const stageRoot = path.join(rig.tmp, 'stage');
  fs.mkdirSync(stageRoot, { recursive: true });
  const serviceUid = process.getuid();
  const decoy = spawn(process.execPath, ['-e', 'setTimeout(()=>{}, 60000)'], { stdio: 'ignore' });
  const listener = createSpawnerListener({
    socketPath: path.join(rig.tmp, 'spawner.sock'),
    serviceUid,
    stageRoot,
    peerIdentity: () => ({ uid: serviceUid, pid: process.pid, start: 1, ppid: 1 }),
    // The report names a different process than the child that will connect.
    launch: async () => {
      const identity = processIdentity(decoy.pid, rig.core.peerAuth);
      spawnedChildren.add(decoy);
      return {
        child: { kill() {} },
        identity: { uid: identity.uid, pid: identity.pid, start: identity.start },
        clearTimer() {},
      };
    },
  });
  await listener.listen();
  try {
    rig.core.spawner = (request) => requestLaunch({
      socketPath: path.join(rig.tmp, 'spawner.sock'),
      request,
      ...fakeEndpoint(path.join(rig.tmp, 'spawner.sock')),
    });
    rig.core.writeClientConfig = writeServiceClientConfig({
      anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath(),
    });
    rig.core.stageRoot = stageRoot;
    rig.core.admissionFactory = (spawnerPid) => new ServiceAdmission({
      trust: { epoch: 1 }, coreUid: 499, corePid: process.pid + 1, // synthetic test identities, as in the P1A.2 fixtures
      agentUid: AGENT_UID, spawnerPid,
    });
    const launched = await rig.core.launchManagedSession({ roots: [rig.authorizedRoot] });
    // A real bridge connects with its own kernel identity — which is not the
    // one the Core admitted. It must get no session.
    const realStage = stageDirFor(rig.tmp, launched.sessionId);
    writeServiceClientConfig({ anchor: rig.anchor, socketPath: rig.core.ipcServer.getSocketPath() })({
      sessionId: launched.sessionId, stageDir: realStage,
    });
    const real = spawn(process.execPath, ['src/native/kavach-mcp-serve.js', '--session', 'a'.repeat(32)], {
      cwd: realStage,
      env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', KAVACH_MANAGED: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    spawnedChildren.add(real);
    const driver = spawnBridgeFor(real);
    const result = await fsRead(driver, path.join(rig.authorizedRoot, 'secret.txt'));
    assert.equal(result.isError, true, JSON.stringify(result));
    assert.match(JSON.stringify(result), /denied|session/i);
    real.kill('SIGKILL');
    decoy.kill('SIGKILL');
  } finally {
    await listener.close();
    rig.core.stop();
  }
});

test('launch integration: a report that does not answer the request refuses the launch', async () => {
  const rig = await serviceRig();
  try {
    rig.core.spawner = async () => ({
      ok: true,
      report: {
        v: 1, launchRequestId: 'c'.repeat(32), ticket: 'a'.repeat(64),
        peer: { uid: AGENT_UID, pid: 4321, start: 5, ppid: 9 },
      },
    });
    rig.core.writeClientConfig = () => '/dev/null';
    rig.core.stageRoot = path.join(rig.tmp, 'stage');
    await assert.rejects(
      rig.core.launchManagedSession({ roots: [] }),
      /KAVACH_REPORT_MISMATCH/,
    );
  } finally {
    rig.core.stop();
  }
});

// ---- Suite 5: legacy channel isolation --------------------------------------

test('legacy isolation: service mode refuses every legacy frame', async () => {
  const rig = await serviceRig();
  try {
    rig.core.legacyChannel = false;
    const socket = net.createConnection(rig.core.ipcServer.getSocketPath());
    const answer = new Promise((resolve) => {
      let data = '';
      socket.on('data', (chunk) => {
        data += chunk;
        resolve(data);
      });
    });
    socket.write(`${JSON.stringify({
      requestId: 'legacy-1', psk: 'p1a4-test-psk-not-a-secret', method: 'health', params: {},
    })}\n`);
    const raw = await answer;
    socket.destroy();
    assert.match(raw, /KAVACH_LEGACY_DISABLED/);
  } finally {
    rig.core.stop();
  }
});

// ---- Suite 6: F-3 raw-output integrity --------------------------------------

test('F-3 regression: a final line larger than the pipe buffer arrives complete', async () => {
  const bytes = 200 * 1024;
  const child = spawn(process.execPath, [FIXTURE, '/nonexistent.sock', 'bigline', JSON.stringify({ bytes })], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env },
  });
  let stdout = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  const code = await new Promise((resolve) => child.on('close', resolve));
  assert.equal(code, 0);
  const lines = stdout.split('\n').filter((line) => line.trim().startsWith('{'));
  const parsed = lines.map((line) => JSON.parse(line)).find((entry) => entry.result && entry.result.padding !== undefined);
  assert.ok(parsed, `no result line in output: ${stdout.slice(0, 200)}`);
  assert.equal(parsed.result.padding.length, bytes, 'final line was truncated');
});
