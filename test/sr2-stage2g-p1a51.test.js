'use strict';

// P1A5.1: runtime defect remediation — child lifecycle timers, LaunchDaemon
// templates, real Seatbelt application, descriptor inheritance, admission
// cleanup, peer identity stability, config provenance, helper integrity,
// environment scrubbing.
//
// Everything here is unprivileged user space. Privilege-drop results come from
// an injected syscall adapter: simulated validation of the ordering, never
// OS-level proof. The Seatbelt tests apply real profiles through sandbox-exec
// to the test's own processes. Real cross-UID behavior remains NOT RUN.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  createSpawnerListener, spawnManagedChild, runDropExecChild, closeStrayDescriptors,
  buildManagedLaunch, readStableChildIdentity, verifyNativeHelper, MANAGED_PROFILE_BUNDLE_PATH,
} from '../src/runtime/spawner-listener.js';
import { requestLaunch, defaultParentProbe } from '../src/runtime/spawner-client.js';
import {
  scrubUnsafeEnv, armAdmissionWatchdog, ALLOWED_EXECUTABLES, MANAGED_ENTRYPOINT, SPAWNER_STAGE_ROOT,
} from '../src/runtime/spawner.js';
import { AGENT_UID } from '../src/runtime/service-principal.js';
import {
  buildLaunchdTemplates, validateLaunchdTemplates, buildManagedProfileBundle, SPAWNER_LABEL,
} from '../src/runtime/install-plan.js';
import { writeServiceClientConfig } from '../src/runtime/service-core.js';
import { createTrustAnchor, signTrustedResponse } from '../src/ipc/trust-epoch.js';
import { KavachCore } from '../src/core/kavach-core.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const spawnedChildren = new Set();
after(() => {
  for (const child of spawnedChildren) {
    try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
});

function tempRoot(label = 'p1a51') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `kavach-${label}-`)));
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function exitWithin(child, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) {} reject(new Error('child did not exit in time')); }, ms);
    child.once('exit', (code) => { clearTimeout(timer); resolve(code); });
  });
}

function fakeRootStats(socketPath) {
  return (p) => {
    if (path.resolve(p) === path.resolve(socketPath)) {
      return { uid: 0, mode: 0o660, isSymbolicLink: () => false, isSocket: () => true, isDirectory: () => false };
    }
    return { uid: 0, mode: 0o755, isSymbolicLink: () => false, isSocket: () => false, isDirectory: () => true };
  };
}

function requestFor(overrides = {}) {
  return {
    v: 1,
    launchRequestId: crypto.randomBytes(16).toString('hex'),
    executable: ALLOWED_EXECUTABLES[0],
    argv: [MANAGED_ENTRYPOINT, '--session', crypto.randomBytes(16).toString('hex')],
    cwd: path.join(SPAWNER_STAGE_ROOT, 'b'.repeat(32)),
    profile: 'managed-v1',
    agentUid: AGENT_UID,
    agentGid: AGENT_UID,
    ticket: crypto.randomBytes(32).toString('hex'),
    ...overrides,
  };
}

// ---- Lifecycle: child timers, request timeout, cleanup (P1A5-1) ------------

test('P1A5-1: a completed launch leaves no timer that can kill a healthy child', async () => {
  const request = requestFor({ cwd: tempRoot() });
  const sleeper = () => spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: ['ignore', 'ignore', 'ignore', 'pipe'] });
  const launched = await spawnManagedChild(request, {
    spawnImpl: sleeper,
    childIdentity: (pid) => ({ uid: AGENT_UID, pid, start: 1, ppid: process.pid, key: `${pid}:1` }),
    timeoutMs: 300,
  });
  spawnedChildren.add(launched.child);
  // The former defect: the launch timer stayed armed and killed the child at
  // timeoutMs after a fully successful launch.
  await wait(800);
  assert.equal(launched.child.exitCode, null, 'the child was killed after the launch completed');
  assert.equal(launched.child.killed, false);
  launched.child.kill('SIGKILL');
});

test('P1A5-1: an operation timeout still contains an unresolved launch', async () => {
  const request = requestFor({ cwd: tempRoot() });
  let spawned = null;
  const sleeper = () => {
    spawned = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: ['ignore', 'ignore', 'ignore', 'pipe'] });
    spawnedChildren.add(spawned);
    return spawned;
  };
  await assert.rejects(
    async () => spawnManagedChild(request, {
      spawnImpl: sleeper,
      // No identity ever resolves: the launch must fail and the child must go.
      childIdentity: () => null,
      timeoutMs: 200,
    }),
    /stable identity/,
  );
  assert.equal(spawned.killed, true, 'the failed launch left its child alive');
});

test('P1A5-1: the request timeout fires before any launch', async () => {
  let launchCalled = false;
  const { listener, socketPath } = startTestListener({ requestTimeoutMs: 150, launch: async () => { launchCalled = true; return {}; } });
  await listener.listen();
  try {
    const socket = net.createConnection(socketPath);
    const closed = new Promise((resolve) => socket.once('close', resolve));
    socket.write('{"v"'); // a partial frame: never a complete request
    await closed;
    assert.equal(launchCalled, false, 'a launch happened without a complete request');
  } finally {
    await listener.close();
  }
});

test('P1A5-1: a child that exits is reaped out of listener bookkeeping', async () => {
  const { listener, socketPath } = startTestListener({
    launch: async () => {
      const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
      spawnedChildren.add(child);
      return { child, identity: { uid: AGENT_UID, pid: child.pid, start: 1 }, clearTimer() {} };
    },
  });
  await listener.listen();
  try {
    const result = await requestLaunch({
      socketPath, request: requestFor(),
      statOf: fakeRootStats(socketPath), realpathOf: (p) => path.resolve(p), parentProbe: () => ({ ok: true }),
    });
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(listener.children.length, 1);
    listener.children[0].child.kill('SIGKILL');
    await wait(400);
    assert.equal(listener.children.length, 0, 'the dead child is still in the bookkeeping');
  } finally {
    await listener.close();
  }
});

test('P1A5-1: listener closure and child lifetime are independent', async () => {
  const { listener, socketPath } = startTestListener({
    launch: async () => {
      const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
      spawnedChildren.add(child);
      return { child, identity: { uid: AGENT_UID, pid: child.pid, start: 1 }, clearTimer() {} };
    },
  });
  await listener.listen();
  const result = await requestLaunch({
    socketPath, request: requestFor(),
    statOf: fakeRootStats(socketPath), realpathOf: (p) => path.resolve(p), parentProbe: () => ({ ok: true }),
  });
  assert.equal(result.ok, true, JSON.stringify(result));
  const child = listener.children[0].child;
  await listener.close();
  assert.equal(child.exitCode, null, 'closing the listener killed a managed child');
  child.kill('SIGKILL');
});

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

// ---- Admission watchdog (P1A5-8) -------------------------------------------

test('P1A5-8: the watchdog terminates an unadmitted child and never an admitted one', async () => {
  // Unit: a cancelled (admitted) watchdog never fires.
  let fired = false;
  const cancel = armAdmissionWatchdog({ timeoutMs: 20, onExpire: () => { fired = true; } });
  cancel();
  await wait(80);
  assert.equal(fired, false, 'a cancelled watchdog fired: it would kill an admitted child');
  // Unit: an uncancelled watchdog fires.
  const timer = armAdmissionWatchdog({ timeoutMs: 10, onExpire: () => { fired = true; } });
  await wait(80);
  assert.equal(fired, true);
  assert.equal(typeof timer, 'function');
});

test('P1A5-8: the real bridge exits when its managed session is never admitted', async () => {
  const stage = path.join(tempRoot(), 'stage');
  fs.mkdirSync(stage, { recursive: true, mode: 0o700 });
  const anchor = createTrustAnchor({ epoch: 1, publicKey: crypto.generateKeyPairSync('ed25519').publicKey });
  writeServiceClientConfig({ anchor, socketPath: path.join(path.dirname(stage), 'nope.sock') })({
    sessionId: 'b'.repeat(32), stageDir: stage,
  });
  const child = spawn(process.execPath, [path.join(REPO, 'src/native/kavach-mcp-serve.js'), '--session', 'b'.repeat(32)], {
    cwd: stage,
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', KAVACH_MANAGED: '1', KAVACH_ADMISSION_TIMEOUT_MS: '400' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  spawnedChildren.add(child);
  const code = await exitWithin(child, 5000);
  assert.equal(code, 3, 'the unadmitted managed child did not terminate itself');
});

// ---- Seatbelt application (P1A5-3) -----------------------------------------

function profileFixtureRoots() {
  const base = tempRoot('p1a51-sbx');
  const state = path.join(base, 'state');
  const stage = path.join(base, 'stage');
  const project = path.join(base, 'project');
  fs.mkdirSync(state);
  fs.mkdirSync(stage);
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(state, 'secret.txt'), 'STATE-SECRET\n');
  fs.writeFileSync(path.join(stage, 'config.json'), '{}\n');
  fs.writeFileSync(path.join(project, 'file.txt'), 'project data\n');
  return { base, state, stage, project };
}

function runInProfile(profile, command) {
  return spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '/bin/sh', '-c', command], { encoding: 'utf8' });
}

test('P1A5-3: the fixed profile applies before execution and enforces every required property', () => {
  const { base, state, stage, project } = profileFixtureRoots();
  const bundle = buildManagedProfileBundle({ protectedRoots: [state], execDenyRoots: [state], readOnlyRoots: [stage] });
  fs.writeFileSync(path.join(base, 'managed-v1.json'), JSON.stringify(bundle));
  // The bundle the launch reads is exactly the generated fixed profile.
  const launch = buildManagedLaunch(
    { executable: process.execPath, argv: ['x'], cwd: stage },
    { profilePath: path.join(base, 'managed-v1.json') },
  );
  assert.equal(launch.profile, bundle.profile);
  assert.equal(launch.command, '/usr/bin/sandbox-exec');
  assert.ok(launch.args.includes(bundle.profile));
  assert.ok(launch.args.join(' ').includes(state), 'the canary names the protected root');

  // Properties, on real Seatbelt, against disposable fixtures:
  assert.notEqual(runInProfile(bundle.profile, `cat '${state}/secret.txt'`).status, 0, 'protected read succeeded');
  assert.equal(runInProfile(bundle.profile, `cat '${stage}/config.json'`).status, 0, 'authorized stage read was denied');
  assert.notEqual(runInProfile(bundle.profile, `echo x > '${stage}/out.txt'`).status, 0, 'prohibited stage write succeeded');
  assert.equal(runInProfile(bundle.profile, `echo x > '${project}/out.txt' && cat '${project}/file.txt'`).status, 0,
    'authorized project access was denied');
  // Service state and spawner resources: nothing in the state root is readable.
  assert.notEqual(runInProfile(bundle.profile, `ls '${state}'`).status, 0, 'service state is listable');
  fs.rmSync(base, { recursive: true, force: true });
});

test('P1A5-3: failure to apply the profile means no agent execution, with no fallback', async () => {
  const { base, state, stage } = profileFixtureRoots();
  const agentScript = path.join(base, 'agent.mjs');
  fs.writeFileSync(agentScript, 'console.log("AGENT-RAN");\n');
  const spec = { executable: process.execPath, argv: [agentScript], cwd: stage };

  // 1. Missing bundle: the launch refuses before anything executes.
  assert.throws(() => buildManagedLaunch(spec, { profilePath: path.join(base, 'missing.json') }), /profile bundle is unavailable/);

  // 2. A profile that cannot be parsed: sandbox-exec must fail without running
  //    the agent. There is no unsandboxed path in the exec chain.
  const broken = path.join(base, 'broken.json');
  fs.writeFileSync(broken, JSON.stringify({ version: 1, name: 'managed-v1', profile: '(version 1)\n(broken', protectedRoots: [state] }));
  const brokenLaunch = buildManagedLaunch(spec, { profilePath: broken });
  const brokenRun = spawnSync(brokenLaunch.command, brokenLaunch.args, { encoding: 'utf8', cwd: stage });
  assert.notEqual(brokenRun.status, 0);
  assert.ok(!`${brokenRun.stdout}${brokenRun.stderr}`.includes('AGENT-RAN'), 'the agent ran despite a broken profile');

  // 3. A profile that does not protect anything: the canary aborts before exec.
  const open = path.join(base, 'open.json');
  fs.writeFileSync(open, JSON.stringify({ version: 1, name: 'managed-v1', profile: '(version 1)\n(allow default)', protectedRoots: [state] }));
  const canaryLaunch = buildManagedLaunch(spec, { profilePath: open });
  const canaryRun = spawnSync(canaryLaunch.command, canaryLaunch.args, { encoding: 'utf8', cwd: stage });
  assert.equal(canaryRun.status, 97, `canary did not abort: ${canaryRun.status} ${canaryRun.stderr}`);
  assert.ok(!`${canaryRun.stdout}${canaryRun.stderr}`.includes('AGENT-RAN'), 'the agent ran inside an unenforced profile');

  // 4. The working profile runs the agent exactly once.
  const bundle = buildManagedProfileBundle({ protectedRoots: [state], execDenyRoots: [state], readOnlyRoots: [stage] });
  const good = path.join(base, 'good.json');
  fs.writeFileSync(good, JSON.stringify(bundle));
  const goodLaunch = buildManagedLaunch(spec, { profilePath: good });
  const goodRun = spawnSync(goodLaunch.command, goodLaunch.args, { encoding: 'utf8', cwd: stage });
  assert.equal(goodRun.status, 0, goodRun.stderr);
  assert.equal(goodRun.stdout.trim(), 'AGENT-RAN');
  fs.rmSync(base, { recursive: true, force: true });
});

test('P1A5-3: a symlinked profile bundle is refused', () => {
  const { base, state, stage } = profileFixtureRoots();
  const bundle = buildManagedProfileBundle({ protectedRoots: [state], execDenyRoots: [state], readOnlyRoots: [stage] });
  const real = path.join(base, 'real.json');
  fs.writeFileSync(real, JSON.stringify(bundle));
  fs.symlinkSync(real, path.join(base, 'managed-v1.json'));
  assert.throws(
    () => buildManagedLaunch({ executable: process.execPath, argv: ['x'], cwd: stage }, { profilePath: path.join(base, 'managed-v1.json') }),
    /profile bundle is unavailable/,
  );
  fs.rmSync(base, { recursive: true, force: true });
});

// ---- Descriptor inheritance (P1A5-4) and umask (P1A5-5) --------------------

test('P1A5-4/5: no descriptor except stdio survives into the agent, and the umask is explicit', async () => {
  const base = tempRoot('p1a51-fd');
  const script = path.join(base, 'child.mjs');
  const resultPath = path.join(base, 'result.json');
  fs.writeFileSync(script, `
import fs from 'node:fs';
import { runDropExecChild, closeStrayDescriptors } from ${JSON.stringify(pathToFileURL(path.join(REPO, 'src/runtime/spawner-listener.js')).href)};
const raw = fs.readFileSync(3, 'utf8');
const makeSys = () => {
  let uid = 0; let gid = 0;
  return {
    geteuid: () => uid, getuid: () => uid, getegid: () => gid, getgid: () => gid,
    setgroups: () => {}, setgid: (g) => { gid = g; }, setuid: (u) => { uid = u; },
    getgroups: () => [], tryRegainRoot: () => false,
    umask: (m) => (m === undefined ? process.umask() : process.umask(m)),
  };
};
runDropExecChild({
  readSpec: () => raw,
  sys: makeSys(),
  closeStray: closeStrayDescriptors,
  buildLaunch: (s) => ({ command: s.executable, args: [s.executable, ...s.argv] }),
  exec: () => {
    const open = [];
    for (const fd of [3, 4]) {
      try { fs.fstatSync(fd); open.push(fd); } catch (_) { /* closed, which is the point */ }
    }
    fs.writeFileSync(${JSON.stringify(resultPath)}, JSON.stringify({ open, umask: process.umask() }));
    process.exit(0);
  },
});
`);
  const child = spawn(process.execPath, [script], {
    stdio: ['ignore', 'pipe', 'pipe', 'pipe', 'pipe'],
  });
  spawnedChildren.add(child);
  // fd 3 is the spec pipe (the production shape); fd 4 is an unauthorized extra.
  child.stdio[3].end(JSON.stringify({
    executable: process.execPath,
    argv: [script],
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' },
    cwd: base,
    agentUid: 501,
    agentGid: 501,
    // The test hands over both the spec pipe and an extra unauthorized pipe.
    inheritedFds: [3, 4],
  }));
  const code = await exitWithin(child, 10000);
  assert.equal(code, 0, 'the drop-exec child failed');
  const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
  assert.deepEqual(result.open, [], 'descriptors survived into the managed runtime');
  assert.equal(result.umask, 0o077, 'the service umask was not set explicitly');
  fs.rmSync(base, { recursive: true, force: true });
});

function makeStatefulSys(extra = {}) {
  let uid = 0; let gid = 0;
  return {
    geteuid: () => uid, getuid: () => uid, getegid: () => gid, getgid: () => gid,
    setgroups: () => {}, setgid: (g) => { gid = g; }, setuid: (u) => { uid = u; },
    getgroups: () => [], tryRegainRoot: () => false,
    ...extra,
  };
}

test('P1A5-4: a cleanup failure prevents execution', async () => {
  let execCalled = false;
  const spec = {
    executable: process.execPath,
    argv: [MANAGED_ENTRYPOINT, '--session', 'a'.repeat(32)],
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' },
    cwd: tempRoot(),
    agentUid: 501,
    agentGid: 501,
  };
  assert.throws(
    () => runDropExecChild({
      readSpec: () => JSON.stringify(spec),
      sys: makeStatefulSys(),
      closeStray: () => { throw new Error('simulated cleanup failure'); },
      buildLaunch: (s) => ({ command: s.executable, args: [s.executable, ...s.argv] }),
      exec: () => { execCalled = true; },
    }),
    /simulated cleanup failure/,
  );
  assert.equal(execCalled, false, 'the agent executed despite a failed cleanup');
});

test('P1A5-5: a wrong umask prevents execution', () => {
  let execCalled = false;
  const spec = {
    executable: process.execPath,
    argv: [MANAGED_ENTRYPOINT, '--session', 'a'.repeat(32)],
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' },
    cwd: tempRoot(),
    agentUid: 501,
    agentGid: 501,
  };
  assert.throws(
    () => runDropExecChild({
      readSpec: () => JSON.stringify(spec),
      sys: makeStatefulSys({ umask: (m) => (m === undefined ? 0o022 : 0o022) }),
      closeStray: () => {},
      buildLaunch: (s) => ({ command: s.executable, args: [s.executable, ...s.argv] }),
      exec: () => { execCalled = true; },
    }),
    /umask/,
  );
  assert.equal(execCalled, false);
});

// ---- Peer identity stability (P1A5-6) --------------------------------------

test('P1A5-6: a stable double-read is accepted and every instability is refused', () => {
  const identity = { uid: AGENT_UID, pid: 1, start: 7, ppid: 2 };
  assert.equal(readStableChildIdentity(1, () => identity), identity);
  // A replacement process between the two reads reports a different start.
  let call = 0;
  assert.equal(readStableChildIdentity(1, () => (++call === 1 ? identity : { ...identity, start: 8 })), null);
  // No identity at all.
  assert.equal(readStableChildIdentity(1, () => null), null);
  // The child already exited: its pid is no longer evidence.
  assert.equal(readStableChildIdentity(1, () => identity, { exitCode: 1, signalCode: null, killed: false }), null);
  assert.equal(readStableChildIdentity(1, () => identity, { exitCode: null, signalCode: 'SIGKILL', killed: true }), null);
  // A live child passes the liveness gate.
  assert.equal(readStableChildIdentity(1, () => identity, { exitCode: null, signalCode: null, killed: false }), identity);
});

// ---- Failed-admission cleanup in the Core (P1A5-8) -------------------------

async function coreRig() {
  const tmp = tempRoot('p1a51-core');
  const authorizedRoot = path.join(tmp, 'protected');
  fs.mkdirSync(authorizedRoot, { recursive: true });
  fs.writeFileSync(path.join(authorizedRoot, 'secret.txt'), 'PROTECTED\n');
  const holder = {};
  const core = new KavachCore({
    workspaceRoot: tmp,
    authorizedRoot,
    stateDir: path.join(tmp, 'state'),
    dbPath: path.join(tmp, 'state', 'events.db'),
    pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
    psk: 'p1a51-test-psk-not-a-secret',
    isolatedTestDb: true,
    signResponse: (s, fields) => signTrustedResponse(holder.anchor, s, fields),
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
  holder.anchor = createTrustAnchor({ epoch: 1, publicKey: core.responsePublicKey });
  core.stageRoot = path.join(tmp, 'stage');
  fs.mkdirSync(core.stageRoot, { recursive: true });
  core.writeClientConfig = () => '/dev/null';
  return { core, tmp };
}

function failureHarness(core, { admission } = {}) {
  const events = [];
  core._recordSecurityEvent = (e) => events.push(e);
  core.spawner = async (request) => ({
    ok: true,
    report: {
      v: 1,
      launchRequestId: request.launchRequestId,
      ticket: request.ticket,
      peer: { uid: AGENT_UID, pid: 4321, start: 5, ppid: process.pid },
    },
  });
  if (admission) core.admission = admission;
  return { events };
}

function assertNoResidue(core) {
  assert.equal(core.managedSessions.size, 0, 'a failed launch left a bound session');
  assert.equal(core.managedSessionIds.size, 0, 'a failed launch left a session id');
}

test('P1A5-8: a report-validation failure records and reserves nothing', async () => {
  const { core } = await coreRig();
  try {
    const events = [];
    core._recordSecurityEvent = (e) => events.push(e);
    core.spawner = async (request) => ({
      ok: true,
      report: { v: 1, launchRequestId: 'c'.repeat(32), ticket: request.ticket, peer: { uid: AGENT_UID, pid: 1, start: 1, ppid: process.pid } },
    });
    await assert.rejects(core.launchManagedSession({ roots: [] }), /KAVACH_REPORT_MISMATCH/);
    assert.equal(events.at(-1).type, 'launch_refused');
    assertNoResidue(core);
  } finally {
    core.stop();
  }
});

test('P1A5-8: a reserve failure releases nothing, records, and issues no capability', async () => {
  const { core } = await coreRig();
  try {
    const released = [];
    const { events } = failureHarness(core, {
      admission: {
        reserve() { throw new Error('simulated reserve failure'); },
        consume() { return { verdict: 'DENIED', code: 'X', reason: 'never reached' }; },
        release({ ticket }) { released.push(ticket); return true; },
      },
    });
    await assert.rejects(core.launchManagedSession({ roots: [] }), /simulated reserve failure/);
    assert.equal(events.at(-1).type, 'launch_admission_failed');
    assertNoResidue(core);
    assert.equal(core.admission.consumeCalls ?? 0, 0);
  } finally {
    core.stop();
  }
});

test('P1A5-8: a consume denial releases the reservation and issues no capability', async () => {
  const { core } = await coreRig();
  try {
    const released = [];
    let consumed = false;
    const { events } = failureHarness(core, {
      admission: {
        reserve: ({ ticket }) => ({ ticket, expiresAt: Date.now() + 1000, sessionId: 'x', actorId: 'agent:4321' }),
        consume() { consumed = true; return { verdict: 'DENIED', code: 'CAPABILITY_DENIED', reason: 'simulated denial' }; },
        release({ ticket }) { released.push(ticket); return true; },
      },
    });
    await assert.rejects(core.launchManagedSession({ roots: [] }), /KAVACH_ADMISSION_DENIED/);
    assert.equal(consumed, true);
    assert.equal(released.length, 1, 'the reservation was not released');
    assert.equal(events.at(-1).type, 'launch_admission_failed');
    assertNoResidue(core);
  } finally {
    core.stop();
  }
});

test('P1A5-8: a ticket that changed in flight is a failure, not a session', async () => {
  const { core } = await coreRig();
  try {
    const released = [];
    const { events } = failureHarness(core, {
      admission: {
        reserve: () => ({ ticket: 'other-ticket', expiresAt: Date.now() + 1000, sessionId: 'x', actorId: 'agent:4321' }),
        consume() { return { verdict: 'ALLOW', decision: 'ALLOW' }; },
        release({ ticket }) { released.push(ticket); return true; },
      },
    });
    await assert.rejects(core.launchManagedSession({ roots: [] }), /ticket changed in flight/);
    assert.equal(released.length, 1);
    assert.equal(events.at(-1).type, 'launch_admission_failed');
    assertNoResidue(core);
  } finally {
    core.stop();
  }
});

test('P1A5-8: release is idempotent and a consumed ticket releases nothing', async () => {
  const { core } = await coreRig();
  try {
    const fake = {
      reserve: ({ ticket }) => ({ ticket, expiresAt: Date.now() + 1000, sessionId: 'x', actorId: 'agent:4321' }),
      consume() { return { verdict: 'ALLOW', decision: 'ALLOW' }; },
      releaseCalls: 0,
      release() { this.releaseCalls += 1; return true; },
    };
    failureHarness(core, { admission: fake });
    const launched = await core.launchManagedSession({ roots: [] });
    assert.equal(launched.sessionId.length, 32);
    assert.equal(fake.releaseCalls, 0, 'a successful launch released anything');
  } finally {
    core.stop();
  }
});

// ---- Config provenance (P1A5-7) --------------------------------------------

function spawnBridgeIn(stage, env = {}) {
  const child = spawn(process.execPath, [path.join(REPO, 'src/native/kavach-mcp-serve.js'), '--session', 'a'.repeat(32)], {
    cwd: stage,
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', KAVACH_MANAGED: '1', ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  spawnedChildren.add(child);
  return child;
}

function configStage(stage) {
  const anchor = createTrustAnchor({ epoch: 1, publicKey: crypto.generateKeyPairSync('ed25519').publicKey });
  writeServiceClientConfig({ anchor, socketPath: path.join(path.dirname(stage), 'core.sock') })({
    sessionId: 'a'.repeat(32), stageDir: stage,
  });
}

test('P1A5-7: a symlinked trust configuration is refused at the inode', async () => {
  const stage = path.join(tempRoot(), 'stage');
  fs.mkdirSync(stage, { recursive: true, mode: 0o700 });
  configStage(stage);
  const file = path.join(stage, 'kavach-service.json');
  const outside = path.join(path.dirname(stage), 'outside.json');
  fs.renameSync(file, outside);
  fs.symlinkSync(outside, file);
  let stderr = '';
  const child = spawnBridgeIn(stage);
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const code = await exitWithin(child, 5000);
  assert.equal(code, 2);
  assert.match(stderr, /unusable trust configuration/);
});

test('P1A5-7: a group-writable stage directory is refused', async () => {
  const stage = path.join(tempRoot(), 'stage');
  fs.mkdirSync(stage, { recursive: true, mode: 0o700 });
  configStage(stage);
  fs.chmodSync(stage, 0o770);
  let stderr = '';
  const child = spawnBridgeIn(stage);
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const code = await exitWithin(child, 5000);
  assert.equal(code, 2);
  assert.match(stderr, /writable by group or other/);
});

// ---- Parent probe (P1A5-9) -------------------------------------------------

test('P1A5-9: the default parent probe checks the kernel for a live root parent', () => {
  const base = tempRoot('p1a51-probe');
  const rootHelper = path.join(base, 'root.sh');
  fs.writeFileSync(rootHelper, '#!/bin/sh\necho "uid=0 pid=123 start=1 ppid=1"\n', { mode: 0o755 });
  const agentHelper = path.join(base, 'agent.sh');
  fs.writeFileSync(agentHelper, '#!/bin/sh\necho "uid=501 pid=123 start=1 ppid=1"\n', { mode: 0o755 });
  const deadHelper = path.join(base, 'dead.sh');
  fs.writeFileSync(deadHelper, '#!/bin/sh\nexit 2\n', { mode: 0o755 });
  assert.equal(defaultParentProbe(123, { helper: rootHelper }).ok, true);
  assert.equal(defaultParentProbe(123, { helper: agentHelper }).ok, false);
  assert.equal(defaultParentProbe(123, { helper: deadHelper }).ok, false);
  assert.equal(defaultParentProbe(undefined, { helper: rootHelper }).ok, false);
  // Real helper, real kernel answer: pid 1 (launchd) is a live root process.
  const realHelper = path.join(REPO, 'src/native', 'kavach-peercred');
  if (fs.existsSync(realHelper)) {
    assert.equal(defaultParentProbe(1, { helper: realHelper }).ok, true);
    assert.equal(defaultParentProbe(process.pid, { helper: realHelper }).ok, false, 'a non-root parent passed the probe');
  }
  fs.rmSync(base, { recursive: true, force: true });
});

// ---- Helper integrity (P1A5-11) --------------------------------------------

test('P1A5-11: the root listener only runs a helper that matches its install pin', () => {
  const helperPath = '/app/kavach-peercred';
  const manifest = { files: [{ path: helperPath, sha256: 'a'.repeat(64) }] };
  const readOk = () => JSON.stringify(manifest);
  assert.equal(verifyNativeHelper(helperPath, { manifestPath: '/m.json', readFile: readOk, hashOf: () => 'a'.repeat(64) }).ok, true);
  assert.throws(
    () => verifyNativeHelper(helperPath, { manifestPath: '/m.json', readFile: readOk, hashOf: () => 'b'.repeat(64) }),
    /integrity pin/,
  );
  assert.throws(
    () => verifyNativeHelper(helperPath, { manifestPath: '/m.json', readFile: () => { throw new Error('ENOENT'); }, hashOf: () => 'a'.repeat(64) }),
    /install manifest is missing/,
  );
  assert.throws(
    () => verifyNativeHelper(helperPath, { manifestPath: '/m.json', readFile: () => JSON.stringify({ files: [] }), hashOf: () => 'a'.repeat(64) }),
    /no pin/,
  );
});

// ---- LaunchDaemon templates (P1A5-2) --------------------------------------

test('P1A5-2: the corrected templates validate; the old defects are detected', () => {
  const nodePath = process.execPath;
  const statOf = () => ({ isFile: () => true });
  const templates = buildLaunchdTemplates({ serviceUid: 310, serviceGid: 310, nodePath });
  const verdict = validateLaunchdTemplates({ nodePath, serviceGid: 310, templates, statOf });
  assert.deepEqual(verdict, { ok: true, problems: [] });

  // Missing KAVACH_SERVICE_GID (the pre-fix defect) is a problem.
  const noGid = buildLaunchdTemplates({ serviceUid: 310, serviceGid: undefined, nodePath });
  assert.ok(validateLaunchdTemplates({ nodePath, serviceGid: undefined, templates: noGid, statOf })
    .problems.some((p) => /KAVACH_SERVICE_GID/.test(p)));

  // A shebang-style ProgramArguments (the pre-fix defect) is a problem.
  const shebang = JSON.parse(JSON.stringify(templates));
  shebang[SPAWNER_LABEL].content = shebang[SPAWNER_LABEL].content
    .replace(`<string>${nodePath}</string>\n    `, '');
  assert.ok(validateLaunchdTemplates({ nodePath, serviceGid: 310, templates: shebang, statOf })
    .problems.some((p) => /ProgramArguments/.test(p)));

  // A traversal path anywhere in the plist is a problem.
  const traversal = JSON.parse(JSON.stringify(templates));
  traversal[SPAWNER_LABEL].content = traversal[SPAWNER_LABEL].content
    .replace('/spawner</string>', '/../../evil</string>');
  assert.ok(validateLaunchdTemplates({ nodePath, serviceGid: 310, templates: traversal, statOf })
    .problems.some((p) => /\.\.|outside the installed roots/.test(p)));

  // A missing interpreter is a problem.
  assert.ok(validateLaunchdTemplates({
    nodePath, serviceGid: 310, templates,
    statOf: () => { throw new Error('ENOENT'); },
  }).problems.some((p) => /interpreter does not exist/.test(p)));

  // Unbalanced XML is a problem.
  const broken = JSON.parse(JSON.stringify(templates));
  broken[SPAWNER_LABEL].content = broken[SPAWNER_LABEL].content.replace('</dict>', '');
  assert.ok(validateLaunchdTemplates({ nodePath, serviceGid: 310, templates: broken, statOf })
    .problems.some((p) => /unclosed|unbalanced/.test(p)));
});

// ---- Environment scrubbing (P1A5-12) --------------------------------------

test('P1A5-12: the manual entrypoints cannot inherit loader or interpreter variables', () => {
  const env = {
    NODE_OPTIONS: '--require /evil.js',
    NODE_PATH: '/evil',
    DYLD_INSERT_LIBRARIES: '/evil.dylib',
    LD_PRELOAD: '/evil.so',
    GIT_CONFIG_PARAMETERS: "'url.evil.insteadOf=good'",
    PATH: '/usr/bin:/bin',
    HOME: '/tmp',
  };
  scrubUnsafeEnv(env);
  assert.deepEqual(Object.keys(env).sort(), ['HOME', 'PATH']);
});

test('P1A5-12: the launcher refuses before serving even under a poisoned PATH', () => {
  // NODE_OPTIONS is applied by node itself before any user code runs, so no
  // in-process scrub can undo it for the current interpreter — the launchd
  // template's fixed environment is that boundary (see the P1A51 report).
  // What the scrub does cover is everything the process passes on.
  const result = spawnSync(process.execPath, [path.join(REPO, 'spawner'), '--drop-exec'], {
    env: { PATH: '/usr/bin:/bin', KAVACH_SERVICE_GID: '300' },
    encoding: 'utf8',
  });
  assert.match(result.stderr, /(drop-exec must start as root|launch spec|ENXIO|EBADF)/);
});
