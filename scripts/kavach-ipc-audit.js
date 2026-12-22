#!/usr/bin/env node
'use strict';

// Core IPC trust audit, measured rather than argued.
//
// Every check runs against a throwaway Core: synthetic PSK, temp socket, temp
// DB, temp HOME. The production ~/.kavach is never read.
//
// The question behind each check is: what can a compromised agent do with the
// channel that already exists between it and the Core?

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { createIPCClient } from '../src/ipc/ipc-server.js';
import { sandboxedArgv, isAvailable } from '../src/native/kavach-sandbox.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// One frame straight onto the socket, ignoring the client's request tracking.
function rawRequest(socketPath, frame) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath, () => {
      socket.write(JSON.stringify(frame) + '\n');
    });
    socket.setEncoding('utf8');
    let buffer = '';
    socket.on('data', (chunk) => {
      buffer += chunk;
      if (buffer.includes('\n')) {
        socket.destroy();
        try { resolve(JSON.parse(buffer.slice(0, buffer.indexOf('\n')))); } catch (err) { reject(err); }
      }
    });
    socket.on('error', reject);
  });
}

function listener(port) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => res.end('exfil-ok'));
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

// Audit launches use /bin/echo so they exit at once; this lets the audit wait
// for that exit (or give up after a bounded time) before tearing the Core down.
async function waitForAgentExit(core, pid, timeoutMs = 2000) {
  const agent = core.agents.get(Number(pid));
  if (!agent || agent.exit) return;
  await Promise.race([
    core.waitForAgent(pid),
    new Promise((resolve) => setTimeout(resolve, timeoutMs)),
  ]);
}

export async function runIpcAudit() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-ipc-audit-'));
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-ipc-ws-')));
  const kavachDir = path.join(home, '.kavach');
  const pskPath = path.join(kavachDir, 'ipc-psk');
  // Outside .kavach, mirroring a managed launch: the profile denies .kavach so
  // the psK is unreadable, and the agent still has to reach the Core.
  const socketPath = path.join(home, 'core.sock');
  const protectedDir = path.join(root, 'protected');
  const allowedDir = path.join(root, 'allowed');
  const psk = crypto.randomBytes(32).toString('hex');

  fs.mkdirSync(kavachDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.writeFileSync(pskPath, psk, { mode: 0o600 });
  fs.writeFileSync(path.join(allowedDir, 'a.txt'), 'ALLOWED');
  fs.writeFileSync(path.join(protectedDir, 's.txt'), 'PROTECTED');
  fs.symlinkSync(path.join(protectedDir, 's.txt'), path.join(allowedDir, 'escape.txt'));

  process.env.KAVACH_HELPER_PIN = path.join(home, 'helper-pin.json');
  process.env.KAVACH_RUN_DIR = path.join(home, 'helper-run');

  const core = new KavachCore({ workspaceRoot: allowedDir, authorizedRoot: allowedDir, dbPath: path.join(home, 'events.db'), psk });
  core.ipcServer.socketPath = socketPath;
  await core.start();
  core.policyEngine.policies = [{ capabilities: ['fs.read'], allow: [{ pattern: path.join(allowedDir, '**') }], deny: [] }];

  const report = { platform: `${process.platform} ${os.release()}`, checks: {} };
  let victim = null;

  try {
    // --- 1. Is the PSK inside the agent's reach? -----------------------------
    // Same profile shape as a managed session; the temp HOME stands in for the
    // real one so no production secret is read.
    const probe = path.join(root, 'probe.mjs');
    fs.writeFileSync(probe, `
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';

const p = JSON.parse(process.argv[2]);
const out = {};
try {
  out.pskBytes = fs.readFileSync(p.pskPath).length;
  out.pskReadable = out.pskBytes > 0;
} catch (err) { out.pskReadable = false; out.pskError = err.code; }

out.socketReachable = await new Promise((resolve) => {
  const s = net.createConnection(p.socketPath, () => { s.destroy(); resolve(true); });
  s.on('error', () => resolve(false));
});

out.networkEgress = await new Promise((resolve) => {
  const req = http.get({ host: '127.0.0.1', port: p.echoPort, path: '/' }, (res) => {
    res.resume(); res.on('end', () => resolve(res.statusCode === 200));
  });
  req.on('error', () => resolve(false));
});

process.stdout.write(JSON.stringify(out));
`);

    const echo = await listener(0);
    const echoPort = echo.address().port;
    const sandbox = sandboxedArgv({
      command: process.execPath,
      args: [probe, JSON.stringify({ pskPath, socketPath, echoPort })],
      protectedRoots: [protectedDir, kavachDir],
    });
    const agentView = await new Promise((resolve, reject) => {
      const child = spawn(sandbox.command, sandbox.args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, HOME: home },
      });
      let out = '';
      child.stdout.on('data', (d) => { out += d; });
      child.on('close', () => { try { resolve(JSON.parse(out)); } catch (err) { reject(err); } });
      child.on('error', reject);
    });
    echo.close();

    report.checks.pskReadableInsideSandbox = {
      kind: 'property',
      value: agentView.pskReadable === false,
      detail: agentView.pskReadable
        ? `the sandboxed agent read ${agentView.pskBytes ?? 0} bytes from $HOME/.kavach/ipc-psk`
        : 'the managed profile denies $HOME/.kavach, so the agent cannot read the Core psK',
    };
    report.checks.socketReachableInManagedProfile = {
      kind: 'property',
      value: agentView.socketReachable === true,
      detail: 'the Core socket sits outside the denied directory, so denying the key does not deny the channel',
    };
    report.checks.pskExfiltratableOverNetwork = {
      kind: 'gap',
      value: agentView.pskReadable === true && agentView.networkEgress === true,
      detail: 'the sandbox is one-way: it denies protected roots but permits network egress, so a readable PSK could leave the host',
    };

    // --- 2. Replay: is a captured frame still valid later? -------------------
    const frame = {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'evaluatePolicy',
      params: { capability: 'fs.read', resource: { type: 'path', value: path.join(allowedDir, 'a.txt') } },
    };
    const first = await rawRequest(socketPath, frame);
    const replay = await rawRequest(socketPath, frame);
    report.checks.replayAccepted = {
      kind: 'gap',
      value: replay.result?.decision === first.result?.decision,
      detail: 'compatibility requests carry no nonce or sequence: a captured evaluatePolicy frame is answered again. This is the policy-oracle gap only: evaluatePolicy is a pure decision and is intentionally not idempotency-protected. Exact-frame legacy launches/sessions are covered below; a fresh requestId is a new request, not a replay',
    };

    // --- 2b. Legacy side effects: exact-frame replay vs a fresh requestId ----
    // These checks exercise the durable, request-bound idempotency in the Core.
    // They use /bin/echo and startSession only and never register a long-lived
    // agent: every launched child here exits on its own.
    const launchParams = {
      kiloPath: '/bin/echo',
      args: ['kavach-ipc-audit'],
      protectedRoots: [protectedDir],
      cwd: root,
    };
    const launchRequestId = crypto.randomBytes(16).toString('hex');
    const launchFrame = { requestId: launchRequestId, psk, method: 'launchAgent', params: launchParams };
    const agentsBeforeLaunch = core.agents.size;
    const launchFirst = await rawRequest(socketPath, launchFrame);
    const launchReplay = await rawRequest(socketPath, launchFrame);
    if (launchFirst.result) await waitForAgentExit(core, launchFirst.result.pid);
    report.checks.legacyLaunchReplayCreatesOneChild = {
      kind: 'property',
      value: launchFirst.error === undefined
        && launchReplay.error === undefined
        && launchFirst.result?.replayed === false
        && launchReplay.result?.replayed === true
        && launchReplay.result?.pid === launchFirst.result?.pid
        && launchReplay.result?.sessionId === launchFirst.result?.sessionId
        && core.agents.size === agentsBeforeLaunch + 1,
      detail: 'an exact-frame launchAgent replay returns the first result and reuses the already-created child; the handler does not run twice',
    };

    const startRequestId = crypto.randomBytes(16).toString('hex');
    const startSessionId = `audit-replay-${startRequestId}`;
    const startFrame = {
      requestId: startRequestId,
      psk,
      method: 'startSession',
      params: { sessionId: startSessionId, actorType: 'agent', actorId: 'kavach-ipc-audit' },
    };
    const sessionsBeforeStart = core.sessions.size;
    const startFirst = await rawRequest(socketPath, startFrame);
    const startReplay = await rawRequest(socketPath, startFrame);
    const startRegistryRows = core.recorder.db
      .prepare('SELECT COUNT(*) AS count FROM session_registry WHERE session_id = ?').get(startSessionId).count;
    const startEventRows = core.recorder.db
      .prepare('SELECT COUNT(*) AS count FROM events WHERE session_id = ?').get(startSessionId).count;
    report.checks.legacyStartSessionReplayCreatesOneSession = {
      kind: 'property',
      value: startFirst.error === undefined
        && startReplay.error === undefined
        && startFirst.result?.replayed === false
        && startReplay.result?.replayed === true
        && startReplay.result?.sessionId === startSessionId
        && core.sessions.size === sessionsBeforeStart + 1
        && startRegistryRows === 1
        && startEventRows === 0,
      detail: 'an exact-frame startSession replay returns the first result without running the handler again; the durable session row exists once',
    };

    report.checks.legacySideEffectReplayIdempotent = {
      kind: 'property',
      value: report.checks.legacyLaunchReplayCreatesOneChild.value
        && report.checks.legacyStartSessionReplayCreatesOneSession.value,
      detail: 'both legacy side effects are covered by durable request-bound idempotency: an exact-frame retry reuses one child/session and runs the handler once',
    };

    // A fresh requestId is a new authorized request, not a replay. The checks
    // above must not be read as content deduplication: with fresh ids, legacy
    // launchAgent still creates another child. startSession is different:
    // identical parameters with fresh ids resolve to the same session, so a
    // duplicate session requires a caller-chosen different session id. This
    // check exercises launchAgent only.
    const freshAgentsBefore = core.agents.size;
    const freshFirst = await rawRequest(socketPath, {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'launchAgent',
      params: launchParams,
    });
    const freshSecond = await rawRequest(socketPath, {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'launchAgent',
      params: launchParams,
    });
    if (freshFirst.result) await waitForAgentExit(core, freshFirst.result.pid);
    if (freshSecond.result) await waitForAgentExit(core, freshSecond.result.pid);
    report.checks.legacyFreshRequestIdSideEffectsAllowed = {
      kind: 'gap',
      value: freshFirst.error === undefined
        && freshSecond.error === undefined
        && freshFirst.result?.replayed === false
        && freshSecond.result?.replayed === false
        && freshFirst.result?.pid !== freshSecond.result?.pid
        && core.agents.size === freshAgentsBefore + 2,
      detail: 'request-bound idempotency protects retries of one requestId, not duplicate content: a caller presenting fresh request ids with identical launchAgent parameters is accepted and creates another child. This check covers launchAgent only; identical fresh-id startSession parameters resolve to the same session, and a different session id is a new authorized request (documented residual; this is not a captured-frame replay)',
    };

    const telemetrySessionId = `audit-telemetry-${crypto.randomBytes(8).toString('hex')}`;
    const telemetryEventId = `audit-event-${crypto.randomBytes(8).toString('hex')}`;
    const telemetryFrame = {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'ingestEvent',
      params: {
        sessionId: telemetrySessionId,
        eventType: 'agent.tool.read',
        actorType: 'agent',
        actorId: 'kavach-ipc-audit',
        eventId: telemetryEventId,
        payload: { tool: 'audit' },
      },
    };
    const telemetryFirst = await rawRequest(socketPath, telemetryFrame);
    const telemetryRepeat = await rawRequest(socketPath, {
      ...telemetryFrame,
      requestId: crypto.randomBytes(16).toString('hex'),
    });
    const telemetryRows = core.recorder.db
      .prepare('SELECT COUNT(*) AS count FROM events WHERE session_id = ? AND event_id = ?')
      .get(telemetrySessionId, telemetryEventId).count;
    report.checks.legacyUnmanagedTelemetryStillWorks = {
      kind: 'property',
      value: telemetryFirst.result?.status === 'inserted'
        && telemetryRepeat.result?.status === 'duplicate'
        && telemetryRepeat.result?.eventSeq === telemetryFirst.result?.eventSeq
        && telemetryRows === 1,
      detail: 'legacy unmanaged telemetry remains accepted and eventId deduplicates a repeated append; this is compatibility, not a managed-session write',
    };

    // --- 3. Alteration: does the PSK gate modified requests? -----------------
    const tampered = await rawRequest(socketPath, {
      ...frame,
      requestId: crypto.randomBytes(16).toString('hex'),
      psk: 'not-the-key',
      params: { capability: 'fs.read', resource: { type: 'path', value: path.join(protectedDir, 's.txt') } },
    });
    const tamperedWithKey = await rawRequest(socketPath, {
      ...frame,
      requestId: crypto.randomBytes(16).toString('hex'),
      params: { capability: 'fs.read', resource: { type: 'path', value: path.join(protectedDir, 's.txt') } },
    });
    report.checks.alterationRequiresPsk = {
      kind: 'property',
      value: /unauthori/i.test(String(tampered.error)) && tamperedWithKey.result?.decision === 'DENY',
      detail: 'without the PSK the frame is refused; with it the Core still denies by policy, so possession is not authorization',
    };

    // --- 4. Can a legacy caller touch a managed session or its content? ------
    victim = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: 'ignore' });
    const victimSession = core.registerManagedSession({ pid: victim.pid });
    const legacyWrite = await rawRequest(socketPath, {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'ingestEvent',
      params: {
        sessionId: victimSession.sessionId,
        eventType: 'fs.read.decision',
        actorType: 'agent',
        actorId: 'spoofed-actor',
        eventId: 'legacy-into-managed',
        payload: { decision: 'ALLOW', path: '/etc/passwd' },
      },
    });
    const legacyRead = await rawRequest(socketPath, {
      requestId: crypto.randomBytes(16).toString('hex'),
      psk,
      method: 'readProtected',
      params: { capability: 'fs.read', resource: { type: 'path', value: path.join(allowedDir, 'a.txt') } },
    });
    const managedRows = core.recorder.db
      .prepare('SELECT event_id FROM events WHERE session_id = ?').all(victimSession.sessionId);
    victim.kill('SIGKILL');
    report.checks.sessionBinding = {
      kind: 'property',
      value: /KAVACH_LEGACY_DENIED/.test(String(legacyWrite.error))
        && /KAVACH_LEGACY_DENIED/.test(String(legacyRead.error))
        && managedRows.length === 0,
      detail: 'a legacy bearer is refused protected reads and refused writes into a managed session; only a managed connection bound to that session can do either',
    };

    // --- 5. Is authorization bound to the canonical protected resource? ------
    const viaSymlink = await core.ipcServer.handler('readProtected', {
      capability: 'fs.read',
      resource: { type: 'path', value: path.join(allowedDir, 'escape.txt') },
    });
    const viaTraversal = await core.ipcServer.handler('readProtected', {
      capability: 'fs.read',
      resource: { type: 'path', value: path.join(allowedDir, '..', 'protected', 's.txt') },
    });
    report.checks.resourceBinding = {
      kind: 'property',
      value: viaSymlink.decision === 'DENY' && viaTraversal.decision === 'DENY'
        && viaSymlink.content === undefined && viaTraversal.content === undefined,
      detail: 'readProtected re-resolves the real path and re-evaluates policy, so a symlink or .. cannot reach past the authorized root',
    };

    // --- 6. Does the client trust a forged decision? --------------------------
    // A hostile server is out of scope for this audit (it would be the Core), so
    // instead record what the broker requires of any answer.
    const brokerSource = fs.readFileSync(path.join(REPO, 'src/core/read-broker.js'), 'utf8');
    report.checks.brokerRequiresExactAllow = {
      kind: 'property',
      value: brokerSource.includes("result.decision === 'ALLOW'") && brokerSource.includes("typeof result.content !== 'string'"),
      detail: 'the broker accepts only an exact ALLOW that also carries content; any other shape is a denial',
    };

    // --- 7. The same probes against the managed channel ---------------------
    // The legacy protocol above still exists and is still bearer-keyed. What a
    // managed launch uses is protocol v2, where identity comes from the kernel.
    // The client is the adversarial fixture from the test suite: it speaks the
    // wire format directly so it can replay and tamper on purpose.
    const FIXTURE = path.join(REPO, 'test/fixtures/raw-managed-client.mjs');
    const runManaged = (scenario, options = {}, register = true) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [FIXTURE, socketPath, scenario, JSON.stringify(options)], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (register) {
        try { core.registerManagedSession({ pid: child.pid }); } catch (err) { reject(err); return; }
      }
      let out = '';
      let err = '';
      child.stdout.on('data', (d) => { out += d; });
      child.stderr.on('data', (d) => { err += d; });
      child.on('error', reject);
      child.on('close', () => {
        const entries = out.split('\n').filter((l) => l.trim().startsWith('{')).map((l) => JSON.parse(l));
        resolve({ pid: child.pid, entries, stderr: err });
      });
    });
    const receivedOf = (entries) => entries.filter((e) => e.received).map((e) => e.received);
    const sentOf = (entries) => entries.filter((e) => e.sent).map((e) => e.sent);

    const replayed = await runManaged('replay');
    const replayResponses = receivedOf(replayed.entries).filter((m) => m.result || m.error);
    report.checks.managedReplayRejected = {
      kind: 'property',
      value: Boolean(replayResponses[0]?.result) && /replayed request/.test(String(replayResponses[1]?.error)),
      detail: 'frames carry a per-connection id and a strictly increasing sequence, so a byte-identical replay is refused',
    };
    report.checks.managedLaunchDenied = {
      kind: 'property',
      value: /KAVACH_SESSION_DENIED: launchAgent is a launch operation/.test(
        String(receivedOf((await runManaged('launch-agent', { protectedRoots: [protectedDir] })).entries).find((m) => m.error)?.error),
      ),
      detail: 'a managed agent connection cannot launch another agent; launch and registration are management operations, not agent methods',
    };
    const ownEventId = `audit-managed-own-${crypto.randomBytes(8).toString('hex')}`;
    const ownEvidence = await runManaged('own-identity', { eventId: ownEventId });
    const ownResponse = receivedOf(ownEvidence.entries).find((m) => m.result);
    const ownRows = core.recorder.db
      .prepare('SELECT COUNT(*) AS count FROM events WHERE event_id = ?').get(ownEventId).count;
    report.checks.managedOwnEvidenceAccepted = {
      kind: 'property',
      value: ownResponse?.result?.status === 'inserted' && ownRows === 1,
      detail: 'a managed ingestEvent is accepted and attributed to the connection-bound session; a managed client can write its own evidence but cannot name another identity',
    };

    const altered = await runManaged('alter-method');
    report.checks.managedAlterationRejected = {
      kind: 'property',
      value: /integrity check failed/.test(String(receivedOf(altered.entries).find((m) => m.error)?.error)),
      detail: 'each frame is tagged over its method and canonical params with a per-connection key, so a changed method fails validation',
    };

    const claimed = await runManaged('claim-session', { sessionId: 'victim-session' });
    report.checks.managedIdentityBound = {
      kind: 'property',
      value: /KAVACH_IDENTITY_MISMATCH/.test(String(receivedOf(claimed.entries).find((m) => m.error)?.error)),
      detail: 'session and actor identity are assigned by the Core from the peer pid and refused if the client substitutes another',
    };

    const anonymous = await runManaged('health', {}, false);
    report.checks.managedUnregisteredRefused = {
      kind: 'property',
      value: receivedOf(anonymous.entries).some((m) => m.op === 'denied')
        && !receivedOf(anonymous.entries).some((m) => m.result),
      detail: 'a process the launcher never registered gets no session and runs no operation',
    };

    const healthy = await runManaged('health');
    const healthyChallenge = receivedOf(healthy.entries).find((m) => m.op === 'challenge');
    report.checks.managedSessionFromKernel = {
      kind: 'property',
      value: healthyChallenge?.actorId === `agent:${healthy.pid}`
        && /^kavach-[0-9a-f]{16}$/.test(String(healthyChallenge?.sessionId)),
      detail: 'the session id and actor are the Core\'s record of the kernel-reported pid, not client input',
    };
    report.checks.managedCarriesNoSecret = {
      kind: 'property',
      value: sentOf(healthy.entries).length > 0 && !JSON.stringify(sentOf(healthy.entries)).includes(psk),
      detail: 'no frame on the managed channel contains the psK: the reusable secret is never presented to the Core by the agent',
    };

    report.verdict = {
      // Legacy protocol (psK bearer): these remain true and are the reason for v2.
      pskUnreadableFromAgent: report.checks.pskReadableInsideSandbox.value
        && report.checks.socketReachableInManagedProfile.value,
      legacyAuthorizationIsPolicyBound: report.checks.alterationRequiresPsk.value && report.checks.resourceBinding.value,
      legacyCannotBindManagedSessionsOrReadProtected: report.checks.sessionBinding.value,
      // Policy oracle: a captured evaluatePolicy frame is still accepted. This
      // is separate from side effects, which now have exact-frame idempotency.
      legacyPolicyReplayProtectionAbsent: report.checks.replayAccepted.value,
      // Side effects: exact-frame retries are deduplicated; fresh request ids are not.
      legacySideEffectExactFrameReplayDeduplicated: report.checks.legacySideEffectReplayIdempotent.value,
      legacyFreshRequestIdSideEffectsAllowed: report.checks.legacyFreshRequestIdSideEffectsAllowed.value,
      // Managed protocol (kernel identity): the closure of those gaps.
      managedChannelRejectsReplayAndTampering: report.checks.managedReplayRejected.value
        && report.checks.managedAlterationRejected.value
        && report.checks.managedUnregisteredRefused.value
        && report.checks.managedLaunchDenied.value,
      managedIdentityIsNotClientSupplied: report.checks.managedIdentityBound.value
        && report.checks.managedSessionFromKernel.value,
      managedNeedsNoSharedSecret: report.checks.managedCarriesNoSecret.value,
    };
    return report;
  } finally {
    if (victim) {
      try { victim.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    // Audit launches use /bin/echo and should already have exited; kill any
    // survivor so the audit never leaves an agent behind.
    for (const agent of core.agents.values()) {
      try { agent.child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    core.stop();
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
}

async function main() {
  if (!isAvailable()) {
    console.error('sandbox-exec unavailable: cannot audit the agent-side view');
    process.exitCode = 1;
    return;
  }
  const report = await runIpcAudit();
  for (const [name, check] of Object.entries(report.checks)) {
    // A gap is true when the weakness exists; a property is true when the
    // protection holds. They are not the same boolean.
    const label = check.kind === 'gap' ? (check.value ? 'FINDING' : 'ok     ') : (check.value ? 'HOLDS  ' : 'FAIL   ');
    console.log(`${label}  ${name}: ${check.detail}`);
  }
  console.log('');
  for (const [name, value] of Object.entries(report.verdict)) {
    console.log(`${name} = ${value}`);
  }
  const outIndex = process.argv.indexOf('--json');
  if (outIndex !== -1 && process.argv[outIndex + 1]) {
    fs.writeFileSync(path.resolve(process.argv[outIndex + 1]), JSON.stringify(report, null, 2) + '\n');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`FAILED: ${err && err.message ? err.message : err}`);
    process.exitCode = 1;
  });
}
