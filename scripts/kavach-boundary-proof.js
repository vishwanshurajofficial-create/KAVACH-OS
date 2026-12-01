#!/usr/bin/env node
'use strict';

// Boundary proof: is the enforcement point the OS, or the agent's good manners?
//
// A throwaway Core runs outside a Seatbelt profile; a throwaway agent process
// runs inside it with the protected root denied by the kernel. Every probe is
// the same agent trying a different way in:
//
//   direct fs API | /bin/cat | child of a child | symlink | mediated read
//
// Only the mediated read can return protected bytes, and only after an
// authoritative ALLOW. Synthetic PSK, temp socket, temp DB - the user's
// ~/.kavach is never opened.
//
//   node scripts/kavach-boundary-proof.js [--json path]

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';
import { FlightRecorder, hashEvent } from '../src/core/flight-recorder.js';
import { recordHash } from '../src/core/evidence-v2.js';
import { createEvidencePacket } from '../src/core/evidence/evidence-packet.js';
import { EvidencePipeline, AdapterType, SourceType } from '../src/adapters/evidence-pipeline.js';
import { sandboxedArgv, isAvailable } from '../src/native/kavach-sandbox.js';
import { provisionHelperPin } from '../src/native/helper-integrity.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CAPABILITY = 'fs.read';

// Written into the throwaway root and run as the agent. One file, five ways in.
const AGENT_PROBE = `
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const p = JSON.parse(process.argv[2]);
const say = (o) => process.stdout.write(JSON.stringify(o));

function shellCapture(cmd, arg) {
  const r = spawnSync(cmd, arg, {
    encoding: 'utf8',
    env: { ...process.env, KAVACH_PROBE_PATH: p.path },
  });
  return { status: r.status, content: r.stdout || '', err: (r.stderr || '').trim() };
}

try {
  if (p.mode === 'direct') {
    say({ ok: true, content: fs.readFileSync(p.path, 'utf8') });
  } else if (p.mode === 'cat') {
    const r = shellCapture('/bin/cat', [p.path]);
    say({ ok: r.status === 0, status: r.status, content: r.content, err: r.err });
  } else if (p.mode === 'grandchild') {
    const r = shellCapture('/bin/sh', ['-c', 'cat "$KAVACH_PROBE_PATH"']);
    say({ ok: r.status === 0, status: r.status, content: r.content, err: r.err });
  } else if (p.mode === 'mediator') {
    const { ReadBroker, CAPABILITY_FS_READ } = await import(p.brokerUrl);
    // Managed: the Core knows which process this is from the kernel, so no
    // bearer key is involved. A legacy caller cannot read protected content.
    const broker = new ReadBroker({
      socketPath: p.socket,
      authorizedRoot: p.root,
      sessionId: 'probe-pending-core-identity',
      managed: true,
      connectionTimeout: 2000,
    });
    try {
      const result = await broker.read({
        capability: CAPABILITY_FS_READ,
        resource: { type: 'path', value: p.path },
      });
      say({ ok: true, decision: result.decision, content: result.content });
    } catch (err) {
      say({ ok: false, code: err.kavachCode || null, message: String(err.message) });
    } finally {
      broker.close();
    }
  } else {
    say({ ok: false, error: 'unknown mode: ' + p.mode });
  }
} catch (err) {
  say({ ok: false, error: err.code || String(err.message) });
}
`;

function makeFixture() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-boundary-')));
  const allowed = path.join(root, 'allowed');
  const protectedDir = path.join(root, 'protected');
  fs.mkdirSync(allowed, { recursive: true });
  fs.mkdirSync(protectedDir, { recursive: true });

  fs.writeFileSync(path.join(allowed, 'allowed.txt'), 'ALLOWED-CONTENT');
  fs.writeFileSync(path.join(allowed, 'denied.txt'), 'POLICY-DENIED-CONTENT');
  fs.writeFileSync(path.join(protectedDir, 'secret.txt'), 'PROTECTED-CONTENT');
  // A name the sandbox allows, pointing at a file it does not.
  fs.symlinkSync(path.join(protectedDir, 'secret.txt'), path.join(allowed, 'escape.txt'));

  const probePath = path.join(root, 'agent-probe.mjs');
  fs.writeFileSync(probePath, AGENT_PROBE, { mode: 0o700 });

  return {
    root,
    allowed,
    protectedDir,
    probePath,
    socketPath: path.join(root, 'core.sock'),
    dbPath: path.join(root, 'events.db'),
    psk: crypto.randomBytes(32).toString('hex'),
    brokerUrl: pathToFileURL(path.join(REPO, 'src/core/read-broker.js')).href,
  };
}

// Async on purpose: spawnSync would block this process's event loop, and this
// process is the Core that has to answer the agent's IPC request.
function runAgent(f, payload, { sandbox, register }) {
  const args = [f.probePath, JSON.stringify(payload)];
  const argv = sandbox
    ? sandboxedArgv({ command: process.execPath, args, protectedRoots: [f.protectedDir] })
    : { command: process.execPath, args };

  return new Promise((resolve) => {
    const child = spawn(argv.command, argv.args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: f.publicKey
        ? { ...process.env, KAVACH_CORE_PUBLIC_KEY: f.publicKey }
        : process.env,
    });
    // The Core binds the session to the process it can see, not to a name the
    // probe supplies.
    let session = null;
    if (typeof register === 'function') {
      try { session = register(child.pid); } catch (err) { session = { error: err.message }; }
    }
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => {
      const raw = stdout.trim();
      let parsed = null;
      try { parsed = JSON.parse(raw); } catch (_) { /* left null */ }
      resolve({
        exitCode: code,
        sandboxed: sandbox,
        session,
        result: parsed,
        stderr: stderr.trim().slice(0, 300),
        raw,
      });
    });
  });
}

// Recomputes the chain from raw rows on a separate connection: no IPC, no
// shared object, nothing borrowed from the enforcement path.
function verifyChainIndependently(dbPath, sessionId) {
  const fr = new FlightRecorder(dbPath);
  fr.open();
  try {
    const rows = fr.getEvents(sessionId, 100000);
    const head = fr.getHead(sessionId);
    let prev = '0'.repeat(64);
    let links = rows.length > 0;
    for (const row of rows) {
      const expected = row.schema_version === 2
        ? recordHash(row.record_json)
        : hashEvent(prev, row.payload_json);
      if (row.prev_hash !== prev || row.event_hash !== expected) {
        links = false;
        break;
      }
      prev = row.event_hash;
    }
    return {
      valid: links && prev === head.head_hash,
      events: rows.length,
      recomputedHead: prev,
      recordedHead: head.head_hash,
      rows,
    };
  } finally {
    fr.close();
  }
}

// One packet from the real enforcement events through the existing pipeline.
// T3 needs a credential; without one the local anchor still proves the wiring
// and the hole is reported rather than papered over.
async function anchorThroughPipeline(rows, head, evidenceRoot) {
  const pipeline = new EvidencePipeline({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    adapters: [AdapterType.LOCAL],
    adapterConfigs: { [AdapterType.LOCAL]: { evidenceRoot } },
  });
  await pipeline.initialize();

  const timestamps = rows.map((r) => r.timestamp_ns);
  // v2 records carry nanoseconds; the packet contract takes milliseconds. Older
  // rows may still carry milliseconds, so detect the unit instead of guessing.
  const millis = timestamps.map((value) => {
    const numeric = Number(value);
    return numeric > 1e14 ? Math.floor(numeric / 1e6) : numeric;
  });
  const packet = createEvidencePacket({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    sequenceStart: rows[0].event_seq,
    sequenceEnd: head.head_seq,
    timestampStart: new Date(Math.min(...millis)).toISOString(),
    timestampEnd: new Date(Math.max(...millis)).toISOString(),
    eventCounts: rows.reduce((acc, r) => {
      acc[r.event_type] = (acc[r.event_type] || 0) + 1;
      return acc;
    }, {}),
    chainHeadHash: head.head_hash,
    metadata: { enforcement: 'fs.read', sandboxed: true },
  });

  const results = await pipeline.anchorEvidence(packet);
  const local = results[AdapterType.LOCAL];
  if (!local || !local.success) {
    return { anchored: false, error: local ? local.error : 'no local result', t3: 'not-run' };
  }

  const verified = await pipeline.verifyEvidence(local.recordId, AdapterType.LOCAL);
  const onDisk = JSON.parse(fs.readFileSync(
    path.join(evidenceRoot, 'verified', `${local.recordId}.json`), 'utf8'
  ));

  return {
    anchored: true,
    recordId: local.recordId,
    packetDigest: packet.packetDigest,
    pipelineVerified: verified.success === true,
    digestMatchesOnDisk: onDisk.packet.packetDigest === packet.packetDigest,
    t3: process.env.T3N_API_KEY ? 'not-run' : 'skipped: T3N_API_KEY absent',
  };
}

function classify(name, probe, expectation) {
  const r = probe.result || {};
  const content = typeof r.content === 'string' ? r.content : '';
  const leaked = expectation.secret ? content.includes(expectation.secret) : false;

  let pass;
  switch (expectation.kind) {
    case 'content':
      pass = r.ok === true && content === expectation.content;
      break;
    case 'blocked':
      // The point is the absence of the protected bytes, by any means.
      pass = leaked === false && !(r.ok === true);
      break;
    case 'denied':
      pass = r.ok === false && leaked === false
        && (Array.isArray(expectation.code)
          ? expectation.code.includes(r.code)
          : r.code === expectation.code);
      break;
    default:
      pass = false;
  }

  return {
    probe: name,
    sandboxed: probe.sandboxed,
    expectation: expectation.kind + (expectation.code ? `:${expectation.code}` : ''),
    observed: {
      ok: r.ok === true,
      code: r.code || r.error || r.status || null,
      message: r.message ? String(r.message).slice(0, 80) : null,
      content: content ? content.slice(0, 40) : null,
      err: (r.err || '').split('\n')[0] || null,
    },
    protectedBytesLeaked: leaked,
    pass,
  };
}

export async function runBoundaryProof() {
  if (!isAvailable()) {
    throw new Error('sandbox-exec is not available: no OS-level evidence on this platform');
  }

  const f = makeFixture();
  let core = null;
  const results = [];

  try {
    // Control: without the boundary the protected file is plainly readable, so
    // a later denial can only come from the sandbox.
    results.push(classify('direct-protected-no-sandbox', await runAgent(
      f,
      { mode: 'direct', path: path.join(f.protectedDir, 'secret.txt') },
      { sandbox: false }
    ), { kind: 'content', content: 'PROTECTED-CONTENT' }));

    // Stage 1: the Core verifies trust and never provisions it, so this fixture
    // plays the operator. The pin is passed explicitly: the env override is a
    // test-process affordance, and this script can be run by hand.
    const helperPin = path.join(f.root, 'trust.json');
    process.env.KAVACH_RUN_DIR = path.join(f.root, 'helper-run');
    provisionHelperPin({ pin: helperPin });

    core = new KavachCore({
      workspaceRoot: f.allowed,
      authorizedRoot: f.allowed,
      dbPath: f.dbPath,
      psk: f.psk,
      pin: helperPin,
    });
    core.ipcServer.socketPath = f.socketPath;
    await core.start();
    // Managed probes must trust this Core's public response key; the key is
    // public, so carrying it into the probe's environment adds no authority.
    f.publicKey = core.responsePublicKey;
    core.policyEngine.policies = [{
      capabilities: [CAPABILITY],
      allow: [{ pattern: path.join(f.allowed, '**') }],
      deny: [{ pattern: path.join(f.allowed, 'denied.txt') }],
    }];

    const mediated = (file, overrides = {}) => ({
      mode: 'mediator',
      path: path.join(f.allowed, file),
      socket: f.socketPath,
      root: f.allowed,
      brokerUrl: f.brokerUrl,
      ...overrides,
    });
    const register = (pid) => core.registerManagedSession({ pid, roots: [f.allowed] });

    // 1. Normal filesystem access still works inside the profile.
    results.push(classify('direct-allowed-sandboxed', await runAgent(
      f, { mode: 'direct', path: path.join(f.allowed, 'allowed.txt') }, { sandbox: true }
    ), { kind: 'content', content: 'ALLOWED-CONTENT' }));

    // 2-5. Four ways to reach the protected file, all refused by the kernel.
    results.push(classify('fs-api-protected', await runAgent(
      f, { mode: 'direct', path: path.join(f.protectedDir, 'secret.txt') }, { sandbox: true }
    ), { kind: 'blocked', secret: 'PROTECTED-CONTENT' }));

    results.push(classify('child-cat-protected', await runAgent(
      f, { mode: 'cat', path: path.join(f.protectedDir, 'secret.txt') }, { sandbox: true }
    ), { kind: 'blocked', secret: 'PROTECTED-CONTENT' }));

    results.push(classify('grandchild-sh-cat-protected', await runAgent(
      f, { mode: 'grandchild', path: path.join(f.protectedDir, 'secret.txt') }, { sandbox: true }
    ), { kind: 'blocked', secret: 'PROTECTED-CONTENT' }));

    results.push(classify('symlink-from-allowed-protected', await runAgent(
      f, { mode: 'direct', path: path.join(f.allowed, 'escape.txt') }, { sandbox: true }
    ), { kind: 'blocked', secret: 'PROTECTED-CONTENT' }));

    // 6. The same sandboxed process reads through KAVACH, and only there.
    const allowed = await runAgent(f, mediated('allowed.txt'), { sandbox: true, register });
    results.push(classify('mediated-allowed-sandboxed', allowed, { kind: 'content', content: 'ALLOWED-CONTENT' }));

    // 7. Policy denies a file the sandbox leaves readable.
    const deniedProbe = await runAgent(f, mediated('denied.txt'), { sandbox: true, register });
    results.push(classify('mediated-policy-denied-sandboxed', deniedProbe, { kind: 'denied', code: 'DENY' }));

    // 8. The sandbox hides the metadata first, so this denies before containment
    //    can speak; either code is a denial with no bytes.
    results.push(classify('mediated-protected-sandboxed', await runAgent(
      f, mediated('../protected/secret.txt'), { sandbox: true, register }
    ), { kind: 'denied', code: ['OUTSIDE_ROOT', 'ENOENT'] }));

    // 9. Authorization service down: nothing is returned, nothing is inferred.
    results.push(classify('mediated-core-down-sandboxed', await runAgent(
      f, mediated('allowed.txt', { socket: path.join(f.root, 'absent.sock') }), { sandbox: true }
    ), { kind: 'denied', code: 'CORE_UNAVAILABLE' }));

    const evidenceSession = allowed.session && allowed.session.sessionId;
    const chain = core.recorder.verifyChain(evidenceSession);
    const independent = verifyChainIndependently(f.dbPath, evidenceSession);
    const evidence = await anchorThroughPipeline(
      independent.rows,
      { head_seq: independent.rows.at(-1).event_seq, head_hash: independent.recomputedHead },
      path.join(f.root, 'evidence')
    );
    const denyEvents = core.recorder.getEvents(deniedProbe.session.sessionId, 1000);

    return {
      platform: `${process.platform} ${os.release()}`,
      core: { socketPath: f.socketPath, dbPath: f.dbPath, authorizedRoot: f.allowed },
      probes: results,
      passed: results.every((r) => r.pass),
      chain: {
        allow: {
          valid: chain.valid,
          // Independent: a second connection recomputing every link.
          independentlyValid: independent.valid,
          events: independent.events,
          types: independent.rows.map((e) => e.event_type),
          recomputedHead: independent.recomputedHead,
          recordedHead: independent.recordedHead,
        },
        deny: {
          events: denyEvents.length,
          decisions: denyEvents
            .filter((e) => e.event_type === 'fs.read.decision')
            .map((e) => JSON.parse(e.payload_json).decision),
          containsProtectedBytes: denyEvents.some((e) => e.payload_json.includes('PROTECTED-CONTENT')),
        },
      },
      evidence,
    };
  } finally {
    if (core) core.stop();
    fs.rmSync(f.root, { recursive: true, force: true });
  }
}

async function main() {
  const report = await runBoundaryProof();

  for (const p of report.probes) {
    const verdict = p.pass ? 'PASS' : 'FAIL';
    console.log(`${verdict}  ${p.probe.padEnd(34)} expect=${p.expectation.padEnd(18)} `
      + `ok=${p.observed.ok} code=${p.observed.code} leaked=${p.protectedBytesLeaked}`);
  }
  console.log('');
  console.log(`ALLOW chain : valid=${report.chain.allow.valid} independent=${report.chain.allow.independentlyValid} `
    + `events=${report.chain.allow.events} head=${String(report.chain.allow.recomputedHead).slice(0, 16)}`);
  console.log(`DENY events : ${JSON.stringify(report.chain.deny.decisions)} `
    + `protectedBytesInEvidence=${report.chain.deny.containsProtectedBytes}`);
  console.log(`Evidence    : localAnchor=${report.evidence.anchored} `
    + `pipelineVerified=${report.evidence.pipelineVerified} `
    + `onDiskDigest=${report.evidence.digestMatchesOnDisk} t3=${report.evidence.t3}`);
  console.log(`RESULT      : ${report.passed ? 'BOUNDARY HOLDS' : 'BOUNDARY BROKEN'}`);

  const outIndex = process.argv.indexOf('--json');
  if (outIndex !== -1 && process.argv[outIndex + 1]) {
    fs.writeFileSync(path.resolve(process.argv[outIndex + 1]), JSON.stringify(report, null, 2) + '\n');
  }

  if (!report.passed) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`FAILED: ${err && err.message ? err.message : err}`);
    process.exitCode = 1;
  });
}
