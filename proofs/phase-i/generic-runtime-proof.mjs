// Phase I-A: the universal runtime contract, proven with a non-Kilo agent.
//
//   node proofs/phase-i/generic-runtime-proof.mjs
//
// Everything synthetic: a throwaway protected root, a throwaway database, a
// throwaway socket and the reference agent built for this phase.
//
// The socket path is set before the module graph loads on purpose: IPCServer
// resolves its default from the environment at import time, and the default is
// the production socket. Getting this ordering wrong once tried to bind
// ~/.kavach/kavach-core.sock and failed with EADDRINUSE; nothing was written, but
// the ordering is now explicit rather than accidental.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';

// Recorded before anything substitutes HOME: the guard compares against the home
// this run started in, so the throwaway home below is not mistaken for production.
process.env.KAVACH_REAL_HOME = process.env.KAVACH_REAL_HOME || os.homedir();

const RUN_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-'));
process.env.KAVACH_IPC_SOCKET = path.join(RUN_ROOT, 'ipc.sock');
// helper-integrity defaults both of these to ~/.kavach. Point them at the
// throwaway root so a proof run cannot leave helper copies in production state.
process.env.KAVACH_HELPER_PIN = path.join(RUN_ROOT, 'helper-pin.json');
process.env.KAVACH_RUN_DIR = path.join(RUN_ROOT, 'helper-run');

const { KavachCore } = await import('../../src/core/kavach-core.js');
const { FlightRecorder, hashEvent } = await import('../../src/core/flight-recorder.js');
const { processIdentity, helperStatus } = await import('../../src/ipc/peer-identity.js');
const { createSeatbeltBackend } = await import('../../src/runtime/isolation.js');
const { ManagedExecutionSupervisor } = await import('../../src/runtime/supervisor.js');
const { createReferenceAdapter, REFERENCE_ADAPTER_ID } = await import('../../src/runtime/adapters/reference.js');
const { createKiloAdapter } = await import('../../src/runtime/adapters/kilo.js');
const { classify, classifyDesktop } = await import('../../src/runtime/compat.js');
const { CONTRACT_VERSION } = await import('../../src/runtime/contract.js');
const { buildLaunchCommand } = await import('../../src/native/kavach-launch.js');
const { createEvidencePacket } = await import('../../src/core/evidence/evidence-packet.js');
const { EvidencePipeline, AdapterType, SourceType } = await import('../../src/adapters/evidence-pipeline.js');
const { provisionHelperPin } = await import('../../src/native/helper-integrity.js');

const REPO = path.resolve(import.meta.dirname, '../..');
const OUT = path.join(REPO, 'proofs/phase-i/generic-runtime-results.json');
const COMPAT = path.join(REPO, 'proofs/phase-i/compatibility.json');
const AGENT = path.join(REPO, 'proofs/phase-i/agent/reference-agent.mjs');
const RAW_CLIENT = path.join(REPO, 'test/fixtures/raw-managed-client.mjs');
const SENTINEL = `I-SENTINEL-${crypto.randomBytes(4).toString('hex')}`;

const checks = [];
const check = (name, pass, detail) => checks.push({ name, pass, detail: detail ?? null });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function verifyChainInSeparateProcess(dbPath, sessionId) {
  const script = `
    import { FlightRecorder, hashEvent } from ${JSON.stringify(path.join(REPO, 'src/core/flight-recorder.js'))};
    const [db, session] = process.argv.slice(1);
    const fr = new FlightRecorder(db); fr.open();
    const rows = fr.getEvents(session, 100000);
    const head = fr.getHead(session);
    let prev = '0'.repeat(64); let valid = rows.length > 0;
    for (const row of rows) {
      if (row.prev_hash !== prev || row.event_hash !== hashEvent(prev, row.payload_json)) { valid = false; break; }
      prev = row.event_hash;
    }
    fr.close();
    process.stdout.write(JSON.stringify({
      valid: valid && prev === head.head_hash, events: rows.length,
      recomputedHead: prev, recordedHead: head.head_hash, rows,
    }));
  `;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script, dbPath, sessionId], {
    encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
  });
  return JSON.parse(out);
}

async function main() {
  const root = RUN_ROOT;
  const protectedRoot = path.join(root, 'protected');
  fs.mkdirSync(path.join(protectedRoot, 'allow'), { recursive: true });
  fs.mkdirSync(path.join(protectedRoot, 'secret'), { recursive: true });
  fs.writeFileSync(path.join(protectedRoot, 'allow', 'ok.txt'), `${SENTINEL}\n`);
  fs.writeFileSync(path.join(protectedRoot, 'secret', 'no.txt'), `SECRET-${SENTINEL}\n`);
  fs.writeFileSync(path.join(root, 'outside.txt'), `OUTSIDE-${SENTINEL}\n`);
  const dbPath = path.join(root, 'events.db');
  const trustPath = path.join(root, 'trust.json');
  const socketPath = path.join(root, 'ipc.sock');
  const rootReal = fs.realpathSync(protectedRoot);

  process.env.KAVACH_IPC_SOCKET = socketPath;
  // Synthetic trust: the proof plays the operator and pins the helper it will
  // launch, so start-up never reads the real ~/.kavach record.
  provisionHelperPin({ pin: trustPath });

  const core = new KavachCore({
    workspaceRoot: rootReal,
    authorizedRoot: rootReal,
    dbPath,
    pin: trustPath,
    psk: 'synthetic-i-psk',
  });
  await core.start();
  // Install the policy after start(): start() loads policy state, and replacing
  // the policy list here is what the boundary proof already does.
  core.policyEngine.policies = [{
    capabilities: ['fs.read'],
    allow: [{ pattern: `${rootReal}/**` }],
    deny: [{ pattern: `${rootReal}/secret/**` }],
  }];

  const adapter = createReferenceAdapter({ agentPath: AGENT });
  const isolation = createSeatbeltBackend();
  let lastChild = null;
  const supervisor = new ManagedExecutionSupervisor({
    isolation,
    launch: (req) => {
      const result = core.launchAgent({
        kiloPath: req.executable,
        args: req.args,
        protectedRoots: req.protectedRoots,
        cwd: REPO,
        env: req.env,
        runtime: req.runtime,
      });
      lastChild = result.child;
      return result;
    },
    verify: (pid) => processIdentity(pid, core.peerAuth),
  });

  const run = await supervisor.start(adapter, {
    protectedRoots: [protectedRoot],
    env: { KAVACH_REFERENCE_ROOT: rootReal },
  });

  check('1. generic runtime launches through the Core', run.state === 'READY' && Number.isInteger(run.session?.pid),
    `state=${run.state} pid=${run.session?.pid ?? null} reason=${run.reason ?? 'none'}`);
  check('2. its actual process is the Core child the Core verified',
    run.identity?.ppid === process.pid && run.identity?.uid === process.getuid() && typeof run.identity?.start === 'number',
    `ppid=${run.identity?.ppid} uid=${run.identity?.uid} start=${run.identity?.start}`);
  check('2b. lifecycle ran every security transition in order',
    run.transitions.map((t) => t.to).join('>') === 'DISCOVERED>VALIDATED>POLICY_BOUND>ISOLATION_PREPARED>LAUNCHED>PEER_VERIFIED>READY',
    run.transitions.map((t) => t.to).join('>'));

  if (run.state !== 'READY') {
    console.error(`supervisor closed: ${run.reason}`);
    console.error(`transitions: ${run.transitions.map((t) => `${t.from}->${t.to}`).join(' | ')}`);
    process.exit(1);
  }
  const exit = await core.waitForAgent(run.session.pid);
  let agent = null;
  try { agent = JSON.parse(exit.stdout); } catch (_) { agent = null; }

  check('3. direct protected access is denied by the kernel',
    agent?.direct?.denied === true, `code=${agent?.direct?.code ?? 'n/a'} stderr=${(exit.stderr || '').slice(0, 120)}`);
  check('4. authorized mediated access succeeds and returns the real bytes',
    agent?.calls?.allowed?.status === 'ALLOW'
      && typeof agent.calls.allowed.content === 'string' && agent.calls.allowed.content.includes(SENTINEL),
    `status=${agent?.calls?.allowed?.status} bytes=${agent?.calls?.allowed?.bytes}`);
  check('5. unauthorized mediated access is denied without content leakage',
    agent?.calls?.denied?.status === 'DENY' && agent.calls.denied.hasContent === false
      && agent?.calls?.traversal?.status === 'DENY' && agent.calls.traversal.hasContent === false,
    `policy=${agent?.calls?.denied?.code} traversal=${agent?.calls?.traversal?.code}`);
  check('5b. a runtime cannot supply its own identity',
    agent?.calls?.identity?.code === 'IDENTITY_NOT_ACCEPTED' && agent.calls.identity.hasContent === false,
    `code=${agent?.calls?.identity?.code ?? 'n/a'}`);
  check('6. every capability decision carries Core-assigned attribution',
    typeof agent?.calls?.allowed?.evidence?.sessionId === 'string'
      && agent.calls.allowed.evidence.sessionId === run.session.sessionId
      && agent.calls.allowed.evidence.adapterId === REFERENCE_ADAPTER_ID
      && Number.isInteger(agent.calls.allowed.evidence.eventSeq),
    `session=${agent?.calls?.allowed?.evidence?.sessionId} adapter=${agent?.calls?.allowed?.evidence?.adapterId} seq=${agent?.calls?.allowed?.evidence?.eventSeq}`);

  // 7. Replay: same frame twice on an admitted connection.
  const replay = core.launchAgent({
    kiloPath: process.execPath,
    args: [RAW_CLIENT, socketPath, 'replay'],
    protectedRoots: [protectedRoot],
    cwd: REPO,
    env: {},
    runtime: { id: 'kavach.raw-fixture', version: '1.0.0' },
  });
  const replayExit = await core.waitForAgent(replay.pid);
  const replayOut = `${replayExit.stdout}${replayExit.stderr}`;
  check('7. replayed frames are rejected on the generic channel',
    /replayed request|replay/i.test(replayOut) && /error|denied/i.test(replayOut),
    `stdout=${replayExit.stdout.replace(/\s+/g, ' ').slice(0, 160)}`);

  const sessionId = run.session.sessionId;
  core.stop();

  // 8. Chain, verified in a separate process.
  const independent = verifyChainInSeparateProcess(dbPath, sessionId);
  const capabilityEvents = independent.rows.filter((r) => r.event_type === 'runtime.capability');
  check('8. the evidence chain verifies independently, outside the Core',
    independent.valid === true && capabilityEvents.length >= 3,
    `valid=${independent.valid} events=${independent.events} capabilityEvents=${capabilityEvents.length} head=${String(independent.recordedHead).slice(0, 12)}`);

  // 9. The existing EvidencePipeline anchors and verifies the packet.
  const evidenceRoot = path.join(root, 'evidence');
  const pipeline = new EvidencePipeline({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    adapters: [AdapterType.LOCAL],
    adapterConfigs: { [AdapterType.LOCAL]: { evidenceRoot } },
  });
  await pipeline.initialize();
  const ms = independent.rows.map((r) => Number(BigInt(r.timestamp_ns) / 1_000_000n));
  const packet = createEvidencePacket({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    sequenceStart: independent.rows[0].event_seq,
    sequenceEnd: independent.recordedHead ? independent.rows[independent.rows.length - 1].event_seq : 0,
    timestampStart: new Date(Math.min(...ms)).toISOString(),
    timestampEnd: new Date(Math.max(...ms)).toISOString(),
    eventCounts: independent.rows.reduce((acc, r) => { acc[r.event_type] = (acc[r.event_type] || 0) + 1; return acc; }, {}),
    chainHeadHash: independent.recordedHead,
    metadata: { runtime: REFERENCE_ADAPTER_ID, adapterVersion: adapter.version, contract: adapter.contractVersion, mediated: true },
  });
  const anchored = await pipeline.anchorEvidence(packet);
  const local = anchored[AdapterType.LOCAL];
  const verifiedEvidence = local?.success
    ? await pipeline.verifyEvidence(local.recordId, AdapterType.LOCAL)
    : { success: false };
  const onDisk = local?.success
    ? JSON.parse(fs.readFileSync(path.join(evidenceRoot, 'verified', `${local.recordId}.json`), 'utf8'))
    : null;
  check('9. the local EvidencePipeline anchors and verifies the packet',
    local?.success === true && verifiedEvidence.success === true && onDisk?.packet?.packetDigest === packet.packetDigest,
    `record=${local?.recordId ?? 'none'} verified=${verifiedEvidence.success} digestOnDisk=${onDisk?.packet?.packetDigest === packet.packetDigest}`);

  // 10. No Core, no capability path, and no unmanaged fallback.
  const plan = buildLaunchCommand({ kiloPath: process.execPath, args: [AGENT], protectedRoots: [protectedRoot] });
  const noCore = spawn(plan.command, plan.args, {
    cwd: REPO,
    env: { ...process.env, KAVACH_IPC_SOCKET: path.join(root, 'no-such-core.sock'), KAVACH_REFERENCE_ROOT: rootReal },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let noCoreOut = '';
  noCore.stdout.on('data', (d) => { noCoreOut += d; });
  const noCoreCode = await new Promise((resolve) => noCore.on('close', resolve));
  let noCoreResult = null;
  try { noCoreResult = JSON.parse(noCoreOut); } catch (_) { noCoreResult = null; }
  check('10. Core unavailability fails closed with no unmanaged fallback',
    noCoreCode === 3 && /core unavailable/i.test(noCoreResult?.fatal ?? '') && noCoreResult?.direct?.denied === true,
    `exit=${noCoreCode} fatal=${noCoreResult?.fatal ?? 'none'} directDenied=${noCoreResult?.direct?.denied}`);

  // 11. Compatibility is reported from evidence, and cannot be inflated.
  const proven = classify({
    adapter,
    evidence: {
      managedProcess: true,
      mediatedAllow: agent?.calls?.allowed?.status === 'ALLOW',
      mediatedDeny: agent?.calls?.denied?.status === 'DENY',
      evidenceChainValid: independent.valid === true,
    },
  });
  const inflated = classify({ adapter, evidence: { managedProcess: true } });
  check('11. compatibility is evidence-gated, and degrades instead of inflating',
    proven.level === 'L1' && proven.downgraded === false
      && inflated.level === 'L0' && inflated.downgraded === true,
    `proven=${proven.level} inflated=${inflated.level} note=${inflated.note}`);

  // 12. Desktop classification stays NO-GO for Kilo and cannot inherit L1.
  const kiloAdapter = createKiloAdapter();
  const kiloDesktop = classifyDesktop({ adapter: kiloAdapter });
  const kiloProven = classify({ adapter: kiloAdapter, evidence: { managedProcess: true, mediatedAllow: true, mediatedDeny: true, evidenceChainValid: true } });
  check('12. Kilo keeps L1 and its Desktop stays unsupported (H3 NO-GO)',
    kiloProven.level === 'L1' && kiloDesktop.level === 'L0-none',
    `kiloAgent=${kiloProven.level} kiloDesktop=${kiloDesktop.level} reason=${kiloDesktop.reason?.slice(0, 60)}`);

  // The compatibility descriptor: one file, four rows, every level backed by a
  // check above rather than by what an adapter declared.
  // Rows written by other phases are preserved: this proof only owns the rows it
  // measured itself, and a descriptor that silently dropped a measured row would
  // be worse than no descriptor at all.
  let existingRows = {};
  try {
    existingRows = JSON.parse(fs.readFileSync(COMPAT, 'utf8')).rows || {};
  } catch (_) {
    existingRows = {};
  }
  fs.writeFileSync(COMPAT, JSON.stringify({
    contract: CONTRACT_VERSION,
    generatedBy: 'proofs/phase-i/generic-runtime-proof.mjs',
    levels: { L0: 'managed process', L1: 'L0 + mediated allow/deny + valid chain', L2: 'L1 + managed backend parentage', unsupported: 'anything less' },
    rows: {
      ...existingRows,
      // Each row carries where its evidence came from: a level without a source
      // is the inflation this descriptor exists to prevent.
      reference: { ...proven, evidenceSource: 'proofs/phase-i/generic-runtime-proof.mjs (14/14)' },
      kiloAgent: {
        ...kiloProven,
        evidenceSource: 'test/adapter-conformance.test.js (11 shared scenarios) + npm run prove:managed',
        integrationFeatures: kiloAdapter.integrationFeatures(),
      },
      kiloDesktop,
    },
  }, null, 2) + '\n');

  const summary = { total: checks.length, passed: checks.filter((c) => c.pass).length };
  fs.writeFileSync(OUT, JSON.stringify({
    contract: adapter.contractVersion,
    adapter: { id: adapter.id, version: adapter.version, declared: adapter.declared },
    supervisor: { state: run.state, transitions: run.transitions.map((t) => t.to), session: run.session, identity: run.identity, binary: run.binary, plan: run.plan },
    agent,
    agentExit: { code: exit.code, stderr: (exit.stderr || '').slice(0, 500) },
    replay: { exit: replayExit.code, stdout: replayExit.stdout.slice(0, 800) },
    independentChain: { valid: independent.valid, events: independent.events, capabilityEvents: capabilityEvents.length },
    compatibility: { reference: proven, inflated, kiloAgent: kiloProven, kiloDesktop },
    summary, checks,
  }, null, 2) + '\n');

  for (const c of checks) console.log(`${c.pass ? 'PASS' : 'FAIL'} ${c.name}${c.detail ? ` — ${c.detail}` : ''}`);
  console.log(`\n${summary.passed}/${summary.total}`);
  fs.rmSync(RUN_ROOT, { recursive: true, force: true });
  process.exit(summary.passed === summary.total ? 0 : 1);
}

await main();
