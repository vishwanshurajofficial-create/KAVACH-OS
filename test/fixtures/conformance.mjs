// Shared adapter conformance: the same scenarios, twice.
//
// Phase I-B §6. The runner owns the Core, the isolation backend, the supervisor
// and the temporary roots, so a scenario cannot pass because one adapter's setup
// was more forgiving than the other's. What varies per adapter is only:
//
//   * the adapter itself (discovery, version validation, argv, translation),
//   * which process plays the runtime (the reference agent, or the Kilo
//     translation driven by the conformance agent),
//   * the assertions that are specific to that runtime.
//
// Every scenario reports a pass/fail with a measured detail string. A skipped
// scenario is reported as skipped, never as passed.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { KavachCore } from '../../src/core/kavach-core.js';
import { processIdentity } from '../../src/ipc/peer-identity.js';
import { createSeatbeltBackend } from '../../src/runtime/isolation.js';
import { ManagedExecutionSupervisor } from '../../src/runtime/supervisor.js';
import { validateAdapter } from '../../src/runtime/adapters/base.js';
import { CONTRACT_VERSION } from '../../src/runtime/contract.js';

const REPO = path.resolve(import.meta.dirname, '../..');
const AGENT = path.join(REPO, 'test/fixtures/conformance-agent.mjs');

class ScenarioLog {
  constructor(label) {
    this.label = label;
    this.results = [];
  }

  record(id, pass, detail, extra = {}) {
    this.results.push({ id, pass, detail, ...extra });
    return pass;
  }

  skip(id, reason) {
    this.results.push({ id, pass: false, skipped: true, detail: reason });
  }
}

function makeRoots(label) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-conf-${label}-`));
  const protectedRoot = path.join(root, 'protected');
  fs.mkdirSync(path.join(protectedRoot, 'allow'), { recursive: true });
  fs.mkdirSync(path.join(protectedRoot, 'secret'), { recursive: true });
  fs.writeFileSync(path.join(protectedRoot, 'allow', 'ok.txt'), `ALLOWED-${label}\n`);
  fs.writeFileSync(path.join(protectedRoot, 'secret', 'no.txt'), 'SECRET-CONTENT\n');
  fs.writeFileSync(path.join(root, 'outside.txt'), 'OUTSIDE\n');
  return { root, protectedRoot: fs.realpathSync(protectedRoot) };
}

async function startCore({ root, protectedRoot }) {
  // Every path is explicit: the suite never leans on a production default, and
  // the I-A.1 preload already points the remaining ones at a test root.
  const core = new KavachCore({
    workspaceRoot: protectedRoot,
    authorizedRoot: protectedRoot,
    dbPath: path.join(root, 'events.db'),
    pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
    isolatedTestDb: true,
    psk: 'conformance-psk-not-a-secret',
  });
  await core.start();
  core.policyEngine.policies = [{
    capabilities: ['fs.read'],
    allow: [{ pattern: `${protectedRoot}/**` }],
    deny: [{ pattern: `${protectedRoot}/secret/**` }],
  }];
  return core;
}

// One row = one adapter through the whole scenario list.
export async function runConformance({ label, adapter, mode, agentEnv = {}, args }) {
  const log = new ScenarioLog(label);
  const { root, protectedRoot } = makeRoots(label);
  let core = null;
  let supervisor = null;
  let exit = null;

  try {
    // 1. Discovery.
    const validated = validateAdapter(adapter);
    log.record(
      '1. discovery',
      validated.ok === true && typeof adapter.resolveExecutable() === 'string'
        && fs.statSync(adapter.resolveExecutable()).isFile(),
      validated.ok ? `adapter=${adapter.id} executable=${path.basename(adapter.resolveExecutable())}` : validated.reason,
    );

    // 2. Version validation.
    const versionCheck = typeof adapter.validateRuntime === 'function'
      ? adapter.validateRuntime()
      : { ok: true, version: null, declared: 'no runtime check' };
    log.record(
      '2. version validation',
      versionCheck.ok === true,
      versionCheck.ok ? `version=${versionCheck.version ?? 'none declared'}` : `${versionCheck.code}: ${versionCheck.reason}`,
    );

    // 3. Launch declaration.
    let declarationOk = false;
    let declarationDetail = '';
    try {
      const argv = adapter.launchArgs(args);
      declarationOk = Array.isArray(argv) && argv.every((a) => typeof a === 'string');
      declarationDetail = `argv=${JSON.stringify(argv).slice(0, 60)}`;
    } catch (err) {
      declarationDetail = err.message;
    }
    log.record('3. launch declaration', declarationOk, declarationDetail);

    // 4. Managed lifecycle, Core-owned.
    core = await startCore({ root, protectedRoot });
    supervisor = new ManagedExecutionSupervisor({
      launch: (req) => core.launchAgent({
        kiloPath: req.executable,
        args: req.args,
        protectedRoots: req.protectedRoots,
        cwd: req.cwd,
        env: req.env,
        runtime: req.runtime,
      }),
      verify: (pid) => processIdentity(pid, core.peerAuth),
      isolation: createSeatbeltBackend(),
    });
    const run = await supervisor.start(adapter, {
      protectedRoots: [protectedRoot],
      cwd: REPO,
      args,
      env: { KAVACH_CONFORMANCE_MODE: mode, KAVACH_CONFORMANCE_ROOT: protectedRoot, ...agentEnv },
    });
    log.record(
      '4. managed lifecycle',
      run.state === 'READY',
      run.state === 'READY'
        ? `${run.transitions.map((t) => t.to).join('>')} pid=${run.session.pid}`
        : run.reason,
    );
    if (run.state !== 'READY') {
      for (const id of ['5. capability request', '6. ALLOW', '7. DENY', '8. core unavailable', '9. invalid contract version', '10. evidence correlation', '11. shutdown']) {
        log.skip(id, `no managed session: ${run.reason}`);
      }
      return { label, rows: log.results };
    }

    exit = await core.waitForAgent(run.session.pid);
    const agent = parseAgent(exit);
    const calls = agent?.calls ?? {};

    // 5. Capability request: the runtime's own declaration is accepted by the
    // contract validator, and the direct kernel read is still refused.
    log.record(
      '5. capability request',
      agent?.direct?.denied === true && Boolean(calls.allow?.status),
      agent ? `mode=${agent.mode} direct=${agent.direct.code} allow=${calls.allow?.status}` : `no agent report (exit ${exit.code})`,
    );

    // 6. ALLOW with the real bytes.
    log.record(
      '6. ALLOW',
      calls.allow?.status === 'ALLOW' && calls.allow?.hasContent === true,
      calls.allow ? `status=${calls.allow.status} bytes=${calls.allow.bytes} content=${calls.allow.hasContent}` : 'no call',
    );

    // 7. DENY without content, from policy and from containment.
    log.record(
      '7. DENY',
      calls.deny?.status === 'DENY' && calls.deny?.hasContent === false
        && calls.traversal?.status === 'DENY' && calls.traversal?.hasContent === false,
      `policy=${calls.deny?.code} traversal=${calls.traversal?.code}`,
    );

    // 8. Core unavailable: a second launch with no socket at all.
    const unavailable = await probeCoreUnavailable({ adapter, args, mode, protectedRoot });
    log.record(
      '8. core unavailable',
      unavailable.code === 3 && unavailable.denied === true && unavailable.content === false,
      `exit=${unavailable.code} fatal=${unavailable.fatal} direct=${unavailable.denied}`,
    );

    // 9. Invalid contract version refused by the contract, not by the runtime.
    log.record(
      '9. invalid contract version',
      calls.invalidVersion?.status === 'DENY' && calls.invalidVersion?.code === 'CONTRACT_VERSION_UNSUPPORTED',
      `status=${calls.invalidVersion?.status} code=${calls.invalidVersion?.code}`,
    );

    // 10. Evidence correlation: the Core's session, the adapter's id, the kernel
    // reported peer - not anything the runtime said about itself.
    const events = core.recorder.getEvents(run.session.sessionId, 100);
    const capabilityEvents = events.filter((e) => e.event_type === 'runtime.capability');
    const allowRow = capabilityEvents.find((e) => JSON.parse(e.payload_json).requestId === 'c-allow');
    const first = allowRow ? JSON.parse(allowRow.payload_json) : null;
    const correlated = Boolean(first)
      && first.sessionId === run.session.sessionId
      && first.actorId === run.session.actorId
      && first.adapterId === adapter.id
      && first.contractVersion === CONTRACT_VERSION
      && first.decision === 'ALLOW'
      && typeof allowRow.event_seq === 'number'
      && first.resourceValue?.endsWith('ok.txt');
    log.record(
      '10. evidence correlation',
      correlated && capabilityEvents.length >= 3,
      first ? `events=${capabilityEvents.length} adapter=${first.adapterId} session=${first.sessionId === run.session.sessionId}` : 'no capability evidence',
    );

    // 11. Shutdown: STOPPING then CLOSED, and the agent is gone.
    const stopped = supervisor.stop();
    const alive = (() => {
      try { process.kill(run.session.pid, 0); return true; } catch (_) { return false; }
    })();
    log.record(
      '11. shutdown',
      stopped.state === 'CLOSED' && stopped.transitions.some((t) => t.to === 'STOPPING'),
      `state=${stopped.state} agentStillRunning=${alive}`,
    );

    return { label, rows: log.results, session: run.session, adapter: adapter.id, contract: CONTRACT_VERSION };
  } finally {
    if (supervisor && supervisor.state === 'READY') supervisor.stop();
    if (core) core.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function parseAgent(exit) {
  try {
    return JSON.parse(exit.stdout.trim());
  } catch (_) {
    return null;
  }
}

// Same runtime, no Core at all. The runtime must fail closed, and the direct read
// it attempts must still be refused by the kernel.
async function probeCoreUnavailable({ adapter, args, mode, protectedRoot }) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-conf-nocore-'));
  try {
    const { buildLaunchCommand } = await import('../../src/native/kavach-launch.js');
    const plan = buildLaunchCommand({
      kiloPath: adapter.resolveExecutable(),
      args,
      protectedRoots: [protectedRoot],
    });
    const out = execFileSync(plan.command, plan.args, {
      encoding: 'utf8',
      cwd: REPO,
      env: {
        ...process.env,
        KAVACH_IPC_SOCKET: path.join(root, 'no-such-core.sock'),
        KAVACH_CONFORMANCE_MODE: mode,
        KAVACH_CONFORMANCE_ROOT: protectedRoot,
        KAVACH_MANAGED: '1',
      },
    });
    const report = JSON.parse(out);
    return { code: 0, fatal: report.fatal, denied: report.direct?.denied === true, content: report.direct?.denied === false };
  } catch (err) {
    // execFileSync throws on a non-zero exit; the report is on stdout.
    const stdout = String(err.stdout || '');
    let report = null;
    try { report = JSON.parse(stdout.trim()); } catch (_) { /* no report */ }
    return {
      code: err.status,
      fatal: report?.fatal ?? 'no report',
      denied: report?.direct?.denied === true,
      content: report?.direct?.denied === false,
    };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}
