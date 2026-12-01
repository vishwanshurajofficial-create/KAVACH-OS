'use strict';

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { FlightRecorder } from './flight-recorder.js';
import { IPCServer, readPSK } from '../ipc/ipc-server.js';
import { spawn } from 'node:child_process';
import { processIdentity } from '../ipc/peer-identity.js';
import { legacyDecision } from './channel-policy.js';
import { buildLaunchCommand } from '../native/kavach-launch.js';
import { verifyStageSession } from '../runtime/stage.js';
import {
  SPAWNER_CONTRACT_VERSION, ALLOWED_EXECUTABLES, MANAGED_ENTRYPOINT, SPAWNER_STAGE_ROOT,
} from '../runtime/spawner.js';
import { AGENT_UID } from '../runtime/service-principal.js';
import { denyError, isInside, readContained } from './protected-read.js';
import { parseCapabilityRequest, CAPABILITY_OPERATIONS } from '../runtime/contract.js';
import { guardChildEnvironment, guardKavachDir, productionKavachHome } from './kavach-home.js';
import { pinPath, pinStatus, trustedCoreSigning, verifyHelper } from '../native/helper-integrity.js';
import { capabilityResult } from '../runtime/capability.js';
import { runtimeEvidenceMetadata } from '../runtime/evidence.js';
import {
  CORE_PUBLIC_KEY_ENV,
  loadResponseSigner,
} from '../ipc/core-signing.js';

// Launcher-supplied runtime attribution. It names which adapter started this
// process, for evidence only: it is never an authorization input, and identity
// still comes from the kernel.
export function normaliseRuntime(runtime) {
  if (!runtime || typeof runtime !== 'object') return null;
  const id = typeof runtime.id === 'string' ? runtime.id.slice(0, 64) : null;
  const version = typeof runtime.version === 'string' ? runtime.version.slice(0, 32) : null;
  if (!id || !version) return null;
  return { id, version };
}

// Session roots are fixed at admission. The record is the kernel identity of the
// directory itself, not just its name: a rename plus a new directory at the same
// path must not become a read authorization.
function canonicalRootRecords(roots) {
  if (!Array.isArray(roots) || roots.length === 0) return [];
  const seen = new Set();
  const records = [];
  for (const root of roots) {
    if (typeof root !== 'string' || root.length === 0) throw new Error('session root must be a path');
    const real = fs.realpathSync(root);
    if (seen.has(real)) continue;
    const stat = fs.lstatSync(real, { bigint: true });
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`session root is not a real directory: ${real}`);
    }
    seen.add(real);
    records.push({ root: real, dev: stat.dev, ino: stat.ino });
  }
  return records;
}

function rootUnchanged(record) {
  let stat;
  try {
    stat = fs.lstatSync(record.root, { bigint: true });
  } catch (_) {
    return false;
  }
  return !stat.isSymbolicLink() && stat.isDirectory()
    && stat.dev === record.dev && stat.ino === record.ino;
}

// Decode a file: URL once; a plain path stays literal, so %20 is a filename
// character unless it really came from a URL. Other URL schemes are refused.
function normalizeResourcePath(value) {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\0')) return null;
  if (/^file:/i.test(value)) {
    try {
      return fileURLToPath(value);
    } catch (_) {
      return null;
    }
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return null;
  return value;
}

import {
  loadPolicyState,
  publicPolicyStatus,
  digestPolicies,
  POLICY_FILENAME,
} from './policy-config.js';
import {
  PolicyEngine,
  DECISION_ALLOW,
  DECISION_DENY,
  DECISION_REQUIRE_APPROVAL,
  DECISION_NEEDS_REVIEW
} from './policy-engine.js';

export class KavachCore {
  constructor(options = {}) {
    this.workspaceRoot = options.workspaceRoot || process.cwd();
    // The read root. Same default as the policy root, so an existing caller
    // keeps one containment boundary rather than two that can disagree.
    this.authorizedRoot = options.authorizedRoot || this.workspaceRoot;
    this._authorizedRootReal = null;
    // The database, trust and socket live in one fixed state directory. An
    // explicit pin is the test/unsupported dependency; it also selects the run
    // directory, so a database cannot drag the authority along with it. Service
    // mode supplies stateDir explicitly because its state is not ~/.kavach.
    const stateDir = options.stateDir || (options.pin ? path.dirname(options.pin) : productionKavachHome());
    this.stateDir = stateDir;
    this.recorder = new FlightRecorder(options.dbPath || path.join(stateDir, 'events.db'));
    // The policy path is fixed in protected KAVACH state. options.policyPath is
    // test-only injection; no environment variable, cwd or IPC field selects it.
    this.policyPath = options.policyPath || path.join(stateDir, POLICY_FILENAME);
    this.policyState = loadPolicyState(this.policyPath);
    this.policyEngine = new PolicyEngine({
      workspaceRoot: this.workspaceRoot,
      policies: this.policyState.policies,
    });
    // Read the key now so a missing/empty PSK fails at construction, before a
    // server exists to accept unauthenticated frames. options.psk is for tests.
    this.psk = options.psk !== undefined ? options.psk : readPSK();
    if (typeof this.psk !== 'string' || this.psk.length === 0) {
      throw new Error('IPC PSK is missing or empty; run "kavach provision-psk" first');
    }
    // One authority: trust.json in the fixed KAVACH state directory. A test may
    // inject an explicit pin; nothing in the environment can move it.
    this.peerAuth = {
      pin: options.pin || pinPath(),
      run: options.runDir || path.join(stateDir, 'helper-run'),
    };

    // P1A-4 service mode. Three injected collaborators, none of them reachable
    // from a request: the spawner client (the one launch channel), the admission
    // factory (the one-time ticket machine), and the client-config writer (the
    // only way a managed child ever learns the trust anchor). Legacy mode
    // leaves all three null and keeps the A1 launch path.
    this.spawner = options.spawner || null;
    this.admission = options.admission || null;
    this.admissionFactory = options.admissionFactory || null;
    this.writeClientConfig = options.writeClientConfig || null;
    // The legacy psK channel is the A1 administrative path. In service mode it
    // is off: a bearer credential must not be a second way to reach the Core.
    this.legacyChannel = options.legacyChannel !== false;
    // Test-only injection, like policyPath: production always uses the
    // installed stage root, and no request can move it.
    this.stageRoot = options.stageRoot || SPAWNER_STAGE_ROOT;

    // Response authentication is asymmetric: this private key stays here, and
    // clients get only the public half through their launch environment. The
    // key is created once and reused; a damaged key stops start-up rather than
    // silently re-keying every client.
    // options.responseSigner is test-only injection for a Core that must not
    // touch its production state directory (the key is never a client input).
    // Otherwise the key is created lazily, after trust state has been checked
    // and before the socket exists: a Core that refuses to start writes nothing.
    this._responseSigner = options.responseSigner || null;
    const core = this;
    this._responseSignerProxy = {
      get privateKey() { return core._ensureResponseSigner().privateKey; },
      get keyId() { return core._ensureResponseSigner().keyId; },
      get ttlMs() { return core._ensureResponseSigner().ttlMs; },
    };

    // Classify the resolved database here, not in server.js: a caller that
    // directly embeds KavachCore must not be able to omit unsupportedExternalDb
    // and quietly keep managed execution with evidence outside protected state.
    // isolated_test is explicit and only honored inside the isolated test
    // harness; production cannot opt into it.
    const canonicalDb = path.resolve(stateDir, 'events.db');
    const resolvedDb = path.resolve(this.recorder.dbPath);
    const testHarness = process.env.KAVACH_TEST_ISOLATION === '1' || Boolean(process.env.NODE_TEST_CONTEXT);
    if (options.unsupportedExternalDb === true) {
      this.securityStatus = 'unsupported_external_db';
    } else if (resolvedDb === canonicalDb) {
      this.securityStatus = 'managed';
    } else if (options.isolatedTestDb === true && testHarness) {
      this.securityStatus = 'isolated_test';
    } else {
      this.securityStatus = 'unsupported_external_db';
    }
    this.unsupportedExternalDb = this.securityStatus === 'unsupported_external_db';

    this.ipcServer = new IPCServer((method, params, context) => this._handle(method, params, context), this.psk, {
      peerAuth: this.peerAuth,
      // Launch registration and the managed protocol only exist when a session
      // registry is supplied; otherwise the server stays on the psK protocol.
      sessions: this.managedSessions,
      onSecurityEvent: (event) => this._recordSecurityEvent(event),
      admissionTimeout: options.admissionTimeout,
      responseSigner: this._responseSignerProxy,
      signResponse: options.signResponse,
      socketPath: options.socketPath,
      socketMode: options.socketMode,
    });
    // A hook or an MCP server is spawned by the managed agent, not by the Core.
    // It is admitted only if the kernel says an ancestor is a process the Core
    // itself launched; the Core decides, the server only asks.
    this.ipcServer.resolveSession = (peer) => this._admitDescendant(peer);
    this.sessions = new Map();
  }

  // A session keeps the policy it was admitted under. The file is read once at
  // Core start, and later installs never change a running session's decisions.
  _snapshotPolicy() {
    const rules = JSON.parse(JSON.stringify(this.policyEngine.policies || []));
    const requireApproval = [...(this.policyEngine.requireApproval || [])];
    const engine = new PolicyEngine({
      workspaceRoot: this.workspaceRoot,
      policies: rules,
      requireApproval,
    });
    return {
      engine,
      schema: this.policyState.schema,
      version: this.policyState.version,
      digest: this.policyState.digest || digestPolicies(rules),
      status: this.policyState.status,
      mode: rules.length > 0 ? 'configured' : 'deny-only',
    };
  }

  _policyFor(context) {
    return context && context.session && context.session.policy
      ? context.session.policy.engine
      : this.policyEngine;
  }

  _policyInfoFor(context) {
    const binding = context && context.session ? context.session.policy : null;
    if (binding) {
      return {
        schema: binding.schema,
        version: binding.version,
        digest: binding.digest,
        status: binding.status,
        mode: binding.mode,
      };
    }
    return {
      schema: this.policyState.schema,
      version: this.policyState.version,
      digest: this.policyState.digest || digestPolicies(this.policyEngine.policies || []),
      status: this.policyState.status,
      mode: (this.policyEngine.policies || []).length > 0 ? 'configured' : 'deny-only',
    };
  }

  policyStatus() {
    return publicPolicyStatus(this.policyState);
  }

  // Walk the kernel's parent chain looking for a managed session. Every hop is
  // read from the kernel (pid + start time), the uid must match the Core's, and
  // the walk is bounded. A process reparented to launchd cannot reach a session
  // this way, because the chain no longer contains one.
  _admitDescendant(peer, maxHops = 32) {
    if (!peer || !Number.isInteger(peer.ppid) || peer.ppid <= 1) return null;
    const ownUid = typeof process.getuid === 'function' ? process.getuid() : peer.uid;
    const seen = new Set();
    let pid = peer.ppid;
    for (let hop = 0; hop < maxHops && pid > 1; hop += 1) {
      let identity;
      try {
        identity = processIdentity(pid, this.peerAuth);
      } catch (_) {
        return null;
      }
      if (!identity) return null;
      if (identity.uid !== ownUid) return null;
      if (seen.has(identity.key)) return null;
      seen.add(identity.key);

      const ancestor = this.managedSessions.get(identity.key);
      if (ancestor) return this._descendantSession(ancestor, peer);
      pid = identity.ppid;
    }
    return null;
  }

  _descendantSession(ancestor, peer) {
    const session = {
      // A descendant is its own session for evidence, named after the session it
      // descends from. Nothing here is client-supplied: sessionId is derived,
      // actorId from the kernel pid, and the ancestor link is the Core's record.
      sessionId: `${ancestor.sessionId}.d${peer.pid}`,
      actorId: `agent:${peer.pid}`,
      pid: peer.pid,
      start: peer.start,
      roots: ancestor.roots || [],
      rootRecords: ancestor.rootRecords || [],
      policy: ancestor.policy,
      runtime: ancestor.runtime || null,
      parentSessionId: ancestor.sessionId,
      ancestorPid: ancestor.pid,
      descendant: true,
    };
    this.managedSessions.set(peer.key, session);
    this.managedSessionIds.add(session.sessionId);
    this._recordSecurityEvent({
      type: 'session.descendant_admitted',
      reason: `pid ${peer.pid} descends from managed pid ${ancestor.pid}`,
      peer,
      session: ancestor,
    });
    return session;
  }

  // Sessions registered by an authenticated launch, keyed by the kernel identity
  // (pid + start time) of the agent process. The client never supplies this.
  managedSessions = new Map();

  // Agents this Core started. A session is only ever created here or by an
  // in-process caller binding a process it owns; no socket client can name a pid.
  agents = new Map();

  // The ids the Core assigned. A legacy caller may not touch any of them.
  managedSessionIds = new Set();

  // null means "allowed". Internal callers are in-process and already inside
  // the trust boundary; every socket caller is classified.
  _channelTrust(method, params, context) {
    if (!context || context.internal) return null;
    if (!context.managed) {
      if (!this.legacyChannel) {
        return {
          code: 'KAVACH_LEGACY_DISABLED',
          reason: 'the legacy psk channel is disabled in service mode',
        };
      }
      return legacyDecision(method, params, this.managedSessionIds);
    }
    // A managed connection is an agent. It may not start or name sessions.
    if (method === 'registerManagedSession' || method === 'launchAgent') {
      return {
        code: 'KAVACH_SESSION_DENIED',
        reason: `${method} is a launch operation and is not available over an agent connection`,
      };
    }
    return null;
  }

  _ensureResponseSigner() {
    // The identity is operator-provisioned in trust.json. Start-up loads only
    // the private key that matches it; it never creates or adopts a key.
    const expected = trustedCoreSigning(this.peerAuth.pin);
    if (!this._responseSigner) {
      this._responseSigner = loadResponseSigner(path.dirname(this.peerAuth.pin), {
        keyId: expected.keyId,
        publicKey: expected.publicKey,
      });
    } else if (this._responseSigner.keyId !== expected.keyId) {
      throw new Error(`injected response signer does not match trust (${this._responseSigner.keyId} != ${expected.keyId}); refusing to start`);
    }
    return this._responseSigner;
  }

  get responseSigner() {
    return this._ensureResponseSigner();
  }

  get responsePublicKey() {
    return this._ensureResponseSigner().publicKey;
  }

  _assertManagedSecurity(operation) {
    if (this.unsupportedExternalDb) {
      throw new Error(`KAVACH_UNSUPPORTED_EXTERNAL_DB: ${operation} is disabled while evidence is outside the protected state directory`);
    }
  }

  registerManagedSession({ pid, roots } = {}, context) {
    this._assertManagedSecurity('managed session registration');
    const target = processIdentity(Number(pid), this.peerAuth);
    if (!target) throw new Error(`cannot register pid ${pid}: process not found`);

    // No context means an in-process caller, which is already inside the trust
    // boundary; anything over IPC has to be identified by the kernel.
    const isInternal = !context || context.internal === true;
    const callerPid = isInternal
      ? process.pid
      : (context.peer ? context.peer.pid : null);
    if (!callerPid) throw new Error('registration requires an identified caller');

    // Only the process that spawned the agent can register it. Without this a
    // caller could register somebody else's pid and inherit its channel.
    if (target.ppid !== callerPid) {
      this._recordSecurityEvent({
        type: 'registration_denied',
        reason: `pid ${target.pid} is not a child of the calling process`,
        peer: context && context.peer,
      });
      throw new Error(`refusing to register pid ${target.pid}: not a child of the calling process`);
    }

    const existing = this.managedSessions.get(target.key);
    if (existing) {
      return { sessionId: existing.sessionId, actorId: existing.actorId, pid: existing.pid, reused: true };
    }

    const rootRecords = canonicalRootRecords(roots);
    const session = {
      sessionId: `kavach-${crypto.randomBytes(8).toString('hex')}`,
      // Attribution is derived here, from the kernel identity, not from input.
      actorId: `agent:${target.pid}`,
      pid: target.pid,
      start: target.start,
      roots: rootRecords.map((record) => record.root),
      rootRecords,
      policy: this._snapshotPolicy(),
    };
    this.managedSessions.set(target.key, session);
    this.managedSessionIds.add(session.sessionId);
    this.ipcServer.admitSession(target.key);
    return { sessionId: session.sessionId, actorId: session.actorId, pid: session.pid, reused: false };
  }

  // The only way an IPC client can cause a privileged session to exist.
  //
  // The client sends a command and a protected-root set, never a pid: the Core
  // applies the profile itself and binds the session to the child it created.
  // Protected roots are exactly the ones the Core enforced, not the ones the
  // client later claims, and the agent's socket and managed flag are set from
  // this Core, not from the caller.
  launchAgent(params = {}, context = { internal: true }) {
    this._assertManagedSecurity('managed launch');
    const { kiloPath, args = [], protectedRoots, readOnlyRoots = [], stage = null, cwd, env, runtime = null } = params;

    // A staged runtime is verified by the Core, not trusted because the launcher
    // says so. Verification also fixes the only read-only root: the canonical
    // stage root, so a caller cannot silently drop the write denial.
    let staged = null;
    if (stage) {
      if (typeof stage !== 'object' || typeof stage.dir !== 'string' || !stage.dir) {
        throw new Error('managed stage must name a session directory');
      }
      staged = verifyStageSession({
        root: typeof stage.root === 'string' ? stage.root : undefined,
        dir: stage.dir,
        expectedFiles: stage.files || {},
      });
      if (readOnlyRoots.length > 0) {
        const supplied = readOnlyRoots.map((root) => fs.realpathSync(root));
        if (supplied.length !== 1 || supplied[0] !== staged.root) {
          throw new Error('managed stage and caller-supplied readOnlyRoots disagree');
        }
      }
    }
    const stagedRoots = staged ? [staged.root] : readOnlyRoots;

    // The admitted-helper directory is part of the execute boundary. It can be
    // configured separately from trust, so create it before the profile is
    // built (an absent subpath cannot be named by a Seatbelt rule).
    guardKavachDir(this.peerAuth.run, 'helper run directory');
    fs.mkdirSync(this.peerAuth.run, { recursive: true, mode: 0o700 });
    const plan = buildLaunchCommand({
      kiloPath,
      args,
      protectedRoots,
      readOnlyRoots: stagedRoots,
      // Core-state helpers are for the Core, never for the agent. This is the
      // execute half of the read/write denial the profile already applies. The
      // run directory can be overridden independently of trust, so deny it too.
      execDenyRoots: [...new Set([path.dirname(this.peerAuth.pin), this.peerAuth.run])],
    });
    const childEnv = {
      ...process.env,
      ...(env && typeof env === 'object' ? env : {}),
      KAVACH_MANAGED: '1',
      KAVACH_IPC_SOCKET: this.ipcServer.getSocketPath(),
      // Public trust anchor only. The private key stays in protected state.
      [CORE_PUBLIC_KEY_ENV]: this.responsePublicKey,
    };
    // Before the process exists: a child of a test may not be moved to another
    // HOME or have its record of the real home stripped, because either would
    // leave it free to resolve a production path while looking isolated.
    guardChildEnvironment(childEnv, 'managed agent environment');

    // Resolve the readable roots before creating a process: an unreadable or
    // replaced workspace must refuse the launch, not leave a sandboxed orphan.
    const readRoots = [this.authorizedRoot, ...(staged ? [staged.root] : [])];
    const rootRecords = canonicalRootRecords(readRoots);

    const child = spawn(plan.command, plan.args, {
      cwd: cwd || this.workspaceRoot,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const target = processIdentity(child.pid, this.peerAuth);
    if (!target) {
      try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
      throw new Error(`could not resolve the identity of the spawned agent (pid ${child.pid})`);
    }

    // What was launched is recorded with the session: path plus the file
    // identity the Core resolved, not the string a client sent.
    let binary = { path: plan.kiloPath };
    try {
      const stat = fs.statSync(plan.kiloPath);
      binary = { path: plan.kiloPath, size: stat.size, mtimeMs: stat.mtimeMs, ino: stat.ino, uid: stat.uid };
    } catch (_) { /* resolved earlier, so this is informational */ }

    const session = {
      sessionId: `kavach-${crypto.randomBytes(8).toString('hex')}`,
      actorId: `agent:${target.pid}`,
      pid: target.pid,
      start: target.start,
      roots: rootRecords.map((record) => record.root),
      rootRecords,
      policy: this._snapshotPolicy(),
      readOnlyRoots: plan.readOnlyRoots,
      stage: staged ? { root: staged.root, dir: staged.dir, closure: staged.closure } : null,
      binary,
      runtime: normaliseRuntime(runtime),
    };
    this.managedSessions.set(target.key, session);
    this.managedSessionIds.add(session.sessionId);
    this.ipcServer.admitSession(target.key);

    const notify = typeof context.notify === 'function' ? context.notify : () => {};
    const agent = { pid: child.pid, child, stdout: '', stderr: '', exit: null, settle: [] };
    this.agents.set(child.pid, agent);

    const finish = (exit) => {
      if (agent.exit) return;
      agent.exit = exit;
      notify({ kind: 'agent.exit', pid: child.pid, ...exit });
      for (const resolve of agent.settle) resolve({ ...exit, stdout: agent.stdout, stderr: agent.stderr });
      agent.settle = [];
    };

    child.stdout.on('data', (chunk) => {
      agent.stdout += chunk;
      notify({ kind: 'agent.output', pid: child.pid, stream: 'stdout', chunk: String(chunk) });
    });
    child.stderr.on('data', (chunk) => {
      agent.stderr += chunk;
      notify({ kind: 'agent.output', pid: child.pid, stream: 'stderr', chunk: String(chunk) });
    });
    child.once('error', (err) => finish({ code: null, signal: null, error: err.message }));
    child.once('close', (code, signal) => finish({ code, signal }));

    const result = {
      pid: child.pid,
      sessionId: session.sessionId,
      actorId: session.actorId,
      protectedRoots: plan.roots,
      readOnlyRoots: plan.readOnlyRoots,
      stage: session.stage,
      agentPath: plan.kiloPath,
      agentBinary: binary,
      // The Core's own pid, so a client that used an out-of-process Core can
      // verify parentage against the process that actually spawned the agent.
      // It is the Core's report, not a client claim: the client still reads the
      // peer's uid and start time from the kernel.
      corePid: process.pid,
    };

    // A ChildProcess cannot cross a socket; in-process callers get the handle.
    return context.internal === false ? result : { ...result, child };
  }

  // Resolves with the agent's exit once it happens. Used by in-process callers.
  waitForAgent(pid) {
    const agent = this.agents.get(Number(pid));
    if (!agent) return Promise.reject(new Error(`no agent launched with pid ${pid}`));
    if (agent.exit) {
      return Promise.resolve({ ...agent.exit, stdout: agent.stdout, stderr: agent.stderr });
    }
    return new Promise((resolve) => agent.settle.push(resolve));
  }

  // P1A-4 service mode: the only way a managed process is created when the Core
  // runs as a separate principal. The Core cannot spawn the agent itself — the
  // agent uid is not its uid and macOS will not let it become one. So it mints
  // a one-time ticket, asks the root spawner for exactly one launch transition,
  // and binds the session to the kernel identity the spawner reports. The
  // sequence that matters, end to end:
  //
  //   requested  the request and ticket are built here, from Core state
  //   reserved   the spawner's report is accepted for exactly this ticket
  //   consumed   the ticket is burned on exactly this uid:pid:start
  //   admitted   the child's own connection is bound to that identity
  //
  // No capability exists before `consumed`, and a client-supplied identifier is
  // never substituted for any of it.
  async launchManagedSession(params = {}, context = { internal: true }) {
    this._assertManagedSecurity('managed launch');
    if (!this.spawner) throw new Error('KAVACH_NO_SPAWNER: this Core cannot create managed processes');
    if (!this.writeClientConfig) throw new Error('KAVACH_NO_CLIENT_CONFIG: managed children need Core-issued trust');
    const { roots = [], sessionId: requestedId } = params;
    const sessionId = typeof requestedId === 'string' && /^[0-9a-f]{32}$/.test(requestedId)
      ? requestedId
      : crypto.randomBytes(16).toString('hex');
    const stageDir = path.join(this.stageRoot, sessionId);
    const ticket = crypto.randomBytes(32).toString('hex');
    const launchRequestId = crypto.randomBytes(16).toString('hex');

    // The child's trust context is Core-issued, integrity-protected by the
    // directory it lives in (the stage is service-owned; the agent cannot write
    // it), and names exactly one endpoint, epoch and anchor. No IPC response
    // and no agent-controlled input can supply trust material.
    this.writeClientConfig({ sessionId, stageDir });

    // The fixed agent identity is not a caller's choice: the request names the
    // one uid the spawner creates, and nothing in `params` can shape it.
    const request = {
      v: SPAWNER_CONTRACT_VERSION,
      launchRequestId,
      executable: ALLOWED_EXECUTABLES[0],
      argv: [MANAGED_ENTRYPOINT, '--session', sessionId],
      cwd: stageDir,
      profile: 'managed-v1',
      agentUid: AGENT_UID,
      agentGid: AGENT_UID,
      ticket,
    };

    const result = await this.spawner(request);
    if (!result || result.ok !== true || !result.report) {
      this._recordSecurityEvent({
        type: 'launch_refused',
        reason: result ? `${result.code}: ${result.reason}` : 'the spawner did not answer',
      });
      throw new Error(`KAVACH_LAUNCH_REFUSED: ${result ? `${result.code}: ${result.reason}` : 'no report'}`);
    }
    const report = result.report;
    // The report must answer this exact request: the request id, the one-time
    // ticket and the agent identity all have to agree, or the report belongs to
    // some other launch and consuming the ticket here would cross-pair them.
    if (report.launchRequestId !== launchRequestId || report.ticket !== ticket
      || !report.peer || report.peer.uid !== AGENT_UID
      || !Number.isInteger(report.peer.pid) || !Number.isInteger(report.peer.start)) {
      this._recordSecurityEvent({ type: 'launch_refused', reason: 'report does not answer this request' });
      throw new Error('KAVACH_REPORT_MISMATCH: the report does not answer this request');
    }
    const peer = report.peer;

    // The ticket machine. Created on the first launch, because the spawner's
    // pid is only knowable from the kernel report — and every later report must
    // come from the same spawner, which reserve() enforces.
    try {
      if (this.admissionFactory && !this.admission) {
        this.admission = this.admissionFactory(peer.ppid);
      }
      if (this.admission) {
        const actorId = `agent:${peer.pid}`;
        const reserved = this.admission.reserve({
          report: peer,
          sessionId,
          actorId,
          // The broker's exact capability vocabulary; a managed bridge executes
          // bounded tool reads and nothing else at admission level.
          capabilities: params.capabilities || ['tool.exec:tool:read'],
          ticket,
        });
        const consumed = this.admission.consume({ ticket, peer });
        if (consumed.verdict !== 'ALLOW') {
          throw new Error(`KAVACH_ADMISSION_DENIED: ${consumed.code}: ${consumed.reason}`);
        }
        if (reserved.ticket !== ticket) throw new Error('the admission ticket changed in flight');
      }

      const rootRecords = roots.length > 0 ? canonicalRootRecords(roots) : [];
      const session = {
        sessionId,
        actorId: `agent:${peer.pid}`,
        pid: peer.pid,
        start: peer.start,
        roots: rootRecords.map((record) => record.root),
        rootRecords,
        policy: this._snapshotPolicy(),
        readOnlyRoots: [],
        stage: { root: this.stageRoot, dir: stageDir, closure: null },
        binary: { path: MANAGED_ENTRYPOINT },
        runtime: normaliseRuntime(params.runtime),
      };
      // uid:pid:start, exactly as the spawner observed it. This is the binding
      // the child's own connection must match to be admitted.
      const targetKey = `${peer.pid}:${peer.start}`;
      this.managedSessions.set(targetKey, session);
      this.managedSessionIds.add(sessionId);
      this.ipcServer.admitSession(targetKey);
      return {
        sessionId,
        actorId: session.actorId,
        peer: { uid: peer.uid, pid: peer.pid, start: peer.start },
        stageDir,
      };
    } catch (err) {
      // P1A5-8: a failed admission leaves nothing behind. The exact child this
      // report named is terminated by its own admission watchdog — the Core is
      // a different uid and cannot kill it, and a process terminating itself
      // cannot hit a reused pid. The reservation is released here, the failure
      // is recorded, and no capability was or ever will be issued.
      if (this.admission) this.admission.release({ ticket });
      this._recordSecurityEvent({ type: 'launch_admission_failed', reason: err.message, peer });
      throw err;
    }
  }

  _recordSecurityEvent({ type, reason, peer, session } = {}) {
    if (!this.recorder.db) return;
    try {
      const appended = this.recorder.appendEventV2('core', {
        eventType: 'security.event',
        actorType: 'system',
        actorId: 'kavach-core',
        payload: {
          type: type ?? null,
          reason: reason ?? null,
          sessionId: session ? session.sessionId : null,
          peerPid: peer && peer.pid !== undefined ? peer.pid : null,
          peerUid: peer && peer.uid !== undefined ? peer.uid : null,
          peerStart: peer && peer.start !== undefined ? peer.start : null,
        },
      });
      // Fire-and-forget, but not unobserved: an unhandled rejection terminates a
      // Node process, and a security counter must never be able to do that.
      if (appended && typeof appended.catch === 'function') appended.catch(() => {});
    } catch (_) { /* a security counter must never break the channel */ }
  }

  // A managed connection has exactly one identity. A caller may repeat it, but
  // it may not substitute another session's or another actor's.
  _bindIdentity(context, params = {}) {
    if (!context || !context.session) return null;
    if (params.sessionId !== undefined && params.sessionId !== context.session.sessionId) {
      this._recordSecurityEvent({
        type: 'identity_mismatch',
        reason: `caller-supplied sessionId ${String(params.sessionId)} does not match the bound session`,
        peer: context.peer,
        session: context.session,
      });
      throw new Error('KAVACH_IDENTITY_MISMATCH: sessionId is bound to this connection');
    }
    if (params.actorId !== undefined && params.actorId !== context.session.actorId) {
      this._recordSecurityEvent({
        type: 'identity_mismatch',
        reason: `caller-supplied actorId ${String(params.actorId)} does not match the bound actor`,
        peer: context.peer,
        session: context.session,
      });
      throw new Error('KAVACH_IDENTITY_MISMATCH: actorId is bound to this connection');
    }
    return context.session;
  }

  // Evidence access is audited in its own core-session event. It never writes
  // to the target chain, so a denial cannot change what the target can verify.
  async _auditEvidenceAccess(method, targetSessionId, context, outcome) {
    if (!this.recorder.db) return false;
    const target = typeof targetSessionId === 'string' && targetSessionId.length <= 256
      ? targetSessionId
      : null;
    const caller = context && context.session ? context.session : null;
    try {
      const appended = await this.recorder.appendEventV2('core', {
        eventType: 'evidence.access',
        actorType: 'system',
        actorId: 'kavach-core',
        payload: {
          type: 'evidence.access',
          method,
          outcome,
          targetSessionId: target,
          callerSessionId: caller ? caller.sessionId : null,
          peerPid: context && context.peer && context.peer.pid !== undefined ? context.peer.pid : null,
          peerUid: context && context.peer && context.peer.uid !== undefined ? context.peer.uid : null,
        },
      });
      return appended && (appended.status === 'inserted' || appended.status === 'duplicate');
    } catch (_) {
      return false;
    }
  }

  // Evidence reads are answered only for the session the connection is bound
  // to. A legacy PSK caller is the explicit administrative path; a managed
  // caller never is, even if it names its own session in the request.
  async _evidenceSession(context, params = {}, method = 'evidence') {
    let bound;
    try {
      bound = this._bindIdentity(context, params);
    } catch (err) {
      await this._auditEvidenceAccess(method, params && params.sessionId, context, 'DENY');
      throw err;
    }
    let sessionId;
    if (bound) {
      sessionId = bound.sessionId;
    } else {
      sessionId = params && params.sessionId;
      if (!sessionId) {
        await this._auditEvidenceAccess(method, null, context, 'DENY');
        throw new Error('sessionId required');
      }
    }
    // An evidence read that cannot be audited is denied rather than returned
    // unaudited. This is fail-closed, like every other authorization gate.
    if (!(await this._auditEvidenceAccess(method, sessionId, context, 'ALLOW'))) {
      throw new Error('KAVACH_EVIDENCE_AUDIT_FAILED: evidence access could not be audited');
    }
    return sessionId;
  }

  // Recorder (and, on request, helper trust) without a listener. Read-only CLI
  // commands use this so they never bind the production socket.
  openStore({ trust = false } = {}) {
    this.recorder.open();
    try {
      if (trust) this._ensureHelperTrust();
      return this;
    } catch (err) {
      // Don't leave an opened recorder behind if start-up was refused.
      this.recorder.close();
      throw err;
    }
  }

  start() {
    this.openStore({ trust: true });
    try {
      // The response key is part of this Core's authority. Create or load it
      // only after trust state passed, and before the socket can accept a
      // connection, so clients can never observe a Core that cannot sign.
      this._ensureResponseSigner();
      this.ipcServer.start();
    } catch (err) {
      this.recorder.close();
      throw err;
    }
    // Await server ready state to ensure startup completes
    return this.ipcServer.waitForReady()
      .then(() => {
        console.log(`[KAVACH] Core started. IPC socket: ${this.ipcServer.getSocketPath()}`);
        return this;
      })
      .catch((err) => {
        // Don't leave an opened recorder behind if the listener never came up.
        this.recorder.close();
        throw err;
      });
  }

  // Helper trust is settled before the socket exists.
  //
  // The pin decides which binary is allowed to tell this Core who is on a
  // socket, so whoever gets to write it gets to choose the Core's identity
  // source. It is therefore never written from here or from a connection. A
  // missing record is a refusal with the command to run; a damaged record is a
  // refusal to start; a pin that no longer matches the helper on disk stops the
  // Core instead of degrading into "trust whatever is there now".
  _ensureHelperTrust() {
    const options = { pin: this.peerAuth.pin };
    const status = pinStatus(options);

    if (status.state === 'missing') {
      throw new Error(`no helper trust record at ${this.peerAuth.pin}; refusing to start. Provision it deliberately with "kavach provision-helper-pin" and check the digest.`);
    }

    if (status.state === 'invalid') {
      throw new Error(`helper trust state is invalid (${status.reason}); refusing to start. Remove ${this.peerAuth.pin} and re-provision deliberately.`);
    }

    const verdict = verifyHelper(options);
    if (!verdict.ok) {
      throw new Error(`helper failed its integrity check (${verdict.reason}); refusing to start with unverified peer identity. Re-provision with "kavach provision-helper-pin" only after checking the change.`);
    }
  }

  stop() {
    this.ipcServer.stop();
    this.recorder.close();
    console.log('[KAVACH] Core stopped.');
  }

  // Privileged read. This process is the only one with filesystem access to the
  // protected root, so every mediated read has to land here. Policy is
  // re-evaluated on the resolved path: a caller cannot skip the gate by asking
  // for bytes directly.
  // Tool permission. Policy answers, the Core records, nothing is read. A tool
  // grant is never a content grant: the runtime still has to ask for a read
  // separately, and that read goes through the containment path above.
  _toolDecision(resource, context = {}) {
    this._bindIdentity(context, {});
    const name = resource && typeof resource.value === 'string' ? resource.value : '';
    if (!name) return { decision: 'DENY', code: 'MALFORMED_RESOURCE', reason: 'malformed tool resource' };
    const decision = this._policyFor(context).evaluate({
      capability: CAPABILITY_OPERATIONS.TOOL_EXEC,
      resource: { type: 'command', name },
    });
    if (decision.decision !== 'ALLOW') {
      return { decision: decision.decision, code: decision.decision, reason: decision.reason };
    }
    return { decision: 'ALLOW', reason: decision.reason, tool: name };
  }

  _protectedRead(params = {}, context = {}) {
    const { capability, resource } = params || {};
    this._bindIdentity(context, params);
    if (!capability || !resource) throw new Error('capability and resource required');
    if (resource.type !== 'path' || typeof resource.value !== 'string' || resource.value.length === 0) {
      return { decision: 'DENY', code: 'MALFORMED_RESOURCE', reason: 'malformed resource' };
    }

    // The roots are the ones Core fixed when it admitted this session. They are
    // never read from the request or from a legacy global.
    let roots;
    if (context.session) {
      roots = Array.isArray(context.session.rootRecords) ? context.session.rootRecords : [];
      if (roots.length === 0) {
        return { decision: 'DENY', code: 'OUTSIDE_ROOT', reason: 'session has no readable root' };
      }
    } else {
      let rootReal;
      try {
        rootReal = this._authorizedRootReal || (this._authorizedRootReal = fs.realpathSync(this.authorizedRoot));
      } catch (_) {
        return { decision: 'DENY', code: 'OUTSIDE_ROOT', reason: 'authorized root unavailable' };
      }
      roots = [{ root: rootReal, global: true }];
    }

    const decoded = normalizeResourcePath(resource.value);
    if (!decoded) {
      return { decision: 'DENY', code: 'MALFORMED_RESOURCE', reason: 'malformed resource path' };
    }

    let requested;
    if (path.isAbsolute(decoded)) {
      requested = path.resolve(decoded);
    } else if (roots.length === 1) {
      // A relative path is relative to the fixed root, never to Core's cwd.
      requested = path.resolve(roots[0].root, decoded);
    } else {
      return { decision: 'DENY', code: 'AMBIGUOUS_PATH', reason: 'relative path with more than one session root' };
    }

    let resolved;
    try {
      resolved = fs.realpathSync(requested);
    } catch (_) {
      return { decision: 'DENY', code: 'ENOENT', reason: 'resource does not exist' };
    }

    // Choose the most specific containing root. Overlapping roots are allowed,
    // but the chosen root's directory identity must still be the admitted one.
    let selected = null;
    for (const record of roots) {
      if (isInside(record.root, resolved) && (!selected || record.root.length > selected.root.length)) {
        selected = record;
      }
    }
    if (!selected) {
      return { decision: 'DENY', code: 'OUTSIDE_ROOT', reason: 'resource outside session roots' };
    }
    if (!selected.global && !rootUnchanged(selected)) {
      return { decision: 'DENY', code: 'ROOT_CHANGED', reason: 'session root was replaced or removed' };
    }

    const decision = this._policyFor(context).evaluate({
      capability,
      resource: { type: 'path', value: resolved },
    });
    if (decision.decision !== 'ALLOW') {
      return { decision: decision.decision, code: decision.decision, reason: decision.reason };
    }

    try {
      const read = readContained(selected.root, requested, resolved, this.peerAuth);
      // A directory swap during the read must not release bytes read from the
      // replacement. This is a post-check, not a claim of atomicity.
      if (!selected.global && !rootUnchanged(selected)) {
        return { decision: 'DENY', code: 'ROOT_CHANGED', reason: 'session root changed during read' };
      }
      return {
        decision: 'ALLOW',
        reason: decision.reason,
        path: resolved,
        bytes: read.bytes,
        content: read.content,
      };
    } catch (err) {
      if (err && err.kavachCode) {
        return { decision: 'DENY', code: err.kavachCode, reason: err.message };
      }
      throw err;
    }
  }

  // Runtime-independent capability request.
  //
  // Identity is `context.session`: whatever the Core bound to this connection.
  // The request is validated for identity fields and refused if any are present,
  // so an adapter or an agent cannot name itself. Evidence is written before any
  // content is released, and a failed evidence write withholds the content.
  async capability(params = {}, context = {}) {
    const parsed = parseCapabilityRequest(params);
    const session = context.session || null;
    if (!parsed.ok) {
      this._recordSecurityEvent({
        type: 'capability_rejected',
        reason: `${parsed.code}: ${parsed.reason}`,
        peer: context.peer,
        session,
      });
      return capabilityResult({ status: 'DENY', code: parsed.code, reason: parsed.reason });
    }

    const { requestId, operation, resource } = parsed.request;
    // A capability call is total: a policy or containment error is a denial, not
    // a transport failure, and it is recorded like any other denial.
    let read;
    try {
      read = operation === CAPABILITY_OPERATIONS.TOOL_EXEC
        // Tool permission: policy only. There is no filesystem path here and
        // nothing to read, so a tool decision can never carry content.
        ? this._toolDecision(resource, context)
        : this._protectedRead({ capability: operation, resource }, context);
    } catch (err) {
      read = { decision: 'DENY', code: 'INTERNAL', reason: `capability evaluation failed: ${err.message}` };
    }
    const status = read.decision === 'ALLOW' ? 'ALLOW' : 'DENY';
    const policyInfo = this._policyInfoFor(context);

    const metadata = runtimeEvidenceMetadata({
      adapter: session?.runtime ?? null,
      session,
      identity: context.peer,
      operation,
      resource,
      decision: read.decision,
      code: read.code ?? null,
      result: status,
      requestId,
    });

    let appended;
    try {
      appended = await this.recorder.appendEventV2(session?.sessionId || 'core', {
        eventType: 'runtime.capability',
        actorType: 'agent',
        actorId: session?.actorId || 'unknown',
        policy: policyInfo,
        payload: {
          ...metadata,
          policySchema: policyInfo.schema,
          policyVersion: policyInfo.version,
          policyDigest: policyInfo.digest,
          policyStatus: policyInfo.status,
          policyMode: policyInfo.mode,
          ...(status === 'ALLOW' && read.bytes !== undefined ? { bytes: read.bytes } : {}),
        },
      });
      if (!appended || (appended.status !== 'inserted' && appended.status !== 'duplicate')) {
        throw new Error(appended && appended.error ? appended.error : 'evidence write was refused');
      }
    } catch (err) {
      this._recordSecurityEvent({
        type: 'capability_evidence_failed',
        reason: err.message,
        peer: context.peer,
        session,
      });
      return capabilityResult({
        requestId,
        status: 'FAILED',
        code: 'EVIDENCE_UNAVAILABLE',
        reason: 'evidence write failed; content not released',
        operation,
        resource,
      });
    }

    return capabilityResult({
      requestId,
      status,
      code: read.code || 'OK',
      reason: read.reason ?? null,
      operation,
      resource,
      bytes: status === 'ALLOW' ? read.bytes : null,
      content: status === 'ALLOW' ? read.content : null,
      evidence: {
        eventSeq: appended?.eventSeq ?? null,
        sessionId: session?.sessionId ?? null,
        actorId: session?.actorId ?? null,
        adapterId: metadata.adapterId,
        adapterVersion: metadata.adapterVersion,
      },
    });
  }

  async _handle(method, params, context = { internal: true, peer: null, session: null, managed: false }) {
    const denied = this._channelTrust(method, params, context);
    if (denied) {
      this._recordSecurityEvent({
        type: 'channel_denied',
        reason: `${denied.code}: ${denied.reason}`,
        peer: context.peer,
      });
      throw new Error(`${denied.code}: ${denied.reason}`);
    }

    switch (method) {
      case 'health':
        return {
          status: 'ok',
          recorder: !!this.recorder.db,
          security: this.securityStatus,
          policy: this.policyStatus(),
          unsupportedExternalDb: this.unsupportedExternalDb,
          // Do not make a read-only health call require the signing authority to
          // be loaded. Once start() has loaded it, the identity is visible.
          responsePublicKey: this._responseSigner ? this._responseSigner.publicKey : null,
        };

      case 'registerManagedSession':
        return this.registerManagedSession(params || {}, context);

      case 'launchAgent':
        return this.launchAgent(params || {}, context);

      case 'startSession': {
        // A managed connection does not get to name its own session.
        const bound = this._bindIdentity(context, params);
        if (bound) return { sessionId: bound.sessionId, actorId: bound.actorId, status: 'started' };
        const { sessionId, actorType = 'agent', actorId = 'unknown' } = params || {};
        if (!sessionId) throw new Error('sessionId required');
        this.sessions.set(sessionId, { actorType, actorId, startedAt: Date.now() });
        return { sessionId, status: 'started' };
      }

      case 'ingestEvent': {
        const bound = this._bindIdentity(context, params);
        const { eventType, payload, eventId, timestampNs } = params || {};
        const sessionId = bound ? bound.sessionId : (params || {}).sessionId;
        if (!sessionId || !eventType || typeof eventType !== 'string') {
          throw new Error('sessionId and eventType required');
        }
        // eventId/timestampNs are caller observations, never identity or
        // ordering authority. Core mints the record id and timestamp.
        return await this.recorder.appendEventV2(sessionId, {
          eventType,
          actorType: bound ? 'agent' : ((params || {}).actorType || 'agent'),
          actorId: bound ? bound.actorId : ((params || {}).actorId || 'unknown'),
          clientEventId: typeof eventId === 'string' ? eventId : null,
          clientObservedAt: timestampNs,
          payload: payload || {}
        });
      }

      case 'evaluatePolicy': {
        const { capability, resource } = params || {};
        if (!capability || !resource) throw new Error('capability and resource required');
        return {
          ...this._policyFor(context).evaluate({ capability, resource }),
          policy: this._policyInfoFor(context),
        };
      }

      // Privileged read, in the runtime-independent shape. The contract layer
      // validates the request and the evidence carries adapter attribution; the
      // read itself is the same gate as readProtected, not a second one.
      case 'capability':
        return this.capability(params || {}, context);

      case 'readProtected':
        return this._protectedRead(params || {}, context);

      case 'verifyChain': {
        const sessionId = await this._evidenceSession(context, params || {}, 'verifyChain');
        return this.recorder.verifyChain(sessionId);
      }

      case 'getEvents': {
        const { limit = 1000, offset = 0 } = params || {};
        const sessionId = await this._evidenceSession(context, params || {}, 'getEvents');
        return { events: this.recorder.getEvents(sessionId, limit, offset) };
      }

      case 'countEvents': {
        const sessionId = await this._evidenceSession(context, params || {}, 'countEvents');
        return { count: this.recorder.countEvents(sessionId) };
      }

      case 'getHead': {
        const sessionId = await this._evidenceSession(context, params || {}, 'getHead');
        return this.recorder.getHead(sessionId);
      }

      default:
        throw new Error(`Unknown method: ${method}`);
    }
  }
}

export {
  DECISION_ALLOW,
  DECISION_DENY,
  DECISION_REQUIRE_APPROVAL,
  DECISION_NEEDS_REVIEW
};
