'use strict';

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { FlightRecorder } from './flight-recorder.js';
import { IPCServer, readPSK } from '../ipc/ipc-server.js';
import { spawn } from 'node:child_process';
import { processIdentity } from '../ipc/peer-identity.js';
import { legacyDecision } from './channel-policy.js';
import { buildLaunchCommand } from '../native/kavach-launch.js';
import { denyError, isInside, readContained } from './protected-read.js';
import { parseCapabilityRequest, CAPABILITY_OPERATIONS } from '../runtime/contract.js';
import { guardChildEnvironment } from './kavach-home.js';
import { capabilityResult } from '../runtime/capability.js';
import { runtimeEvidenceMetadata } from '../runtime/evidence.js';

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
    this.recorder = new FlightRecorder(options.dbPath, {
      busyTimeout: options.busyTimeout,
      busyRetries: options.busyRetries,
    });
    this.policyEngine = new PolicyEngine({ workspaceRoot: this.workspaceRoot });
    // Security-event evidence failures are counted and reported, never silently
    // swallowed. Callers may also pass an explicit observer (used by tests and
    // by the desktop bridge if it wants to surface the warning).
    this.securityEventFailures = 0;
    this.lastSecurityEventFailure = null;
    this.onSecurityEventFailure = typeof options.onSecurityEventFailure === 'function'
      ? options.onSecurityEventFailure
      : null;
    // Read the key now so a missing/empty PSK fails at construction, before a
    // server exists to accept unauthenticated frames. options.psk is for tests.
    this.psk = options.psk !== undefined ? options.psk : readPSK();
    if (typeof this.psk !== 'string' || this.psk.length === 0) {
      throw new Error('IPC PSK is missing or empty; run "kavach provision-psk" first');
    }
    // Peer-identity trust state lives next to this Core's database, so a
    // throwaway Core keeps its pin to itself and production keeps it in
    // ~/.kavach beside the evidence store.
    const stateDir = path.dirname(this.recorder.dbPath);
    this.peerAuth = {
      pin: path.join(stateDir, 'helper-pin.json'),
      run: path.join(stateDir, 'helper-run'),
    };

    this.ipcServer = new IPCServer((method, params, context) => this._handle(method, params, context), this.psk, {
      peerAuth: this.peerAuth,
      // Launch registration and the managed protocol only exist when a session
      // registry is supplied; otherwise the server stays on the psK protocol.
      sessions: this.managedSessions,
      onSecurityEvent: (event) => this._recordSecurityEvent(event),
      admissionTimeout: options.admissionTimeout,
    });
    // A hook or an MCP server is spawned by the managed agent, not by the Core.
    // It is admitted only if the kernel says an ancestor is a process the Core
    // itself launched; the Core decides, the server only asks.
    this.ipcServer.resolveSession = (peer) => this._admitDescendant(peer);
    this.sessions = new Map();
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

  registerManagedSession({ pid, roots } = {}, context) {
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

    const session = {
      sessionId: `kavach-${crypto.randomBytes(8).toString('hex')}`,
      // Attribution is derived here, from the kernel identity, not from input.
      actorId: `agent:${target.pid}`,
      pid: target.pid,
      start: target.start,
      roots: Array.isArray(roots) ? roots : [],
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
    const { kiloPath, args = [], protectedRoots, cwd, env, runtime = null } = params;

    const plan = buildLaunchCommand({ kiloPath, args, protectedRoots });
    const childEnv = {
      ...process.env,
      ...(env && typeof env === 'object' ? env : {}),
      KAVACH_MANAGED: '1',
      KAVACH_IPC_SOCKET: this.ipcServer.getSocketPath(),
    };
    // Before the process exists: a child of a test may not be moved to another
    // HOME or have its record of the real home stripped, because either would
    // leave it free to resolve a production path while looking isolated.
    guardChildEnvironment(childEnv, 'managed agent environment');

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
      roots: plan.roots,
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

  // Security counters are evidence too. A rejected write, a non-inserted
  // status and a thrown/rejected append are all reported through the counter,
  // the observer hook and a Node warning; none may vanish because the original
  // operation succeeded. The original operation still is not allowed to fail
  // just because its audit event could not be written, so failures resolve
  // false rather than reject.
  _recordSecurityEvent({ type, reason, peer, session } = {}) {
    if (!this.recorder.db) {
      this._noteSecurityEventFailure({ type, reason: reason ?? null, error: 'recorder not open' });
      return Promise.resolve(false);
    }
    const eventId = `security-${crypto.randomBytes(8).toString('hex')}`;
    let pending;
    try {
      pending = this.recorder.appendEvent('core', {
        eventId,
        eventType: 'security.event',
        timestampNs: Date.now() * 1e6,
        actorType: 'system',
        actorId: 'kavach-core',
        // Flat fields are the established security-event shape.
        payload: {
          type: type ?? null,
          reason: reason ?? null,
          sessionId: session ? session.sessionId : null,
          peerPid: peer ? peer.pid ?? null : null,
          peerUid: peer ? peer.uid ?? null : null,
          peerStart: peer ? peer.start ?? null : null,
        },
      });
    } catch (err) {
      pending = Promise.reject(err);
    }
    return Promise.resolve(pending)
      .then((result) => {
        if (result?.status === 'inserted'
          && result.eventId === eventId
          && Number.isSafeInteger(result.eventSeq)) {
          return true;
        }
        this._noteSecurityEventFailure({
          type,
          reason: reason ?? null,
          error: result?.error || `append returned status ${result?.status ?? 'missing'}`,
        });
        return false;
      }, (err) => {
        this._noteSecurityEventFailure({ type, reason: reason ?? null, error: err?.message || String(err) });
        return false;
      })
      .catch(() => false);
  }

  _noteSecurityEventFailure({ type, reason, error }) {
    this.securityEventFailures += 1;
    this.lastSecurityEventFailure = {
      type: type ?? null,
      reason: reason ?? null,
      error,
      at: new Date().toISOString(),
    };
    try {
      this.onSecurityEventFailure?.(this.lastSecurityEventFailure);
    } catch (_) { /* an observer must not break the channel */ }
    try {
      process.emitWarning(
        `security event was not recorded: ${error}`,
        { code: 'KAVACH_SECURITY_EVENT_UNRECORDED', detail: `type=${type ?? 'unknown'} reason=${reason ?? ''}` }
      );
    } catch (_) { /* best-effort only */ }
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

  start() {
    this.recorder.open();
    try {
      this.ipcServer.start();
      // Await server ready state to ensure startup completes
      const ready = this.ipcServer.waitForReady()
        .then(() => {
          console.log(`[KAVACH] Core started. IPC socket: ${this.ipcServer.getSocketPath()}`);
          return this;
        })
        .catch((err) => {
          // Don't leave an opened recorder behind if the listener never came up.
          this.recorder.close();
          throw err;
        });
      // Keep a synchronous caller that fires start() without awaiting it (the CLI
      // does this) from turning a startup failure or stop-during-start into an
      // unhandled rejection. Awaiting callers still observe the rejection.
      ready.catch(() => {});
      return ready;
    } catch (err) {
      // Don't leave an opened recorder behind if the listener never came up.
      this.recorder.close();
      throw err;
    }
  }

  async stop() {
    // The socket is unpublished synchronously by ipcServer.stop(), but accepted
    // requests may still be finishing. Keep the recorder open until they have
    // drained so an in-flight request can complete its durable writes; the
    // drain itself is bounded by the server's drainTimeout.
    try {
      await this.ipcServer.stop();
    } finally {
      this.recorder.close();
      console.log('[KAVACH] Core stopped.');
    }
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
    const decision = this.policyEngine.evaluate({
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

    let rootReal;
    try {
      rootReal = this._authorizedRootReal || (this._authorizedRootReal = fs.realpathSync(this.authorizedRoot));
    } catch (_) {
      return { decision: 'DENY', code: 'OUTSIDE_ROOT', reason: 'authorized root unavailable' };
    }

    const requested = path.resolve(rootReal, resource.value);
    let resolved;
    try {
      resolved = fs.realpathSync(requested);
    } catch (_) {
      return { decision: 'DENY', code: 'ENOENT', reason: 'resource does not exist' };
    }
    if (!isInside(rootReal, resolved)) {
      return { decision: 'DENY', code: 'OUTSIDE_ROOT', reason: 'resource outside authorized root' };
    }

    const decision = this.policyEngine.evaluate({
      capability,
      resource: { type: 'path', value: resolved },
    });
    if (decision.decision !== 'ALLOW') {
      return { decision: decision.decision, code: decision.decision, reason: decision.reason };
    }

    try {
      const read = readContained(rootReal, requested, resolved);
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
    const eventId = `capability-${crypto.randomUUID()}`;
    const evidenceFailure = async (reason) => {
      // A failed proof is itself a security event; its own failure is counted
      // and warned about by _recordSecurityEvent rather than swallowed here.
      await this._recordSecurityEvent({
        type: 'capability_evidence_failed',
        reason,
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
    };
    try {
      appended = await this.recorder.appendEvent(session?.sessionId || 'core', {
        eventId,
        eventType: 'runtime.capability',
        timestampNs: BigInt(Date.now()) * 1_000_000n,
        actorType: 'agent',
        actorId: session?.actorId || 'unknown',
        payload: {
          ...metadata,
          // Tool decisions have no byte count. Omit the field rather than
          // storing an explicit undefined, which canonicalisation rejects.
          ...(status === 'ALLOW' && read.bytes !== undefined ? { bytes: read.bytes } : {}),
        },
      });
    } catch (err) {
      return evidenceFailure(err.message);
    }

    // Success is a specific durable outcome, not merely "no exception was
    // thrown". A blocked INSERT, a duplicate id, a corrupted head and a closed
    // database all return a non-inserted status; the content stays withheld
    // until an identifier proves the proof row exists.
    if (appended?.status !== 'inserted'
      || appended.eventId !== eventId
      || !Number.isSafeInteger(appended.eventSeq)
      || appended.eventSeq <= 0
      || typeof appended.eventHash !== 'string'
      || !/^[0-9a-f]{64}$/.test(appended.eventHash)) {
      return evidenceFailure(
        appended?.error || `append returned status ${appended?.status ?? 'missing'}`
      );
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
        eventId: appended.eventId,
        eventSeq: appended.eventSeq,
        eventHash: appended.eventHash,
        sessionId: session?.sessionId ?? null,
        actorId: session?.actorId ?? null,
        adapterId: metadata.adapterId,
        adapterVersion: metadata.adapterVersion,
      },
    });
  }

  // Durable replay protection for legacy side-effect requests. The claim is a
  // SQLite row keyed by (method, requestId): a completed row returns the
  // original result without re-running the handler, and a pending row is
  // refused rather than risking a second child/session. If the first attempt
  // fails before producing a result, the claim is released so a retry can run.
  async _runIdempotent(method, params, context, run) {
    const requestId = context && context.requestId;
    if (!requestId || context.internal || context.managed) return run();
    const claim = this.recorder.claimIdempotentRequest(method, requestId, params);
    if (claim.replayed) return { ...claim.result, replayed: true };
    let result;
    try {
      result = await run();
    } catch (err) {
      try { this.recorder.releaseIdempotentRequest(method, requestId); } catch (_) { /* pending row remains fail-closed */ }
      throw err;
    }
    this.recorder.completeIdempotentRequest(method, requestId, result);
    return { ...result, replayed: false };
  }

  _startSession(params = {}, context = {}) {
    // A managed connection does not get to name its own session.
    const bound = this._bindIdentity(context, params);
    if (bound) return { sessionId: bound.sessionId, actorId: bound.actorId, status: 'started' };
    const { sessionId, actorType = 'agent', actorId = 'unknown' } = params || {};
    if (!sessionId) throw new Error('sessionId required');
    // Register before the session exists in memory. A session that cannot be
    // registered is not started, so an empty session remains distinguishable
    // from one whose evidence was deleted.
    this.recorder.registerSession(sessionId, { actorType, actorId });
    this.sessions.set(sessionId, { actorType, actorId, startedAt: Date.now() });
    return { sessionId, status: 'started' };
  }

  // readProtected releases bytes directly, so it carries its own proof. The
  // contract capability path records runtime.capability after its read; this is
  // the same gate for callers that use the lower-level method, and it withholds
  // the bytes if the proof row cannot be inserted.
  async _readProtectedWithEvidence(params = {}, context = {}) {
    const read = this._protectedRead(params, context);
    if (read.decision !== 'ALLOW') return read;
    const eventId = `read-${crypto.randomUUID()}`;
    let appended;
    try {
      appended = await this.recorder.appendEvent(context.session?.sessionId || 'core', {
        eventId,
        eventType: 'runtime.capability',
        timestampNs: BigInt(Date.now()) * 1_000_000n,
        actorType: 'agent',
        actorId: context.session?.actorId || 'unknown',
        payload: {
          operation: 'fs.read',
          resource: params.resource,
          decision: 'ALLOW',
          result: 'ALLOW',
          code: 'OK',
          path: read.path,
          bytes: read.bytes,
          requestId: context.requestId ?? null,
        },
      });
    } catch (err) {
      appended = { status: 'unavailable', error: err.message };
    }
    if (appended?.status !== 'inserted'
      || appended.eventId !== eventId
      || !Number.isSafeInteger(appended.eventSeq)
      || appended.eventSeq <= 0) {
      await this._recordSecurityEvent({
        type: 'read_evidence_failed',
        reason: appended?.error || `append returned status ${appended?.status ?? 'missing'}`,
        peer: context.peer,
        session: context.session || null,
      });
      return {
        decision: 'DENY',
        code: 'EVIDENCE_UNAVAILABLE',
        reason: 'evidence write failed; content not released',
      };
    }
    return {
      ...read,
      evidence: {
        eventId: appended.eventId,
        eventSeq: appended.eventSeq,
        eventHash: appended.eventHash,
      },
    };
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
        return { status: 'ok', recorder: !!this.recorder.db };

      case 'registerManagedSession':
        return this.registerManagedSession(params || {}, context);

      case 'launchAgent':
        return this._runIdempotent('launchAgent', params || {}, context, () => this.launchAgent(params || {}, context));

      case 'startSession':
        return this._runIdempotent('startSession', params || {}, context, () => this._startSession(params || {}, context));

      case 'ingestEvent': {
        const bound = this._bindIdentity(context, params);
        const { eventType, payload, eventId, timestampNs } = params || {};
        const sessionId = bound ? bound.sessionId : (params || {}).sessionId;
        if (!sessionId || !eventType || !eventId) {
          throw new Error('sessionId, eventType, eventId required');
        }
        if (typeof sessionId !== 'string') {
          throw new Error('sessionId must be a string');
        }
        if (typeof eventType !== 'string' || typeof eventId !== 'string') {
          throw new Error('eventType and eventId must be strings');
        }
        const actorType = bound ? 'agent' : ((params || {}).actorType ?? 'agent');
        const actorId = bound ? bound.actorId : ((params || {}).actorId ?? 'unknown');
        if (typeof actorType !== 'string' || actorType.length === 0
          || typeof actorId !== 'string' || actorId.length === 0) {
          throw new Error('actorType and actorId must be non-empty strings');
        }
        // Do not coerce bad input into a plausible value. Existing producers
        // send milliseconds in this v1 field while newer code sends nanoseconds;
        // the field is accepted as a non-negative safe integer and its unit is
        // documented as ambiguous for v1. v2 records carry unambiguous ns.
        const stamp = timestampNs === undefined ? Date.now() : timestampNs;
        if (!Number.isSafeInteger(stamp) || stamp < 0) {
          throw new Error('timestampNs must be a non-negative safe integer');
        }
        // An omitted payload is an empty one; an explicit non-object is rejected
        // rather than coerced into something that looks valid in evidence.
        if (payload !== undefined
          && (payload === null || typeof payload !== 'object' || Array.isArray(payload))) {
          throw new Error('payload must be an object');
        }
        const result = this.recorder.appendEvent(sessionId, {
          eventId,
          eventType,
          timestampNs: stamp,
          actorType,
          actorId,
          payload: payload ?? {}
        });
        return result;
      }

      case 'evaluatePolicy': {
        const { capability, resource } = params || {};
        if (!capability || !resource) throw new Error('capability and resource required');
        return this.policyEngine.evaluate({ capability, resource });
      }

      // Privileged read, in the runtime-independent shape. The contract layer
      // validates the request and the evidence carries adapter attribution; the
      // read itself is the same gate as readProtected, not a second one.
      case 'capability':
        return this.capability(params || {}, context);

      case 'readProtected':
        return this._readProtectedWithEvidence(params || {}, context);

      case 'verifyChain': {
        const { sessionId } = params || {};
        if (!sessionId) throw new Error('sessionId required');
        return this.recorder.verifyChain(sessionId);
      }

      case 'getEvents': {
        const { sessionId, limit = 1000, offset = 0 } = params || {};
        if (!sessionId) throw new Error('sessionId required');
        return { events: this.recorder.getEvents(sessionId, limit, offset) };
      }

      case 'countEvents': {
        const { sessionId } = params || {};
        if (!sessionId) throw new Error('sessionId required');
        return { count: this.recorder.countEvents(sessionId) };
      }

      case 'getHead': {
        const { sessionId } = params || {};
        if (!sessionId) throw new Error('sessionId required');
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
