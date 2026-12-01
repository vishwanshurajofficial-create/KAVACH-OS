'use strict';

// Core-owned lifecycle for a managed runtime.
//
// The supervisor is the only path from "an adapter described a runtime" to "a
// session exists". It cannot create a session by itself: process creation is the
// Core's (Phase G3), and the supervisor drives that through an injected launch
// function and then verifies what came back.
//
// The failure rule is the point of the whole class: any security transition that
// cannot be completed ends the run in CLOSED, with no session, no unmanaged
// attempt, and the process (if one was started) killed. There is no degraded mode.

import fs from 'node:fs';
import { SUPERVISOR_STATES, canTransition, COMPAT_LEVELS } from './contract.js';
import { validateAdapter } from './adapters/base.js';

export class ManagedExecutionSupervisor {
  constructor({ launch, verify, isolation } = {}) {
    if (typeof launch !== 'function') throw new Error('supervisor requires a launch function (Core-owned)');
    if (typeof verify !== 'function') throw new Error('supervisor requires a verify function (kernel identity)');
    if (!isolation || typeof isolation.prepare !== 'function') throw new Error('supervisor requires an isolation backend');
    this.launch = launch;
    this.verify = verify;
    this.isolation = isolation;
    this.state = null;
    this.transitions = [];
    this.session = null;
    this.reason = null;
  }

  _to(next, note) {
    if (!SUPERVISOR_STATES.includes(next)) throw new Error(`unknown supervisor state: ${next}`);
    if (this.state === null) {
      if (next !== 'DISCOVERED') throw new Error(`supervisor must start at DISCOVERED, not ${next}`);
    } else if (!canTransition(this.state, next)) {
      throw new Error(`illegal supervisor transition ${this.state} -> ${next}`);
    }
    this.transitions.push({ from: this.state, to: next, at: new Date().toISOString(), note: note ?? null });
    this.state = next;
  }

  _close(reason, childPid) {
    if (childPid) {
      try { process.kill(childPid, 'SIGKILL'); } catch (_) { /* already gone */ }
    }
    // CLOSED is reachable from every state, including from a failed transition.
    if (this.state !== 'CLOSED') {
      try { this._to('CLOSED', reason); } catch (_) { this.state = 'CLOSED'; }
    }
    this.reason = reason;
    this.session = null;
    return this.result();
  }

  result() {
    return {
      state: this.state,
      session: this.session,
      reason: this.reason,
      transitions: this.transitions,
      binary: this.binary ?? null,
      identity: this.identity ?? null,
      plan: this.plan ?? null,
    };
  }

  async start(adapter, { protectedRoots, cwd, env, args, expectParentPid } = {}) {
    this.state = null;
    this.transitions = [];
    this.session = null;
    this.reason = null;
    this.binary = null;
    this.identity = null;
    this.plan = null;
    this._to('DISCOVERED');

    // 1. DISCOVERED -> VALIDATED: the adapter must be a well-formed declaration,
    // and the runtime must exist as a real, executable, non-replaced file.
    const validated = validateAdapter(adapter);
    if (!validated.ok) return this._close(`adapter invalid: ${validated.reason}`);
    if (validated.adapter.declared === COMPAT_LEVELS.UNSUPPORTED) {
      return this._close('runtime declares no supported compatibility level');
    }

    let executable;
    try {
      executable = validated.adapter.resolveExecutable();
    } catch (err) {
      return this._close(`runtime not available: ${err.message}`);
    }
    try {
      const stat = fs.statSync(executable);
      if (!stat.isFile()) return this._close(`runtime executable is not a regular file: ${executable}`);
      fs.accessSync(executable, fs.constants.X_OK);
      this.binary = {
        path: fs.realpathSync(executable),
        size: stat.size, ino: stat.ino, uid: stat.uid, mtimeMs: stat.mtimeMs,
      };
    } catch (err) {
      return this._close(`runtime executable unusable: ${err.message}`);
    }
    this._to('VALIDATED', `runtime ${validated.adapter.id}@${validated.adapter.version}`);

    // Optional adapter runtime check (version discovery and validation for a
    // runtime that has one). A declared adapter without it is unaffected, so the
    // contract stays v1-compatible; a check that fails closes the run rather than
    // launching something the adapter says it cannot support.
    if (typeof validated.adapter.validateRuntime === 'function') {
      let check;
      try {
        check = validated.adapter.validateRuntime();
      } catch (err) {
        return this._close(`runtime validation failed: ${err.message}`);
      }
      if (!check || check.ok !== true) {
        const code = check && check.code ? check.code : 'RUNTIME_UNSUPPORTED';
        const reason = check && check.reason ? check.reason : 'adapter rejected the installed runtime';
        return this._close(`${code}: ${reason}`);
      }
      this.runtime = { version: check.version ?? null, code: 'OK' };
    }

    // What to launch is the adapter's declaration unless the caller pins argv.
    // The adapter can name argv; it cannot add a grant, an identity or an env.
    let launchArgs;
    try {
      launchArgs = Array.isArray(args) ? args : validated.adapter.launchArgs();
    } catch (err) {
      return this._close(`runtime launch declaration failed: ${err.message}`);
    }
    if (!Array.isArray(launchArgs) || launchArgs.some((a) => typeof a !== 'string')) {
      return this._close('runtime launch declaration is not a list of arguments');
    }

    // 2. VALIDATED -> POLICY_BOUND: the protected-root set has to be real before
    // anything is called protected.
    if (!Array.isArray(protectedRoots) || protectedRoots.length === 0) {
      return this._close('no protected roots supplied: refusing to start an unprotected session');
    }
    let roots;
    try {
      roots = this.isolation.prepare({ executable: this.binary.path, args: launchArgs, protectedRoots }).protectedRoots;
    } catch (err) {
      return this._close(`protected roots invalid: ${err.message}`);
    }
    this._to('POLICY_BOUND', `${roots.length} protected root(s)`);

    // 3. POLICY_BOUND -> ISOLATION_PREPARED: the backend must exist and must
    // claim the guarantee this session depends on. No fallback when it does not.
    if (!this.isolation.available()) {
      return this._close('no isolation backend available: refusing protected mode');
    }
    const guarantees = typeof this.isolation.guarantees === 'function' ? this.isolation.guarantees() : {};
    if (guarantees.protectedReadDenied !== true) {
      return this._close('isolation backend does not guarantee protected-read denial');
    }
    this.plan = { backendId: this.isolation.id, backendVersion: this.isolation.version, protectedRoots: roots };
    this._to('ISOLATION_PREPARED', this.isolation.id);

    // 4. ISOLATION_PREPARED -> LAUNCHED: Core-owned spawn. The supervisor never
    // spawns; it asks the Core and refuses anything that does not come back with
    // a pid and a Core-assigned session.
    let launched;
    try {
      launched = await this.launch({
        executable: this.binary.path,
        args: launchArgs,
        protectedRoots: roots,
        cwd,
        env,
        runtime: { id: validated.adapter.id, version: validated.adapter.version },
      });
    } catch (err) {
      return this._close(`launch refused: ${err.message}`);
    }
    const pid = Number(launched?.pid);
    if (!Number.isInteger(pid) || pid <= 0) return this._close('launch produced no pid');
    if (typeof launched.sessionId !== 'string' || launched.sessionId.length === 0) {
      return this._close('launch produced no Core-assigned session', pid);
    }
    this._to('LAUNCHED', `pid ${pid}`);

    // 5. LAUNCHED -> PEER_VERIFIED: what the kernel says the process is, not what
    // the launch says. uid and parentage together are the check uid alone was not.
    let identity;
    try {
      identity = await this.verify(pid);
    } catch (err) {
      return this._close(`peer identity unavailable: ${err.message}`, pid);
    }
    if (!identity || typeof identity.uid !== 'number' || typeof identity.start !== 'number') {
      return this._close('peer identity incomplete', pid);
    }
    if (identity.uid !== process.getuid()) {
      return this._close(`peer uid ${identity.uid} is not the Core uid ${process.getuid()}`, pid);
    }
    // Parentage is the check uid alone cannot make. In-process callers expect
    // their own pid; a client that asked an out-of-process Core to launch passes
    // the Core's pid, as reported by the Core that spawned it.
    let resolvedParent = process.pid;
    if (Number.isInteger(expectParentPid)) resolvedParent = expectParentPid;
    else if (typeof expectParentPid === 'function') {
      const candidate = Number(expectParentPid(launched));
      if (Number.isInteger(candidate) && candidate > 0) resolvedParent = candidate;
      else return this._close('the launching Core pid is unknown: parentage cannot be verified', pid);
    }
    const expectedParent = resolvedParent;
    if (identity.ppid !== expectedParent) {
      return this._close(`peer ppid ${identity.ppid} is not the launching Core (${expectedParent})`, pid);
    }
    this.identity = identity;
    this._to('PEER_VERIFIED', `pid ${identity.pid} start ${identity.start}`);

    // 6. PEER_VERIFIED -> READY. Only now does a session exist to hand back.
    this.session = {
      sessionId: launched.sessionId,
      actorId: launched.actorId ?? null,
      pid,
      start: identity.start,
      runtime: { id: validated.adapter.id, version: validated.adapter.version },
      protectedRoots: roots,
    };
    this._to('READY');
    return this.result();
  }

  stop() {
    if (this.state !== 'READY') return this.result();
    this._to('STOPPING');
    const pid = this.session?.pid;
    if (pid) { try { process.kill(pid, 'SIGTERM'); } catch (_) { /* already gone */ } }
    this._to('CLOSED', 'stopped');
    return this.result();
  }
}
