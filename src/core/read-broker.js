'use strict';

// Controlled filesystem-read gateway.
//
// The agent calls read(); this module decides nothing on its own. It asks the
// authenticated Core for an authoritative decision and only an exact 'ALLOW'
// lets the read happen. Every other shape - DENY, REQUIRE_APPROVAL,
// NEEDS_REVIEW, an unknown decision string, a malformed result, a timeout or an
// unreachable Core - is a denial here too.
//
// The bytes are fetched by the Core. This process holds no filesystem read, so
// an OS sandbox around the agent cannot be widened into a bypass: there is
// nothing here to widen.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createIPCClient } from '../ipc/ipc-server.js';
import { CONTRACT_VERSION } from '../runtime/contract.js';
import {
  MAX_READ_BYTES,
  denyError,
  isInside,
  verifyUnchanged,
} from './protected-read.js';

const CAPABILITY_FS_READ = 'fs.read';
const EVENT_DECISION = 'fs.read.decision';
const EVENT_RESULT = 'fs.read.result';

export {
  CAPABILITY_FS_READ,
  MAX_READ_BYTES,
  EVENT_DECISION,
  EVENT_RESULT,
};

// Only a well-formed object carrying exactly 'ALLOW' permits. Priors that can
// fail open (truthiness, `.allowed`, unknown strings) are deliberately absent.
function isAuthoritativeAllow(result) {
  return result !== null
    && typeof result === 'object'
    && !Array.isArray(result)
    && result.decision === 'ALLOW';
}

export class ReadBroker {
  constructor({ socketPath, psk, client, managed = false, authorizedRoot, sessionId, actorId = 'broker', connectionTimeout, contract = false } = {}) {
    // An explicit socket is required so a missing argument can never silently
    // fall back to the production ~/.kavach socket.
    if (typeof socketPath !== 'string' || socketPath.length === 0) {
      throw new Error('ReadBroker requires an explicit socketPath');
    }
    // A psK is required unless the channel is managed: a managed connection is
    // authenticated by kernel peer identity and needs no reusable secret.
    if (!managed && (typeof psk !== 'string' || psk.length === 0)) {
      throw new Error('ReadBroker requires a PSK');
    }
    if (typeof authorizedRoot !== 'string' || authorizedRoot.length === 0) {
      throw new Error('ReadBroker requires authorizedRoot');
    }
    // Contract mode expresses the same read as one universal capability request
    // (Runtime Contract v1) instead of evaluatePolicy-then-readProtected. The
    // Core then owns containment, policy, the openat read and the evidence in a
    // single call, so there is one authority rather than two rounds that could
    // disagree.
    this.contract = contract === true;
    if (typeof sessionId !== 'string' || sessionId.length === 0) {
      throw new Error('ReadBroker requires sessionId');
    }

    this.socketPath = socketPath;
    this.psk = psk;
    this.managed = managed;
    this.authorizedRoot = fs.realpathSync(authorizedRoot);
    this.sessionId = sessionId;
    this.actorId = actorId;
    this.connectionTimeout = connectionTimeout;
    this.client = client || null;
    this.connecting = null;
  }

  async _ensureConnected() {
    if (this.client) {
      this._adoptIdentity();
      return;
    }
    // One in-flight attempt shared by concurrent reads; without this every
    // concurrent read opens its own socket and leaks all but the last.
    if (this.connecting) return this.connecting;
    this.connecting = (async () => {
      const client = createIPCClient({
        socketPath: this.socketPath,
        psk: this.psk,
        managed: this.managed,
        connectionTimeout: this.connectionTimeout,
      });
      await client.connect();
      this.client = client;
      this._adoptIdentity();
    })().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  // On a managed channel the Core assigns the session once, from the launch
  // identity. The broker records under that id, not one it chose itself.
  _adoptIdentity() {
    const session = this.client && this.client.session;
    if (!session) return;
    this.sessionId = session.sessionId;
    this.actorId = session.actorId;
  }

  async _record(eventType, payload) {
    const result = await this.client.request('ingestEvent', {
      sessionId: this.sessionId,
      eventType,
      actorType: 'broker',
      actorId: this.actorId,
      payload,
      eventId: crypto.randomUUID(),
      timestampNs: Date.now(),
    });
    // The broker withholds bytes unless the proof row is durably inserted. A
    // blocked INSERT surfaces as status 'unavailable'/'corrupted' rather than
    // an exception, so status must be checked explicitly, not just catches.
    if (!result
      || result.status !== 'inserted'
      || typeof result.eventId !== 'string'
      || !Number.isSafeInteger(result.eventSeq)
      || result.eventSeq <= 0) {
      throw denyError('EVIDENCE', 'evidence append failed');
    }
    return result;
  }

  // Best effort: the outcome is already a denial, so a failed audit write must
  // not change it (and must not turn a denial into an error the caller retries).
  async _deny(code, reason, resourcePath) {
    try {
      await this._record(EVENT_DECISION, {
        capability: CAPABILITY_FS_READ,
        path: resourcePath,
        decision: 'DENY',
        reason,
        code,
      });
    } catch (_) { /* ignore: deny stands regardless */ }
    return denyError(code, reason);
  }

// Kept as a method because the swap tests call it directly; the implementation
// lives in protected-read.js so the Core and this process share one copy.
  _verifyUnchanged(fd, requested, resolved) {
    verifyUnchanged(fd, requested, resolved);
  }

  // The bytes are fetched by the Core, which re-checks containment and policy
  // itself: a caller cannot use this as a raw read oracle even if it lies about
  // the earlier decision.
  async _readProtected(resolved) {
    let result;
    try {
      result = await this.client.request('readProtected', {
        capability: CAPABILITY_FS_READ,
        resource: { type: 'path', value: resolved },
        sessionId: this.sessionId,
        actorId: this.actorId,
      });
    } catch (err) {
      throw denyError('CORE_UNAVAILABLE', `core refused the read: ${err && err.message}`);
    }

    if (!result || typeof result !== 'object' || result.decision !== 'ALLOW'
      || typeof result.content !== 'string') {
      const code = (result && typeof result.code === 'string') ? result.code : 'UNKNOWN_DECISION';
      const reason = (result && typeof result.reason === 'string')
        ? result.reason
        : 'no authoritative ALLOW with content';
      throw denyError(code, reason);
    }
    return result;
  }

  // One contract call, one decision, one evidence event. ALLOW requires the
  // contract's own status and the actual bytes: a status without content is not
  // an ALLOW here, which is what stops a denial-shaped reply leaking anything.
  async _readViaContract(capability, resolved, resource) {
    let result;
    try {
      result = await this.client.request('capability', {
        contractVersion: CONTRACT_VERSION,
        requestId: `broker-${crypto.randomUUID()}`,
        operation: capability,
        resource: { type: 'path', value: resolved },
      });
    } catch (err) {
      throw denyError('CORE_UNAVAILABLE', `core refused the request: ${err && err.message}`);
    }

    const allowed = result !== null
      && typeof result === 'object'
      && !Array.isArray(result)
      && result.status === 'ALLOW'
      && typeof result.content === 'string';
    if (!allowed) {
      const code = (result && typeof result.code === 'string') ? result.code : 'UNKNOWN_DECISION';
      const reason = (result && typeof result.reason === 'string')
        ? result.reason
        : 'no authoritative ALLOW with content';
      throw await this._deny(code, reason, resolved);
    }

    await this._record(EVENT_DECISION, {
      capability,
      path: resolved,
      decision: 'ALLOW',
      reason: typeof result.reason === 'string' ? result.reason : 'allowed',
      requestId: result.requestId ?? null,
    });
    const bytes = typeof result.bytes === 'number' ? result.bytes : result.content.length;
    await this._record(EVENT_RESULT, { status: 'ok', path: resolved, bytes });

    return {
      decision: 'ALLOW',
      reason: typeof result.reason === 'string' ? result.reason : 'allowed',
      path: resolved,
      bytes,
      content: result.content,
      evidence: result.evidence ?? null,
    };
  }

  async read(request) {
    const capability = request && request.capability;
    const resource = request && request.resource;

    if (capability !== CAPABILITY_FS_READ) {
      throw await this._deny('UNSUPPORTED_CAPABILITY', `capability not granted: ${String(capability)}`, null);
    }
    if (!resource || resource.type !== 'path'
      || typeof resource.value !== 'string' || resource.value.length === 0) {
      throw await this._deny('MALFORMED_RESOURCE', 'malformed resource', null);
    }

    // realpath resolves '..' and every symlink, so traversal and symlink escapes
    // collapse into the same containment check below.
    let resolved;
    const requested = path.resolve(this.authorizedRoot, resource.value);
    try {
      resolved = fs.realpathSync(requested);
    } catch (_) {
      throw await this._deny('ENOENT', 'resource does not exist', null);
    }

    if (!isInside(this.authorizedRoot, resolved)) {
      throw await this._deny('OUTSIDE_ROOT', 'resource outside authorized root', resolved);
    }

    try {
      await this._ensureConnected();
    } catch (_) {
      throw await this._deny('CORE_UNAVAILABLE', 'core unavailable', resolved);
    }

    if (this.contract) {
      return this._readViaContract(capability, resolved, resource);
    }

    let decision;
    try {
      // The path sent for evaluation is the resolved one, never the raw request.
      decision = await this.client.request('evaluatePolicy', {
        capability,
        resource: { type: 'path', value: resolved },
      });
    } catch (err) {
      const code = /unauthori[sz]ed/i.test(String(err && err.message))
        ? 'UNAUTHENTICATED'
        : 'CORE_UNAVAILABLE';
      throw await this._deny(code, `core refused the request: ${err && err.message}`, resolved);
    }

    if (!isAuthoritativeAllow(decision)) {
      const reason = (decision && typeof decision === 'object' && typeof decision.reason === 'string')
        ? decision.reason
        : 'no authoritative ALLOW decision';
      const code = (decision && typeof decision === 'object' && typeof decision.decision === 'string')
        ? decision.decision
        : 'UNKNOWN_DECISION';
      throw await this._deny(code, reason, resolved);
    }

    // Strict here: an ALLOW that cannot be recorded is not granted.
    await this._record(EVENT_DECISION, {
      capability,
      path: resolved,
      decision: 'ALLOW',
      reason: typeof decision.reason === 'string' ? decision.reason : 'allowed',
    });

    let read;
    try {
      read = await this._readProtected(resolved);
    } catch (err) {
      if (err && err.kavachCode) throw await this._deny(err.kavachCode, err.message, resolved);
      throw err;
    }

    await this._record(EVENT_RESULT, { status: 'ok', path: read.path, bytes: read.bytes });

    return {
      decision: 'ALLOW',
      reason: typeof read.reason === 'string' ? read.reason : 'allowed',
      path: read.path,
      bytes: read.bytes,
      content: read.content,
    };
  }

  close() {
    if (this.client) {
      this.client.close();
      this.client = null;
    }
  }
}
