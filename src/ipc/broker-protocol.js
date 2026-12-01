'use strict';

// Stage 2G: a capability broker for a cross-principal agent.
//
// Prototype only. It is not constructed by KavachCore and it owns no socket;
// the peer objects below are the shape the kernel helper returns. That is the
// point: the protocol can be reviewed and tested before a service identity
// exists, without pretending a mocked uid is a real OS boundary.
//
// The broker never returns a private key, a database handle, a raw file, an
// execution result, or an arbitrary command decision. It maps one admitted
// session, one exact capability and one bounded request to one audited effect.

import crypto from 'node:crypto';

export const BROKER_PROTOCOL_VERSION = 1;
export const SESSION_TTL_MS = 300000;
export const MAX_SEQ = Number.MAX_SAFE_INTEGER;

// resource is matched exactly against the session's capability list. There is
// deliberately no prefix, glob or wildcard expansion.
export const BROKER_OPERATIONS = Object.freeze({
  'state.read': Object.freeze({
    resources: ['policy.public', 'trust.public', 'evidence.summary'],
    effect: 'read',
  }),
  'state.append': Object.freeze({
    resources: ['evidence.audit'],
    effect: 'append',
  }),
  'state.verify': Object.freeze({
    resources: ['evidence.chain'],
    effect: 'verify',
  }),
  'policy.query': Object.freeze({
    resources: ['policy.public'],
    effect: 'query',
  }),
  // Policy decision only. There is no spawn, shell, argv or executable field.
  'tool.exec': Object.freeze({
    resources: ['tool:read', 'tool:write', 'tool:search'],
    effect: 'policy_decision_only',
  }),
});

const REQUEST_FIELDS = new Set(['sessionId', 'actorId', 'method', 'params', 'seq', 'trustEpoch']);
const PARAM_FIELDS = new Set(['resource', 'reason', 'requestId']);
const UNSAFE_KEYS = new Set([
  'path', 'paths', 'argv', 'args', 'command', 'commands', 'executable', 'binary',
  'uid', 'gid', 'euid', 'egid', 'root', 'cwd', 'env', 'shell', 'script',
]);

function deny(code, reason) {
  return { decision: 'DENY', code, reason };
}

function isPeer(peer) {
  return Boolean(peer)
    && Number.isInteger(peer.uid) && peer.uid >= 0
    && Number.isInteger(peer.pid) && peer.pid > 0
    && Number.isInteger(peer.start) && peer.start > 0;
}

function samePeer(a, b) {
  return a.uid === b.uid && a.pid === b.pid && a.start === b.start;
}

function unsafeKey(value, depth = 0) {
  if (depth > 4 || value === null || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = unsafeKey(item, depth + 1);
      if (found) return found;
    }
    return null;
  }
  for (const [key, child] of Object.entries(value)) {
    if (UNSAFE_KEYS.has(key)) return key;
    const found = unsafeKey(child, depth + 1);
    if (found) return found;
  }
  return null;
}

function validCapability(capability) {
  if (typeof capability !== 'string') return false;
  const colon = capability.indexOf(':');
  if (colon <= 0) return false;
  const method = capability.slice(0, colon);
  const resource = capability.slice(colon + 1);
  const operation = BROKER_OPERATIONS[method];
  return Boolean(operation) && operation.resources.includes(resource);
}

export class BrokerProtocol {
  constructor({ trust, signer = null, coreUid = 499, agentUid = 501, now = () => Date.now() } = {}) {
    if (!trust || !Number.isInteger(trust.epoch)) throw new Error('the broker requires a trust anchor');
    if (!Number.isInteger(coreUid) || !Number.isInteger(agentUid) || coreUid === agentUid) {
      throw new Error('core and agent uids must be distinct integers');
    }
    this.trust = trust;
    this.signer = signer;
    this.coreUid = coreUid;
    this.agentUid = agentUid;
    this.now = now;
    this.admissions = new Map();
    this.sessions = new Map();
    this.revoked = new Set();
  }

  // The future root spawner/launch authority calls this after the kernel has
  // reported the spawned child. A caller cannot choose the uid. `ticket` lets
  // the Core bind the one-time ticket it already minted into the launch
  // request; when absent the broker mints one.
  issueAdmission({ peer, sessionId, actorId, capabilities, ttlMs = 30000, ticket = null } = {}) {
    if (!isPeer(peer)) throw new Error('an admission requires a kernel-shaped peer identity');
    if (peer.uid !== this.agentUid) throw new Error('admission peer does not have the agent uid');
    if (ticket !== null && (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket))) {
      throw new Error('an admission ticket must be 64 hex characters');
    }
    if (ticket !== null && this.admissions.has(ticket)) {
      throw new Error('this admission ticket already exists');
    }
    if (typeof sessionId !== 'string' || sessionId.length === 0 || sessionId.length > 128) {
      throw new Error('a bounded sessionId is required');
    }
    if (typeof actorId !== 'string' || actorId.length === 0 || actorId.length > 128) {
      throw new Error('a bounded actorId is required');
    }
    if (!Array.isArray(capabilities) || capabilities.length === 0) {
      throw new Error('an admission requires at least one exact capability');
    }
    if (capabilities.some((capability) => !validCapability(capability))) {
      throw new Error('capability is unknown or not exact');
    }
    if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > 300000) throw new Error('admission ttl is out of range');
    const issued = ticket !== null ? ticket : crypto.randomBytes(32).toString('hex');
    const record = {
      ticket: issued,
      peer: { uid: peer.uid, pid: peer.pid, start: peer.start },
      sessionId,
      actorId,
      capabilities: [...new Set(capabilities)],
      expiresAt: this.now() + ttlMs,
      used: false,
    };
    this.admissions.set(issued, record);
    return { ticket: issued, expiresAt: record.expiresAt, sessionId, actorId, capabilities: [...record.capabilities] };
  }

  // A ticket is single-use and is bound to the exact kernel process that was
  // launched. Replaying it, moving it to another pid/start, or using it after
  // expiry is a denial, not a new session.
  admit({ ticket, peer } = {}) {
    if (typeof ticket !== 'string' || ticket.length !== 64) return deny('TICKET_INVALID', 'admission ticket is malformed');
    const record = this.admissions.get(ticket);
    if (!record) return deny('TICKET_UNKNOWN', 'admission ticket is unknown');
    if (record.used) return deny('TICKET_REPLAYED', 'admission ticket was already used');
    if (record.expiresAt < this.now()) {
      this.admissions.delete(ticket);
      return deny('TICKET_EXPIRED', 'admission ticket has expired');
    }
    if (!isPeer(peer) || !samePeer(record.peer, peer)) {
      return deny('TICKET_PEER_MISMATCH', 'admission ticket belongs to a different process');
    }
    record.used = true;
    this.admissions.delete(ticket);
    const session = {
      sessionId: record.sessionId,
      actorId: record.actorId,
      peer: { ...record.peer },
      capabilities: [...record.capabilities],
      trustEpoch: this.trust.epoch,
      lastSeq: 0,
      expiresAt: this.now() + SESSION_TTL_MS,
      revoked: false,
    };
    this.sessions.set(session.sessionId, session);
    return {
      decision: 'ALLOW',
      sessionId: session.sessionId,
      actorId: session.actorId,
      trustEpoch: session.trustEpoch,
      expiresAt: session.expiresAt,
      capabilities: [...session.capabilities],
    };
  }

  revoke(sessionId) {
    this.revoked.add(sessionId);
    const session = this.sessions.get(sessionId);
    if (session) session.revoked = true;
  }

  // The single authorization point. Returns a decision, never an effect that
  // executes anything. `request` is untrusted input.
  authorize({ peer, request } = {}) {
    if (!isPeer(peer)) return deny('PEER_UNIDENTIFIED', 'peer identity is unavailable');
    if (peer.uid !== this.agentUid) return deny('UID_NOT_AUTHORIZED', 'peer is not the managed agent uid');
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
      return deny('REQUEST_MALFORMED', 'request must be an object');
    }
    for (const field of Object.keys(request)) {
      if (!REQUEST_FIELDS.has(field)) return deny('REQUEST_FIELD_UNKNOWN', `unknown request field: ${field}`);
    }
    if (typeof request.sessionId !== 'string' || request.sessionId.length === 0) {
      return deny('SESSION_MISSING', 'sessionId is required');
    }
    const session = this.sessions.get(request.sessionId);
    if (!session) return deny('SESSION_UNKNOWN', 'session is not admitted');
    if (!samePeer(peer, session.peer)) return deny('SESSION_PEER_MISMATCH', 'session belongs to a different process');
    if (session.revoked || this.revoked.has(session.sessionId)) return deny('SESSION_REVOKED', 'session was revoked');
    if (session.expiresAt < this.now()) return deny('SESSION_EXPIRED', 'session has expired');
    if (request.actorId !== session.actorId) return deny('ACTOR_MISMATCH', 'actor is not bound to this session');
    if (request.trustEpoch !== this.trust.epoch || session.trustEpoch !== this.trust.epoch) {
      return deny('TRUST_EPOCH_STALE', 'request or session predates the current trust epoch');
    }
    if (!Number.isInteger(request.seq) || request.seq <= 0 || request.seq > MAX_SEQ) {
      return deny('SEQ_INVALID', 'sequence must be a positive integer');
    }
    if (request.seq <= session.lastSeq) return deny('SEQ_REPLAYED', 'sequence was already used');
    if (request.seq !== session.lastSeq + 1) return deny('SEQ_GAP', 'sequence gap');

    const operation = BROKER_OPERATIONS[request.method];
    if (!operation) return deny('UNKNOWN_OPERATION', `operation is not permitted: ${String(request.method)}`);
    const params = request.params;
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      return deny('PARAMS_MALFORMED', 'params must be an object');
    }
    const unsafe = unsafeKey(params);
    if (unsafe) return deny('UNSAFE_PARAMETER', `parameter is not allowed: ${unsafe}`);
    for (const field of Object.keys(params)) {
      if (!PARAM_FIELDS.has(field)) return deny('PARAM_FIELD_UNKNOWN', `unknown parameter: ${field}`);
    }
    if (typeof params.resource !== 'string' || params.resource.length === 0 || params.resource.length > 128) {
      return deny('RESOURCE_MISSING', 'resource is required');
    }
    if (params.reason !== undefined && (typeof params.reason !== 'string' || params.reason.length > 500)) {
      return deny('REASON_MALFORMED', 'reason must be a bounded string');
    }
    if (params.requestId !== undefined && (typeof params.requestId !== 'string' || params.requestId.length > 128)) {
      return deny('REQUEST_ID_MALFORMED', 'requestId must be a bounded string');
    }
    const capability = `${request.method}:${params.resource}`;
    if (!session.capabilities.includes(capability)) {
      return deny('RESOURCE_NOT_GRANTED', 'resource is outside the admitted capability set');
    }

    session.lastSeq = request.seq;
    return {
      decision: 'ALLOW',
      effect: operation.effect,
      method: request.method,
      resource: params.resource,
      sessionId: session.sessionId,
      actorId: session.actorId,
      seq: request.seq,
      trustEpoch: this.trust.epoch,
      requestId: params.requestId ?? null,
    };
  }

  close() {
    this.admissions.clear();
    this.sessions.clear();
    this.revoked.clear();
  }
}
