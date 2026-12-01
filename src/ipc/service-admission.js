'use strict';

// P1A-04: the socket-level admission that closes the launch race.
//
// Stage 2G's broker had the right decisions but the wrong trust origin: a caller
// handed `issueAdmission` a peer object, so "the kernel said this pid exists" and
// "the Core was told this pid exists" were the same input. In service mode they
// are different facts and only one of them is evidence.
//
// The order that must hold, and that this module enforces by construction:
//
//   spawner  --(kernel pid/start/ppid of the child it just created)-->  reserve()
//   Core     --(binds session to that exact pid:start)-->               consume()
//   agent    --(connects; kernel reports the same pid:start)-->         bind()
//   agent    --(first request)-->                                       authorize()
//
// A connection that arrives before consume() is held, never admitted, and is
// refused when the reservation window closes. A process that connects with a
// pid:start the spawner never reported cannot be admitted even if it guesses the
// ticket, because the ticket is only ever paired with a reservation record.
//
// Everything here is user-space. The peer identities are numbers a test supplies.
// No claim about real cross-UID separation is made by this file.

import crypto from 'node:crypto';
import { BrokerProtocol } from './broker-protocol.js';

export const ADMISSION_PROTOCOL_VERSION = 2;
export const RESERVATION_TTL_MS = 30000;
export const MAX_PENDING_PER_PEER = 4;
export const MAX_RESERVATIONS = 64;

export const ADMISSION_VERDICTS = Object.freeze([
  'ALLOW', 'HELD', 'DENIED',
]);

// NEW-3: the launch lifecycle as an explicit state machine. The security
// property it encodes: no transition reaches `admitted` before the Core has
// the child's exact kernel identity and has consumed the one-time ticket.
// The child may run and connect early — every early connection is HELD — but
// usable authorization exists only after `consumed`.
export const LAUNCH_STATES = Object.freeze([
  'requested', 'reserved', 'consumed', 'admitted', 'denied', 'expired', 'revoked', 'disconnected',
]);
const LAUNCH_TRANSITIONS = Object.freeze({
  requested: { reserve: 'reserved', deny: 'denied', expire: 'expired' },
  reserved: { consume: 'consumed', deny: 'denied', expire: 'expired', revoke: 'revoked', disconnect: 'disconnected' },
  consumed: { admit: 'admitted', deny: 'denied', expire: 'expired', revoke: 'revoked' },
  admitted: { admit: 'admitted', deny: 'denied', expire: 'expired', revoke: 'revoked' },
});

export function reduceLaunchState(state, event) {
  const next = LAUNCH_TRANSITIONS[state] && LAUNCH_TRANSITIONS[state][event];
  if (!next) throw new Error(`invalid launch transition: ${state} + ${event}`);
  return next;
}

function key(peer) {
  return `${peer.uid}:${peer.pid}:${peer.start}`;
}

function validPeer(peer) {
  return Boolean(peer)
    && Number.isInteger(peer.uid) && peer.uid >= 0
    && Number.isInteger(peer.pid) && peer.pid > 0
    && Number.isInteger(peer.start) && peer.start > 0
    && Number.isInteger(peer.ppid);
}

function deny(code, reason) {
  return { verdict: 'DENIED', decision: 'DENY', code, reason };
}

export class ServiceAdmission {
  constructor({
    trust, signer = null, coreUid, corePid, agentUid, spawnerPid,
    now = () => Date.now(), broker = null,
  } = {}) {
    if (!Number.isInteger(coreUid) || !Number.isInteger(agentUid) || coreUid === agentUid) {
      throw new Error('core and agent uids must be distinct integers');
    }
    // The spawner is a distinct principal. If it were the Core, "the Core
    // verified the spawner" would be a process verifying itself.
    if (!Number.isInteger(spawnerPid) || spawnerPid <= 0) throw new Error('a spawner pid is required');
    if (!Number.isInteger(corePid) || corePid <= 0) throw new Error('a Core pid is required');
    if (spawnerPid === corePid) throw new Error('the spawner must not be the Core');
    this.trust = trust;
    this.signer = signer;
    this.coreUid = coreUid;
    this.corePid = corePid;
    this.agentUid = agentUid;
    this.spawnerPid = spawnerPid;
    this.now = now;
    this.broker = broker || new BrokerProtocol({ trust, signer, coreUid, agentUid, now });
    // reservationKey -> { ticket, peer, sessionId, actorId, capabilities, expiresAt, consumed }
    this.reservations = new Map();
    // tickets are single-use secrets; the map is keyed by ticket so a guess is
    // a map miss, not a scan.
    this.byTicket = new Map();
    this.pending = new Map();
    this.audit = [];
  }

  _record(event) {
    this.audit.push({ at: this.now(), ...event });
  }

  // Called only after the spawner reports a child it created over the
  // authenticated control connection. `report` is the spawner's kernel
  // observation, never a caller's claim about itself. `ticket` is the one-time
  // ticket the Core minted into the launch request; when absent (tests, legacy
  // callers) the broker mints one, which is safe because the binding that
  // matters is the reported uid:pid:start, not who chose the random string.
  reserve({
    report, sessionId, actorId, capabilities, ticket = null, ttlMs = RESERVATION_TTL_MS,
  } = {}) {
    if (!validPeer(report)) throw new Error('a reservation requires a kernel-shaped spawn report');
    if (report.uid !== this.agentUid) throw new Error('the spawned child does not have the agent uid');
    if (report.ppid !== this.spawnerPid) {
      throw new Error(`the spawned child's parent ${report.ppid} is not the spawner ${this.spawnerPid}`);
    }
    if (this.reservations.size >= MAX_RESERVATIONS) {
      throw new Error('too many outstanding launch reservations');
    }
    const identity = key(report);
    if (this.reservations.has(identity)) {
      throw new Error('a reservation already exists for this exact process');
    }
    if (this.broker.sessions.has(sessionId)) {
      throw new Error('a session already exists with this id');
    }
    for (const record of this.reservations.values()) {
      if (record.sessionId === sessionId) throw new Error('a reservation already exists for this session');
    }
    const ticketRecord = this.broker.issueAdmission({
      peer: report, sessionId, actorId, capabilities, ttlMs, ticket,
    });
    const record = {
      ticket: ticketRecord.ticket,
      // Deliberately no ppid: the spawner may exit immediately after reporting,
      // and the kernel will reparent the child to launchd (ppid 1). The stable
      // identity is uid+pid+start, not parentage at connect time.
      peer: { uid: report.uid, pid: report.pid, start: report.start },
      sessionId,
      actorId,
      capabilities: [...ticketRecord.capabilities],
      expiresAt: ticketRecord.expiresAt,
      consumed: false,
      state: reduceLaunchState('requested', 'reserve'),
    };
    this.reservations.set(identity, record);
    this.byTicket.set(ticketRecord.ticket, identity);
    this._record({ type: 'launch_reserved', sessionId, pid: report.pid, start: report.start, state: record.state });
    return { ticket: ticketRecord.ticket, expiresAt: ticketRecord.expiresAt, sessionId, actorId };
  }

  // Core consumes the reservation once the child's identity is bound. This is
  // the step that must precede any capability: a process cannot be authorized by
  // a connection it opened before the Core knew it existed.
  consume({ ticket, peer } = {}) {
    if (typeof ticket !== 'string') return deny('TICKET_INVALID', 'admission ticket is malformed');
    const identity = this.byTicket.get(ticket);
    if (!identity) return deny('TICKET_UNKNOWN', 'admission ticket is unknown');
    const record = this.reservations.get(identity);
    if (!record) return deny('TICKET_UNKNOWN', 'admission ticket has no reservation');
    if (record.consumed) return deny('TICKET_REPLAYED', 'admission ticket was already consumed');
    if (record.expiresAt < this.now()) {
      this._drop(identity);
      return deny('TICKET_EXPIRED', 'admission reservation has expired');
    }
    if (!validPeer(peer) || key(peer) !== identity || peer.uid !== record.peer.uid) {
      return deny('TICKET_PEER_MISMATCH', 'reservation belongs to a different process');
    }
    const admitted = this.broker.admit({ ticket, peer });
    if (admitted.decision !== 'ALLOW') return { verdict: 'DENIED', ...admitted };
    record.consumed = true;
    record.state = reduceLaunchState(record.state, 'consume');
    this.byTicket.delete(ticket);
    this._record({ type: 'launch_consumed', sessionId: record.sessionId, pid: peer.pid, start: peer.start, state: record.state });
    const waiting = this.pending.get(identity) || [];
    this.pending.delete(identity);
    for (const connection of waiting) connection.admit({ verdict: 'ALLOW', ...admitted });
    return { verdict: 'ALLOW', ...admitted };
  }

  // A connection arrived. Three outcomes, and only one of them is admission:
  //   consumed  -> admit now
  //   reserved  -> hold; consume() will flush it
  //   nothing   -> hold until the window closes, then deny
  // `hold` registers a callback that is called with the admission result, or
  // with a denial object when the window closes.
  bind({ peer, hold, windowMs = RESERVATION_TTL_MS } = {}) {
    if (!validPeer(peer)) return deny('PEER_UNIDENTIFIED', 'peer identity is unavailable');
    if (peer.uid !== this.agentUid) return deny('UID_NOT_AUTHORIZED', 'peer is not the managed agent uid');
    const identity = key(peer);
    const record = this.reservations.get(identity);
    if (record && record.consumed) {
      // A consumed reservation is not a standing admission. The session it
      // created can be revoked or expire at any moment, and a bind must agree
      // with authorize() about that: an ALLOW here must mean ALLOW there.
      const session = this.broker.sessions.get(record.sessionId);
      if (!session) return deny('SESSION_UNKNOWN', 'the reserved session is gone');
      if (session.revoked || this.broker.revoked.has(record.sessionId)) {
        return deny('SESSION_REVOKED', 'the reserved session was revoked');
      }
      if (session.expiresAt < this.now()) return deny('SESSION_EXPIRED', 'the reserved session has expired');
      if (session.peer.uid !== peer.uid || session.peer.pid !== peer.pid || session.peer.start !== peer.start) {
        return deny('SESSION_PEER_MISMATCH', 'the reserved session belongs to a different process');
      }
      record.state = reduceLaunchState(record.state, 'admit');
      return {
        verdict: 'ALLOW',
        sessionId: session.sessionId,
        actorId: session.actorId,
        trustEpoch: session.trustEpoch,
        capabilities: [...session.capabilities],
      };
    }
    if (typeof hold !== 'function') return deny('ADMISSION_PENDING', 'admission requires a hold callback');
    const queue = this.pending.get(identity) || [];
    if (queue.length >= MAX_PENDING_PER_PEER) {
      return deny('TOO_MANY_PENDING', 'too many connections waiting for this process');
    }
    const timer = setTimeout(() => {
      this.pending.delete(identity);
      this._record({ type: 'admission_window_closed', pid: peer.pid, start: peer.start });
      hold(deny('ADMISSION_TIMEOUT', 'no launch reservation was consumed for this process'));
    }, windowMs);
    timer.unref?.();
    queue.push({ admit: (result) => { clearTimeout(timer); hold(result); } });
    this.pending.set(identity, queue);
    return { verdict: 'HELD', reason: 'waiting for the Core to consume this process launch' };
  }

  authorize({ peer, request } = {}) {
    const decision = this.broker.authorize({ peer, request });
    if (decision.decision !== 'ALLOW') this._record({ type: 'request_denied', code: decision.code, pid: peer && peer.pid });
    return decision;
  }

  // A disconnect is not a revocation: the process may reconnect. A revocation
  // ends the session and closes every held connection for that identity.
  disconnect(peer) {
    if (!validPeer(peer)) return;
    const identity = key(peer);
    const queue = this.pending.get(identity);
    if (!queue) return;
    this.pending.delete(identity);
    for (const connection of queue) connection.admit(deny('DISCONNECTED', 'connection closed before admission'));
    this._record({ type: 'disconnect', pid: peer.pid, start: peer.start });
  }

  revoke(sessionId) {
    this.broker.revoke(sessionId);
    for (const [identity, record] of this.reservations) {
      if (record.sessionId !== sessionId) continue;
      if (record.state === 'reserved' || record.state === 'consumed' || record.state === 'admitted') {
        record.state = reduceLaunchState(record.state, 'revoke');
      }
      const queue = this.pending.get(identity) || [];
      this.pending.delete(identity);
      for (const connection of queue) connection.admit(deny('SESSION_REVOKED', 'session was revoked'));
    }
    this._record({ type: 'revoked', sessionId });
  }

  _drop(identity) {
    const record = this.reservations.get(identity);
    if (!record) return;
    this.byTicket.delete(record.ticket);
    this.reservations.delete(identity);
  }

  // P1A5-8: a launch that failed after reserving releases everything it held.
  // Idempotent: a ticket that is gone (consumed, expired, already released)
  // releases nothing. No capability is ever issued from a released reservation.
  release({ ticket } = {}) {
    const identity = typeof ticket === 'string' ? this.byTicket.get(ticket) : undefined;
    if (!identity) return false;
    this._drop(identity);
    this._record({ type: 'launch_released' });
    return true;
  }

  // Expiry is swept on demand so a long-lived Core does not accumulate dead
  // reservations or dead sessions; nothing else depends on a timer firing.
  sweep() {
    const expired = [];
    for (const [identity, record] of this.reservations) {
      if (record.consumed) continue;
      if (record.expiresAt >= this.now()) continue;
      record.state = reduceLaunchState(record.state, 'expire');
      const queue = this.pending.get(identity) || [];
      this.pending.delete(identity);
      for (const connection of queue) connection.admit(deny('ADMISSION_TIMEOUT', 'reservation expired before admission'));
      this._drop(identity);
      expired.push(identity);
    }
    for (const [sessionId, session] of this.broker.sessions) {
      if (session.expiresAt < this.now()) this.broker.sessions.delete(sessionId);
    }
    return { expired };
  }

  close() {
    this.sweep();
    for (const queue of this.pending.values()) {
      for (const connection of queue) connection.admit(deny('CORE_STOPPING', 'Core is stopping'));
    }
    this.pending.clear();
    this.reservations.clear();
    this.byTicket.clear();
    this.broker.close();
  }
}

// The launch ticket is minted by the Core into the launch request frame and
// echoed back in the spawner's report over the same authenticated connection.
// It is never present in an agent-visible environment variable or argv. This
// helper exists so the installer, the Core and the spawner agree on the framing.
export function encodeLaunchTicket(ticket) {
  if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket)) throw new Error('launch ticket is malformed');
  return `${JSON.stringify({ v: ADMISSION_PROTOCOL_VERSION, ticket })}\n`;
}

export function decodeLaunchTicket(line) {
  if (typeof line !== 'string') throw new Error('launch ticket frame is missing');
  let frame;
  try { frame = JSON.parse(line); } catch (_) { throw new Error('launch ticket frame is not JSON'); }
  if (!frame || frame.v !== ADMISSION_PROTOCOL_VERSION) throw new Error('unsupported launch ticket version');
  if (typeof frame.ticket !== 'string' || !/^[0-9a-f]{64}$/.test(frame.ticket)) {
    throw new Error('launch ticket is malformed');
  }
  return { ticket: frame.ticket };
}

// Deterministic nonce for tests that must not depend on wall-clock ordering.
export function testNonce(seed) {
  return crypto.createHash('sha256').update(String(seed)).digest('hex');
}
