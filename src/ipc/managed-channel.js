'use strict';

// Protocol v2: the managed channel.
//
// There is no bearer secret here. The Core decides who the client is from the
// kernel's peer credential, then hands that connection a per-connection key and
// a sequence space. Every frame is bound to the connection and ordered, so a
// captured frame is useless on a new connection and a duplicate is refused.
//
//   client: {v:2, op:"hello"}
//   server: {v:2, op:"challenge", connectionId, macKey, sessionId, actorId}
//   client: {v:2, connectionId, seq, method, params, mac}
//   server: {v:2, connectionId, seq, result|error}
//
// mac = HMAC-SHA256(macKey, connectionId \n seq \n method \n canonical(params))

import crypto from 'node:crypto';

const PROTOCOL_VERSION = 2;

// Canonical form with exact JSON semantics. The tag is computed over the
// in-memory params on one side and over parsed JSON on the other, so anything
// JSON would drop (undefined members) or rewrite must be treated the same way,
// or a frame can never match its own signature.
function canonical(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
}

function macFor(macKey, connectionId, seq, method, params) {
  return crypto.createHmac('sha256', macKey)
    .update([connectionId, String(seq), method, canonical(params)].join('\n'))
    .digest('hex');
}

export function createChannel() {
  return {
    connectionId: crypto.randomBytes(16).toString('hex'),
    macKey: crypto.randomBytes(32).toString('hex'),
    // Highest accepted request sequence. Monotonic per connection, never reused.
    seq: 0,
  };
}

export function challengeFrame(channel, session) {
  return {
    v: PROTOCOL_VERSION,
    op: 'challenge',
    connectionId: channel.connectionId,
    macKey: channel.macKey,
    sessionId: session.sessionId,
    actorId: session.actorId,
  };
}

export function isHello(frame) {
  return Boolean(frame) && frame.v === PROTOCOL_VERSION && frame.op === 'hello';
}

export function signedRequest(channel, method, params, seq) {
  const next = seq ?? channel.seq + 1;
  return {
    v: PROTOCOL_VERSION,
    connectionId: channel.connectionId,
    seq: next,
    method,
    params,
    mac: macFor(channel.macKey, channel.connectionId, next, method, params),
  };
}

export function resultFrame(channel, seq, payload) {
  return { v: PROTOCOL_VERSION, connectionId: channel.connectionId, seq, ...payload };
}

// Returns {ok:true, seq} or {ok:false, reason}. Every failure is a security
// event on the Core side; nothing here is lenient.
export function verifyRequest(channel, frame) {
  if (!frame || frame.v !== PROTOCOL_VERSION) return { ok: false, reason: 'unsupported frame version' };
  if (frame.connectionId !== channel.connectionId) return { ok: false, reason: 'frame from a different connection' };
  if (typeof frame.mac !== 'string') return { ok: false, reason: 'missing integrity tag' };

  const expected = macFor(channel.macKey, channel.connectionId, frame.seq, frame.method, frame.params);
  const given = Buffer.from(frame.mac, 'utf8');
  const wanted = Buffer.from(expected, 'utf8');
  if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) {
    return { ok: false, reason: 'integrity check failed' };
  }

  if (!Number.isInteger(frame.seq)) return { ok: false, reason: 'missing sequence' };
  // Strictly increasing: a duplicate or an out-of-order frame is a replay.
  if (frame.seq <= channel.seq) return { ok: false, reason: 'replayed request' };
  if (frame.seq !== channel.seq + 1) return { ok: false, reason: 'request sequence gap' };

  channel.seq = frame.seq;
  return { ok: true, seq: frame.seq };
}

export { PROTOCOL_VERSION, canonical, macFor };
