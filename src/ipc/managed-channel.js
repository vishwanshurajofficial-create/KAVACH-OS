'use strict';

// Protocol v2: the managed channel.
//
// There is no bearer secret here. The Core decides who the client is from the
// kernel's peer credential, then hands that connection a per-connection key and
// a sequence space. Every frame is bound to the connection and ordered, so a
// captured frame is useless on a new connection and a duplicate is refused.
//
//   client: {v:2, op:"hello", clientNonce}
//   server: {v:2, op:"challenge", connectionId, macKey, nonce, clientNonce, sessionId, actorId}
//   client: {v:2, connectionId, seq, method, params, mac}
//   server: {v:2, connectionId, seq, result|error, auth}
//
// mac = HMAC-SHA256(macKey, connectionId \n seq \n method \n canonical(params))
//
// `auth` is the Core's Ed25519 signature over the connection, session, nonce,
// sequence, request, operation and exact response payload (core-signing.js).
// The HMAC alone authenticates the client to the Core; it never authenticates
// the Core to the client.

import crypto from 'node:crypto';

const PROTOCOL_VERSION = 2;

// Canonical form with exact JSON semantics. The tag is computed over the
// in-memory params on one side and over parsed JSON on the other, so anything
// JSON would drop (undefined members) or rewrite must be treated the same way,
// or a frame can never match its own signature.
//
// Normalise through the wire representation first. A value with toJSON (Kilo's
// event timestamps are one) canonicalises differently in memory than after the
// JSON round trip, which made an ordinary event break the MAC on its own frame.
function canonical(value) {
  const wire = JSON.stringify(value);
  if (wire === undefined) return 'null';
  return canonicalJson(JSON.parse(wire));
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function macFor(macKey, connectionId, seq, method, params) {
  return crypto.createHmac('sha256', macKey)
    .update([connectionId, String(seq), method, canonical(params)].join('\n'))
    .digest('hex');
}

export function createChannel(clientNonce) {
  return {
    connectionId: crypto.randomBytes(16).toString('hex'),
    macKey: crypto.randomBytes(32).toString('hex'),
    // Server-chosen freshness value. A signed response is only valid for this
    // exact challenge, which is what makes a captured response useless on a
    // different connection or session.
    nonce: crypto.randomBytes(32).toString('hex'),
    // Client-chosen freshness value echoed in the challenge. Replaying an old
    // challenge verbatim cannot satisfy the new client's nonce, so a captured
    // challenge/response pair is not replayable either.
    clientNonce: typeof clientNonce === 'string' && clientNonce.length > 0
      ? clientNonce
      : crypto.randomBytes(32).toString('hex'),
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
    nonce: channel.nonce,
    clientNonce: channel.clientNonce,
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
