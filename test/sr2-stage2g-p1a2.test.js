'use strict';

// P1A.2 remediation tests. Contract and protocol tests only: every identity is
// a number or a fixture the test supplies. Nothing here proves real cross-UID
// OS separation; those runs stay NOT RUN until the privileged experiment.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

import { createServiceVerifier } from '../src/ipc/service-trust.js';
import { createTrustAnchor, signTrustedResponse } from '../src/ipc/trust-epoch.js';
import { createResponseSigner, signResponse } from '../src/ipc/core-signing.js';
import { SERVICE_TRUST_SCHEMA, SERVICE_TRUST_VERSION } from '../src/runtime/service-state.js';
import { ServiceAdmission } from '../src/ipc/service-admission.js';

function tempRoot() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-p1a2-'));
}

function keyIdOf(publicKey) {
  return crypto.createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex').slice(0, 32);
}

function pemOf(privateKey) {
  return privateKey.export({ type: 'pkcs8', format: 'pem' });
}

function derOf(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

// A store with one current key C and one retired key R whose private half the
// test also holds (so it can mint genuine historical and hostile responses).
function trustFixture() {
  const root = tempRoot();
  const current = crypto.generateKeyPairSync('ed25519');
  const retired = crypto.generateKeyPairSync('ed25519');
  const retiredKeyId = keyIdOf(retired.publicKey);
  fs.writeFileSync(path.join(root, 'trust.json'), JSON.stringify({
    schema: SERVICE_TRUST_SCHEMA,
    version: SERVICE_TRUST_VERSION,
    epoch: 1,
    keyId: keyIdOf(current.publicKey),
    publicKey: derOf(current.publicKey),
    retiredKeyIds: [retiredKeyId],
    createdAt: new Date(0).toISOString(),
  }, null, 2));
  fs.writeFileSync(path.join(root, 'retired-keys.json'), JSON.stringify({
    schema: 'kavach.service.retired-keys/v1',
    keys: [{ keyId: retiredKeyId, epoch: 1, publicKey: derOf(retired.publicKey), retiredAt: new Date(0).toISOString(), reason: 'fixture' }],
  }, null, 2));
  fs.writeFileSync(path.join(root, 'core-response-signing-key.pem'), pemOf(current.privateKey));
  return { root, current, retired, retiredKeyId };
}

const channel = () => ({
  connectionId: 'conn-test-1',
  nonce: 'n'.repeat(32),
  clientNonce: 'c'.repeat(32),
});
const session = () => ({ sessionId: 's'.repeat(32), actorId: 'test-agent' });
const params = () => ({ capability: 'fs.read', resource: { type: 'path', value: '/protected/secret.txt' } });
const payload = () => ({ status: 'ALLOW', bytes: 'PROTECTED-SENTINEL' });

function envelopeFor(keyPair, { seq = 1, anchorEpoch = 1 } = {}) {
  const anchor = createTrustAnchor({ epoch: anchorEpoch, publicKey: keyPair.publicKey });
  const signer = createResponseSigner(pemOf(keyPair.privateKey));
  const auth = signTrustedResponse(anchor, signer, {
    connectionId: channel().connectionId,
    session: session(),
    nonce: channel().nonce,
    clientNonce: channel().clientNonce,
    seq,
    method: 'capability',
    params: params(),
    payload: payload(),
  });
  return { auth, channel: channel(), session: session(), seq, method: 'capability', params: params(), payload: payload() };
}

// ---- NEW-1: verifier trust-material override --------------------------------

test('NEW-1: a valid response from the current trust key verifies', () => {
  const { root, current } = trustFixture();
  const verifier = createServiceVerifier({ root });
  const result = verifier.verify(envelopeFor(current));
  assert.equal(result.ok, true, result.reason);
});

test('NEW-1: a response signed by any other key fails against the store anchor', () => {
  const { root } = trustFixture();
  const attacker = crypto.generateKeyPairSync('ed25519');
  const verifier = createServiceVerifier({ root });
  const result = verifier.verify(envelopeFor(attacker));
  assert.equal(result.ok, false);
  assert.equal(result.authorization, false);
  assert.notEqual(result.classification, 'current');
});

test('NEW-1: an attacker-supplied anchor cannot override the trust store', () => {
  const { root, current } = trustFixture();
  const attacker = crypto.generateKeyPairSync('ed25519');
  const attackerAnchor = createTrustAnchor({ epoch: 1, publicKey: attacker.publicKey });
  const verifier = createServiceVerifier({ root });
  // The exact pre-fix exploit shape: the envelope carries its own anchor.
  const result = verifier.verify({ anchor: attackerAnchor, ...envelopeFor(attacker) });
  assert.equal(result.ok, false);
  assert.match(result.reason, /unexpected envelope property: anchor/);
  // The legitimate key still verifies through the same call shape.
  assert.equal(verifier.verify({ ...envelopeFor(current) }).ok, true);
});

test('NEW-1: an attacker-supplied publicKey cannot override historical verification', () => {
  const { root, retiredKeyId } = trustFixture();
  const attacker = crypto.generateKeyPairSync('ed25519');
  const verifier = createServiceVerifier({ root });
  const result = verifier.verifyHistorical({
    keyId: retiredKeyId,
    publicKey: attacker.publicKey,
    ...envelopeFor(attacker),
  });
  assert.equal(result.ok, false);
  assert.match(result.reason, /unexpected envelope property: publicKey/);
});

test('NEW-1: any unknown envelope property fails closed', () => {
  const { root, current } = trustFixture();
  const verifier = createServiceVerifier({ root });
  for (const extra of [{ trusted: { keyObject: {} } }, { signer: {} }, { keyId: 'x' }, { anchor: null }]) {
    const result = verifier.verify({ ...envelopeFor(current), ...extra });
    assert.equal(result.ok, false, `accepted ${Object.keys(extra)[0]}`);
    assert.match(result.reason, /unexpected envelope property/);
  }
});

test('NEW-1: a retired key verifies historically but never authorizes', () => {
  const { root, retired, retiredKeyId } = trustFixture();
  const verifier = createServiceVerifier({ root });
  const historical = envelopeFor(retired);
  const auth = verifier.verifyHistorical({ keyId: retiredKeyId, ...historical });
  assert.equal(auth.ok, true, auth.reason);
  assert.equal(auth.authorization, false);
  const decision = verifier.verify(historical);
  assert.equal(decision.ok, false);
  assert.equal(decision.classification, 'retired');
  assert.equal(decision.authorization, false);
});

test('NEW-1: a public-key mismatch never becomes ALLOW', () => {
  const { root, retired, retiredKeyId } = trustFixture();
  const verifier = createServiceVerifier({ root });
  // The historical envelope names a different key than the archive entry it
  // selects: the archive key must decide, not the envelope.
  const forged = envelopeFor(retired);
  forged.auth = { ...forged.auth, keyId: 'b'.repeat(32) };
  const result = verifier.verifyHistorical({ keyId: retiredKeyId, ...forged });
  assert.equal(result.ok, false);
  assert.equal(result.authorization, false);
  // And a tampered payload never verifies.
  const tampered = envelopeFor(retired);
  tampered.payload = { status: 'ALLOW', bytes: 'REWRITTEN' };
  assert.equal(verifier.verifyHistorical({ keyId: retiredKeyId, ...tampered }).ok, false);
});

// ---- NEW-4: admission revocation and expiry ---------------------------------

function admissionFixture({ clock = { t: 1000 } } = {}) {
  const admission = new ServiceAdmission({
    trust: { epoch: 1 },
    coreUid: 499,
    corePid: 700,
    agentUid: 501,
    spawnerPid: 800,
    now: () => clock.t,
  });
  const report = { uid: 501, pid: 900, start: 10, ppid: 800 };
  const reserved = admission.reserve({
    report,
    sessionId: '1'.repeat(32),
    actorId: 'test-agent',
    capabilities: ['state.read:policy.public'],
  });
  const peer = { uid: 501, pid: 900, start: 10, ppid: 1 };
  return { admission, report, peer, ticket: reserved.ticket, clock, sessionId: '1'.repeat(32) };
}

function assertNoLeak(result) {
  assert.equal(result.capabilities, undefined, 'a denial must not carry capabilities');
}

test('NEW-4: a valid active session binds with its capabilities', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  const bound = f.admission.bind({ peer: f.peer });
  assert.equal(bound.verdict, 'ALLOW');
  assert.deepEqual(bound.capabilities, ['state.read:policy.public']);
});

test('NEW-4: revoked session cannot bind and leaks no capabilities', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  f.admission.revoke(f.sessionId);
  const bound = f.admission.bind({ peer: f.peer });
  assert.equal(bound.verdict, 'DENIED');
  assert.equal(bound.code, 'SESSION_REVOKED');
  assertNoLeak(bound);
});

test('NEW-4: expired session cannot bind and leaks no capabilities', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  f.clock.t += 300000 + 1;
  const bound = f.admission.bind({ peer: f.peer });
  assert.equal(bound.verdict, 'DENIED');
  assert.equal(bound.code, 'SESSION_EXPIRED');
  assertNoLeak(bound);
});

test('NEW-4: a session revoked between consume and a later bind cannot re-bind', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  assert.equal(f.admission.bind({ peer: f.peer }).verdict, 'ALLOW');
  f.admission.revoke(f.sessionId);
  const rebound = f.admission.bind({ peer: f.peer });
  assert.equal(rebound.verdict, 'DENIED');
  assert.equal(rebound.code, 'SESSION_REVOKED');
  assertNoLeak(rebound);
});

test('NEW-4: a session that expires between consume and a later bind cannot re-bind', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  f.clock.t += 300000 + 1;
  const rebound = f.admission.bind({ peer: f.peer });
  assert.equal(rebound.verdict, 'DENIED');
  assert.equal(rebound.code, 'SESSION_EXPIRED');
  assertNoLeak(rebound);
});

test('NEW-4: PID reuse cannot bind another process to the consumed reservation', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  const impostor = { uid: 501, pid: 900, start: 999, ppid: 1 };
  const bound = f.admission.bind({ peer: impostor });
  assert.notEqual(bound.verdict, 'ALLOW');
  assertNoLeak(bound);
});

test('NEW-4: a replayed admission ticket is rejected', () => {
  const f = admissionFixture();
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  const replay = f.admission.consume({ ticket: f.ticket, peer: f.peer });
  assert.equal(replay.verdict, 'DENIED');
  assert.ok(['TICKET_REPLAYED', 'TICKET_UNKNOWN'].includes(replay.code));
  assertNoLeak(replay);
});

test('NEW-4: a session id cannot be reserved twice', () => {
  const f = admissionFixture();
  assert.throws(() => f.admission.reserve({
    report: { uid: 501, pid: 901, start: 11, ppid: 800 },
    sessionId: f.sessionId,
    actorId: 'test-agent',
    capabilities: ['state.read:policy.public'],
  }), /session already exists|reservation already exists/);
});

// ---- NEW-3: control channel, admission ordering, state machine --------------

import {
  validateSpawnerPeer, validateSpawnerSocketNode, staleSocketAction,
  validateLaunchRequest,
} from '../src/runtime/spawner.js';
import { reduceLaunchState, LAUNCH_STATES } from '../src/ipc/service-admission.js';

test('NEW-3: the spawner accepts only the service principal as connector', () => {
  assert.equal(validateSpawnerPeer({ uid: 310 }, { serviceUid: 310 }).ok, true);
  assert.equal(validateSpawnerPeer({ uid: 501 }, { serviceUid: 310 }).code, 'PEER_NOT_SERVICE');
  assert.equal(validateSpawnerPeer({ uid: 0 }, { serviceUid: 310 }).code, 'PEER_NOT_SERVICE');
  assert.equal(validateSpawnerPeer({}, { serviceUid: 310 }).code, 'PEER_UNIDENTIFIED');
  assert.equal(validateSpawnerPeer({ uid: 310 }, {}).code, 'SERVICE_UID_UNKNOWN');
});

test('NEW-3: the agent cannot impersonate the spawner socket', () => {
  const dir = (uid, mode) => ({ uid, mode, isDirectory: () => true, isSymbolicLink: () => false });
  const node = (uid, { symlink = false } = {}) => ({ uid, mode: 0o660, isSymbolicLink: () => symlink, isSocket: () => !symlink });
  assert.equal(validateSpawnerSocketNode({ nodeStat: node(0), dirStat: dir(0, 0o710) }).ok, true);
  assert.equal(validateSpawnerSocketNode({ nodeStat: node(501), dirStat: dir(0, 0o710) }).code, 'SOCKET_NODE_OWNER');
  assert.equal(validateSpawnerSocketNode({ nodeStat: node(0), dirStat: dir(501, 0o710) }).code, 'SOCKET_DIR_OWNER');
  assert.equal(validateSpawnerSocketNode({ nodeStat: node(0), dirStat: dir(0, 0o777) }).code, 'SOCKET_DIR_WRITABLE');
  assert.equal(validateSpawnerSocketNode({ nodeStat: node(0, { symlink: true }), dirStat: dir(0, 0o710) }).code, 'SOCKET_NODE_SYMLINK');
});

test('NEW-3: stale socket handling is defined, not implicit', () => {
  assert.equal(staleSocketAction(null), 'bind');
  assert.equal(staleSocketAction({ uid: 0, isSymbolicLink: () => false, isSocket: () => true }), 'unlink');
  assert.equal(staleSocketAction({ uid: 0, isSymbolicLink: () => false, isSocket: () => false }), 'refuse');
  assert.equal(staleSocketAction({ uid: 501, isSymbolicLink: () => false, isSocket: () => true }), 'refuse');
  assert.equal(staleSocketAction({ uid: 0, isSymbolicLink: () => true, isSocket: () => true }), 'refuse');
});

test('NEW-3: an early connection is held with no session until the ticket is consumed', () => {
  const f = admissionFixture();
  let released = null;
  const held = f.admission.bind({ peer: f.peer, hold: (result) => { released = result; } });
  assert.equal(held.verdict, 'HELD');
  assert.equal(released, null, 'the hold must not fire before consume');
  const consumed = f.admission.consume({ ticket: f.ticket, peer: f.peer });
  assert.equal(consumed.verdict, 'ALLOW');
  assert.ok(released, 'the held connection is released only after consume');
  assert.equal(released.verdict, 'ALLOW');
  assert.ok(Array.isArray(released.capabilities));
});

test('NEW-3: a connection lost during admission fails closed', () => {
  const f = admissionFixture();
  let released = null;
  f.admission.bind({ peer: f.peer, hold: (result) => { released = result; } });
  f.admission.disconnect(f.peer);
  assert.ok(released);
  assert.equal(released.verdict, 'DENIED');
  assert.equal(released.code, 'DISCONNECTED');
  assertNoLeak(released);
});

test('NEW-3: concurrent launches cannot bind each other\'s processes', () => {
  const f = admissionFixture();
  const otherReport = { uid: 501, pid: 901, start: 11, ppid: 800 };
  const other = f.admission.reserve({
    report: otherReport, sessionId: '2'.repeat(32), actorId: 'test-agent',
    capabilities: ['state.read:policy.public'],
  });
  const otherPeer = { uid: 501, pid: 901, start: 11, ppid: 1 };
  // Cross-pairing ticket and process is refused in both directions.
  assert.equal(f.admission.consume({ ticket: other.ticket, peer: f.peer }).code, 'TICKET_PEER_MISMATCH');
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: otherPeer }).code, 'TICKET_PEER_MISMATCH');
  // Each process is admitted only through its own ticket.
  assert.equal(f.admission.consume({ ticket: f.ticket, peer: f.peer }).verdict, 'ALLOW');
  assert.equal(f.admission.consume({ ticket: other.ticket, peer: otherPeer }).verdict, 'ALLOW');
  assert.equal(f.admission.bind({ peer: otherPeer }).sessionId, '2'.repeat(32));
});

test('NEW-3: the launch state machine reaches admitted only through reserve and consume', () => {
  assert.deepEqual(LAUNCH_STATES.slice(0, 4), ['requested', 'reserved', 'consumed', 'admitted']);
  assert.equal(reduceLaunchState('requested', 'reserve'), 'reserved');
  assert.equal(reduceLaunchState('reserved', 'consume'), 'consumed');
  assert.equal(reduceLaunchState('consumed', 'admit'), 'admitted');
  assert.throws(() => reduceLaunchState('requested', 'consume'), /invalid launch transition/);
  assert.throws(() => reduceLaunchState('requested', 'admit'), /invalid launch transition/);
  assert.equal(reduceLaunchState('reserved', 'revoke'), 'revoked');
  assert.equal(reduceLaunchState('reserved', 'expire'), 'expired');
});

test('NEW-3: the launch request cwd is validated on the resolved path', () => {
  const req = (cwd) => ({
    v: 1,
    launchRequestId: 'a'.repeat(32),
    executable: '/usr/local/bin/node',
    argv: ['src/native/kavach-mcp-serve.js', '--session', 'b'.repeat(32)],
    cwd,
    profile: 'managed-v1',
    agentUid: 501,
    agentGid: 501,
    ticket: 'c'.repeat(64),
  });
  const stage = '/Library/Application Support/KAVACH/stage';
  assert.equal(validateLaunchRequest(req(`${stage}/${'b'.repeat(32)}`)).ok, true);
  // Normalization inside the stage resolves to a valid session directory.
  const resolved = validateLaunchRequest(req(`${stage}/${'b'.repeat(32)}/./`));
  assert.equal(resolved.ok, true);
  assert.equal(resolved.value.cwd, `${stage}/${'b'.repeat(32)}`);
  // Traversal out of the stage is refused on the resolved path.
  assert.equal(validateLaunchRequest(req(`${stage}/${'b'.repeat(32)}/../../../etc`)).ok, false);
  assert.equal(validateLaunchRequest(req(`${stage}/../priv`)).ok, false);
});

// ---- NEW-5: trust epochs in the service-mode managed IPC path ----------------

import { IPCServer, createIPCClient } from '../src/ipc/ipc-server.js';
import { provisionHelperPin } from '../src/native/helper-integrity.js';

function serviceVerifierFor(root) {
  return createServiceVerifier({ root });
}

test('NEW-5: service-mode managed responses are trust-epoch signed end to end (mocked identities, real channel)', async () => {
  const { root, current, retiredKeyId } = trustFixture();
  const verifier = serviceVerifierFor(root);
  const anchor = createTrustAnchor({ epoch: 1, publicKey: current.publicKey, retiredKeyIds: [retiredKeyId] });
  const signer = createResponseSigner(pemOf(current.privateKey));

  const tmp = tempRoot();
  const pin = path.join(tmp, 'helper-trust.json');
  const run = path.join(tmp, 'helper-run');
  provisionHelperPin({ pin, run });
  const socketPath = path.join(tmp, 'core.sock');
  const session = { sessionId: '9'.repeat(32), actorId: 'service-agent' };

  const server = new IPCServer(
    (method) => {
      if (method === 'health') return { status: 'ok', mode: 'service' };
      throw new Error(`no such method: ${method}`);
    },
    'psk-not-used-by-managed-clients',
    {
      socketPath,
      socketMode: 0o600,
      sessions: new Map(),
      responseSigner: signer,
      // The service mode construction: the legacy response domain is never
      // reachable here, because the strategy is fixed at construction.
      signResponse: (s, fields) => signTrustedResponse(anchor, s, fields),
      peerAuth: { pin, run },
    },
  );
  server.resolveSession = () => ({ ...session });
  await server.start();

  const client = createIPCClient({
    socketPath,
    managed: true,
    connectionTimeout: 5000,
    responseVerifier: (envelope) => verifier.verify(envelope),
  });
  try {
    await client.connect();
    // ALLOW path: a signed result verifies through the service verifier.
    const result = await client.request('health', {});
    assert.equal(result.status, 'ok');
    // DENY path: a signed refusal verifies too (it rejects with the handler
    // error, not with an untrusted-response failure).
    await assert.rejects(
      client.request('missing', {}),
      (err) => /no such method: missing/.test(err.message) && !/untrusted Core response/.test(err.message),
    );
  } finally {
    client.close();
    server.stop();
  }
});

test('NEW-5: the service verifier rejects every tampered or downgraded response', () => {
  const { root, current, retired, retiredKeyId } = trustFixture();
  const verifier = serviceVerifierFor(root);

  const cases = [
    ['wrong key', () => envelopeFor(crypto.generateKeyPairSync('ed25519'))],
    ['wrong epoch', () => { const e = envelopeFor(current); e.auth = { ...e.auth, epoch: 2 }; return e; }],
    ['retired key', () => envelopeFor(retired)],
    ['unknown key', () => { const e = envelopeFor(current); e.auth = { ...e.auth, keyId: 'c'.repeat(32) }; return e; }],
    ['forged connection identity', () => { const e = envelopeFor(current); e.auth = { ...e.auth, connectionId: 'other-conn' }; return e; }],
    ['forged actor identity', () => { const e = envelopeFor(current); e.auth = { ...e.auth, actorId: 'root' }; return e; }],
    ['forged session identity', () => { const e = envelopeFor(current); e.auth = { ...e.auth, sessionId: 'f'.repeat(32) }; return e; }],
    ['modified request hash', () => { const e = envelopeFor(current); e.params = { ...e.params, capability: 'tool.exec' }; return e; }],
    ['modified response hash', () => { const e = envelopeFor(current); e.payload = { status: 'DENY' }; return e; }],
    ['replay across requests', () => { const e = envelopeFor(current); e.seq = 2; return e; }],
    ['unsigned response', () => { const e = envelopeFor(current); delete e.auth.signature; return e; }],
    ['missing auth', () => { const e = envelopeFor(current); delete e.auth; return e; }],
  ];
  for (const [label, build] of cases) {
    const result = verifier.verify(build());
    assert.equal(result.ok, false, `accepted: ${label}`);
    assert.notEqual(result.authorization, true, `authorized: ${label}`);
  }
  // Retired key is classified, not merely unknown.
  assert.equal(verifier.verify(envelopeFor(retired)).classification, 'retired');
});

test('NEW-5: a legacy-domain response is a downgrade the service verifier rejects', () => {
  const { root, current } = trustFixture();
  const verifier = serviceVerifierFor(root);
  const legacySigner = createResponseSigner(pemOf(current.privateKey));
  const auth = signResponse(legacySigner, {
    connectionId: channel().connectionId,
    session: session(),
    nonce: channel().nonce,
    clientNonce: channel().clientNonce,
    seq: 1,
    method: 'capability',
    params: params(),
    payload: payload(),
  });
  const result = verifier.verify({
    auth,
    channel: channel(),
    session: session(),
    seq: 1,
    method: 'capability',
    params: params(),
    payload: payload(),
  });
  assert.equal(result.ok, false);
  assert.equal(result.authorization, false);
});

test('NEW-5: service-mode signing binds epoch, key id and both hashes', () => {
  const { root, current, retiredKeyId } = trustFixture();
  const anchor = createTrustAnchor({ epoch: 1, publicKey: current.publicKey, retiredKeyIds: [retiredKeyId] });
  const signer = createResponseSigner(pemOf(current.privateKey));
  const auth = signTrustedResponse(anchor, signer, {
    connectionId: channel().connectionId,
    session: session(),
    nonce: channel().nonce,
    clientNonce: channel().clientNonce,
    seq: 7,
    method: 'capability',
    params: params(),
    payload: payload(),
  });
  assert.equal(auth.epoch, 1);
  assert.equal(auth.keyId, keyIdOf(current.publicKey));
  assert.ok(Number.isInteger(auth.iat) && Number.isInteger(auth.exp));
  assert.ok(auth.requestHash && auth.responseHash);
  assert.ok(auth.signature);
});

// ---- NEW-2: rotation is explicitly deferred, not half-working --------------

import {
  provisionServiceEpoch, rotateServiceEpoch, ROTATION_JOURNAL,
  SERVICE_KEY_ROTATION_UNSUPPORTED,
} from '../src/ipc/service-trust.js';

test('NEW-2: service key rotation is refused before touching any state', () => {
  const root = tempRoot();
  provisionServiceEpoch({ root, uid: process.getuid(), gid: process.getgid() });
  const before = {};
  for (const name of ['trust.json', 'retired-keys.json', 'core-response-signing-key.pem', 'ipc-psk']) {
    before[name] = fs.readFileSync(path.join(root, name));
  }
  for (let attempt = 0; attempt < 3; attempt += 1) {
    assert.throws(
      () => rotateServiceEpoch({ root, uid: process.getuid(), nextPublicKey: 'AA==' }),
      (err) => err.code === SERVICE_KEY_ROTATION_UNSUPPORTED,
    );
  }
  for (const [name, bytes] of Object.entries(before)) {
    assert.deepEqual(fs.readFileSync(path.join(root, name)), bytes, `rotation mutated ${name}`);
  }
  assert.equal(fs.existsSync(path.join(root, ROTATION_JOURNAL)), false);
});

test('NEW-2: a provisioned trust record always carries its helpers map', () => {
  const root = tempRoot();
  provisionServiceEpoch({ root, uid: process.getuid(), gid: process.getgid() });
  const document = JSON.parse(fs.readFileSync(path.join(root, 'trust.json'), 'utf8'));
  assert.deepEqual(document.helpers, {});
});

// ---- P3: consistency cleanup -----------------------------------------------

import { resolveServiceState, SERVICE_TRUST_SCHEMA as STS } from '../src/runtime/service-state.js';
import { buildLaunchdTemplates, CORE_LABEL } from '../src/runtime/install-plan.js';
import { OWNERSHIP_MATRIX } from '../src/runtime/service-principal.js';

test('P3: the service state root cannot come from the environment or a bare option', () => {
  process.env.KAVACH_SERVICE_STATE_ROOT = '/tmp/attacker-state';
  try {
    assert.throws(() => resolveServiceState(), /does not accept a state root from the environment/);
    assert.throws(() => resolveServiceState({ testRoot: '/tmp/x' }), /requires allowTestRoot/);
  } finally {
    delete process.env.KAVACH_SERVICE_STATE_ROOT;
  }
  assert.equal(resolveServiceState().root, '/Library/Application Support/KAVACH/state');
});

test('P3: service mode is env-activated and the plist carries no dead argument', () => {
  const templates = buildLaunchdTemplates({ serviceUid: 310, serviceGid: 310 });
  const core = templates[CORE_LABEL].content;
  assert.match(core, /<key>KAVACH_SERVICE_MODE<\/key><string>1<\/string>/);
  assert.equal(core.includes('--service-mode'), false);
});

test('P3: the ownership matrix does not claim 0555 makes the spawner unreadable', () => {
  const row = OWNERSHIP_MATRIX.find((entry) => entry.resource === 'spawner executable');
  assert.equal(row.mode, '0555');
  assert.doesNotMatch(row.boundary, /not readable/);
});
