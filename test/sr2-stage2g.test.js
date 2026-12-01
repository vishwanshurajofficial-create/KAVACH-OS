'use strict';

// Stage 2G prototype tests. These are protocol and policy tests with mocked
// kernel identities. They do not prove that a uid is separated: every peer
// object below is a number in this process. The privileged experiment remains
// NOT RUN and is the only thing that can turn these results into an OS claim.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  createTrustAnchor,
  classifyKey,
  rotateTrust,
  signTrustedResponse,
  verifyTrustedResponse,
  verifyHistoricalResponse,
  migrationStatus,
  MAX_RESPONSE_TTL_MS,
} from '../src/ipc/trust-epoch.js';
import { BrokerProtocol, BROKER_OPERATIONS } from '../src/ipc/broker-protocol.js';
import {
  SERVICE_STATE_ROOT,
  SERVICE_STATE_FILES,
  RESOURCE_MATRIX,
  resolveServiceFile,
  validateServiceStore,
  validateTrustedParent,
  selectSecurityMode,
  startPreflight,
  reduceServiceState,
} from '../src/runtime/service-principal.js';

function keys() {
  const pair = crypto.generateKeyPairSync('ed25519');
  return { publicKey: pair.publicKey, privateKey: pair.privateKey };
}

function anchorFor(epoch = 1) {
  const { publicKey, privateKey } = keys();
  const anchor = createTrustAnchor({ epoch, publicKey });
  return { anchor, signer: { privateKey, keyId: anchor.keyId }, publicKey };
}

function signed(anchor, signer, overrides = {}) {
  const channel = overrides.channel || { connectionId: 'conn-1', nonce: 'nonce-1', clientNonce: 'client-1' };
  const session = overrides.session || { sessionId: 'session-1', actorId: 'actor-1' };
  const params = overrides.params || { operation: 'state.read', resource: 'policy.public' };
  const payload = overrides.payload || { ok: true, value: 'example' };
  const auth = signTrustedResponse(anchor, signer, {
    connectionId: channel.connectionId,
    session,
    nonce: channel.nonce,
    clientNonce: channel.clientNonce,
    seq: 1,
    method: 'state.read',
    params,
    payload,
    now: overrides.now ?? 1_000_000,
    ttlMs: overrides.ttlMs,
  });
  return { auth, channel, session, params, payload };
}

function verify(anchor, envelope, extra = {}) {
  return verifyTrustedResponse({
    anchor,
    auth: envelope.auth,
    channel: envelope.channel,
    session: envelope.session,
    seq: 1,
    method: 'state.read',
    params: envelope.params,
    payload: envelope.payload,
    now: extra.now ?? 1_000_000,
    skewMs: 0,
  });
}

describe('Stage 2G trust epoch', () => {
  test('a signed response is bound to the current epoch and key', () => {
    const { anchor, signer } = anchorFor(1);
    const envelope = signed(anchor, signer);
    assert.deepEqual(verify(anchor, envelope), { ok: true, epoch: 1, keyId: anchor.keyId });
    assert.strictEqual(classifyKey(anchor, anchor.keyId), 'current');
  });

  test('a modified payload cannot reuse the signature', () => {
    const { anchor, signer } = anchorFor(1);
    const envelope = signed(anchor, signer);
    envelope.payload = { ok: true, value: 'attacker' };
    assert.strictEqual(verify(anchor, envelope).ok, false);
  });

  test('the retired key can verify history but cannot authorize a new response', () => {
    const old = anchorFor(1);
    const oldEnvelope = signed(old.anchor, old.signer);
    const nextKeys = keys();
    const { anchor: next } = rotateTrust({ anchor: old.anchor, nextPublicKey: nextKeys.publicKey });

    assert.strictEqual(classifyKey(next, old.anchor.keyId), 'retired');
    assert.match(verify(next, oldEnvelope).reason, /retired/);
    assert.strictEqual(verifyHistoricalResponse({
      publicKey: old.publicKey,
      auth: oldEnvelope.auth,
      channel: oldEnvelope.channel,
      session: oldEnvelope.session,
      seq: 1,
      method: 'state.read',
      params: oldEnvelope.params,
      payload: oldEnvelope.payload,
      now: 1_000_000,
      skewMs: 0,
    }).authorization, false);
  });

  test('an unknown key is not silently accepted', () => {
    const { anchor } = anchorFor(1);
    const stranger = anchorFor(1);
    assert.strictEqual(classifyKey(anchor, stranger.anchor.keyId), 'unknown');
    assert.match(verify(anchor, signed(stranger.anchor, stranger.signer)).reason, /unknown/);
  });

  test('rotation is monotonic and publishes no private key', () => {
    const old = anchorFor(1);
    const nextKeys = keys();
    const rotated = rotateTrust({ anchor: old.anchor, nextPublicKey: nextKeys.publicKey });
    assert.strictEqual(rotated.anchor.epoch, 2);
    assert.strictEqual(rotated.anchor.retiredKeyIds[0], old.anchor.keyId);
    assert.ok(!JSON.stringify(rotated).includes('PRIVATE'));
    assert.throws(
      () => rotateTrust({ anchor: old.anchor, nextPublicKey: nextKeys.publicKey, nextEpoch: 1 }),
      /greater than the current epoch/,
    );
  });

  test('a deleted epoch field cannot downgrade to v1', () => {
    const { anchor, signer } = anchorFor(1);
    const envelope = signed(anchor, signer);
    delete envelope.auth.epoch;
    assert.strictEqual(verify(anchor, envelope).ok, false);
  });

  test('expired and overlong responses are refused', () => {
    const { anchor, signer } = anchorFor(1);
    const envelope = signed(anchor, signer, { ttlMs: 1000 });
    assert.match(verify(anchor, envelope, { now: 1_006_000 }).reason, /expired/);
    assert.throws(() => signed(anchor, signer, { ttlMs: MAX_RESPONSE_TTL_MS + 1 }), /ttl/);
  });

  test('a signer for another key cannot mint the current epoch', () => {
    const current = anchorFor(1);
    const other = anchorFor(1);
    assert.throws(() => signed(current.anchor, other.signer), /not the current trust key/);
  });

  test('partial migration is recovery-required, not success', () => {
    assert.deepEqual(migrationStatus([]), { status: 'pending', recoveryRequired: false, next: 'keys_provisioned' });
    assert.strictEqual(migrationStatus(['keys_provisioned', 'state_owned']).status, 'recovery_required');
    assert.strictEqual(migrationStatus(['bogus_step']).status, 'recovery_required');
    assert.strictEqual(migrationStatus(['keys_provisioned', 'trust_published', 'state_owned', 'evidence_migrated', 'sessions_reset']).status, 'complete');
  });
});

describe('Stage 2G broker protocol', () => {
  let clock;
  let trust;
  let trustSigner;
  let broker;
  let peer;
  let admitted;

  function makeBroker(capabilities = ['state.read:policy.public', 'state.verify:evidence.chain', 'tool.exec:tool:read']) {
    clock = 1_000_000;
    const material = anchorFor(1);
    trust = material.anchor;
    trustSigner = material.signer;
    broker = new BrokerProtocol({ trust, coreUid: 499, agentUid: 501, now: () => clock });
    peer = { uid: 501, pid: 4242, start: 777000 };
    const ticket = broker.issueAdmission({
      peer,
      sessionId: 'sess-1',
      actorId: 'actor-1',
      capabilities,
      ttlMs: 1000,
    });
    admitted = broker.admit({ ticket: ticket.ticket, peer });
    assert.strictEqual(admitted.decision, 'ALLOW');
  }

  function request(overrides = {}) {
    return {
      sessionId: 'sess-1',
      actorId: 'actor-1',
      method: 'state.read',
      params: { resource: 'policy.public', requestId: 'req-1' },
      seq: 1,
      trustEpoch: trust.epoch,
      ...overrides,
    };
  }

  function authorize(req, candidatePeer = peer) {
    return broker.authorize({ peer: candidatePeer, request: req });
  }

  test('a valid exact capability produces an effect, not an execution', () => {
    makeBroker();
    const result = authorize(request());
    assert.strictEqual(result.decision, 'ALLOW');
    assert.strictEqual(result.effect, 'read');
    assert.strictEqual(result.trustEpoch, 1);
  });

  test('a broker decision can be signed under the current epoch', () => {
    makeBroker();
    const req = request();
    const result = authorize(req);
    const channel = { connectionId: 'conn-1', nonce: 'nonce-1', clientNonce: 'client-1' };
    const session = { sessionId: 'sess-1', actorId: 'actor-1' };
    const auth = signTrustedResponse(trust, trustSigner, {
      connectionId: channel.connectionId,
      session,
      nonce: channel.nonce,
      clientNonce: channel.clientNonce,
      seq: 1,
      method: 'state.read',
      params: req.params,
      payload: result,
      now: clock,
    });
    assert.deepEqual(verifyTrustedResponse({
      anchor: trust,
      auth,
      channel,
      session,
      seq: 1,
      method: 'state.read',
      params: req.params,
      payload: result,
      now: clock,
      skewMs: 0,
    }), { ok: true, epoch: 1, keyId: trust.keyId });
    assert.strictEqual(verifyTrustedResponse({
      anchor: trust,
      auth,
      channel,
      session,
      seq: 1,
      method: 'state.read',
      params: req.params,
      payload: { ...result, decision: 'DENY' },
      now: clock,
      skewMs: 0,
    }).ok, false);
  });

  test('wrong uid, including root and the Core uid, is denied', () => {
    makeBroker();
    assert.strictEqual(authorize(request(), { ...peer, uid: 0 }).code, 'UID_NOT_AUTHORIZED');
    assert.strictEqual(authorize(request(), { ...peer, uid: 499 }).code, 'UID_NOT_AUTHORIZED');
    assert.strictEqual(authorize(request(), null).code, 'PEER_UNIDENTIFIED');
  });

  test('an unadmitted same-uid process cannot reuse a session', () => {
    makeBroker();
    assert.strictEqual(authorize(request({ sessionId: 'forged-session' })).code, 'SESSION_UNKNOWN');
    assert.strictEqual(authorize(request(), { ...peer, pid: 9999, start: 888000 }).code, 'SESSION_PEER_MISMATCH');
  });

  test('a forged actor is denied', () => {
    makeBroker();
    const result = authorize(request({ actorId: 'admin' }));
    assert.strictEqual(result.code, 'ACTOR_MISMATCH');
  });

  test('a request cannot rename its own identity fields', () => {
    makeBroker();
    const result = authorize(request({ uid: 0, pid: 1, start: 1 }));
    assert.strictEqual(result.code, 'REQUEST_FIELD_UNKNOWN');
  });

  test('an ungranted resource is denied even when the method is known', () => {
    makeBroker();
    const result = authorize(request({ params: { resource: 'policy.secret' } }));
    assert.strictEqual(result.code, 'RESOURCE_NOT_GRANTED');
  });

  test('policy writes, helper admission, exec and unknown methods are not operations', () => {
    makeBroker();
    for (const method of ['policy.write', 'helper.admit', 'exec', 'tool.spawn', 'state.drop']) {
      assert.strictEqual(authorize(request({ method })).code, 'UNKNOWN_OPERATION');
    }
  });

  test('an executable path or argv is refused before policy', () => {
    makeBroker();
    const paths = [
      { resource: 'policy.public', path: '/bin/sh' },
      { resource: 'policy.public', argv: ['/bin/sh', '-c', 'id'] },
      { resource: 'policy.public', command: 'id' },
      { resource: 'policy.public', nested: { executable: '/bin/sh' } },
    ];
    for (const params of paths) {
      const result = authorize(request({ method: 'tool.exec', params }));
      assert.strictEqual(result.code, 'UNSAFE_PARAMETER', JSON.stringify(params));
    }
  });

  test('a tool.exec request is a policy decision only', () => {
    makeBroker();
    const result = authorize(request({ method: 'tool.exec', params: { resource: 'tool:read' } }));
    assert.strictEqual(result.decision, 'ALLOW');
    assert.strictEqual(result.effect, 'policy_decision_only');
  });

  test('a replayed sequence is denied after one accepted request', () => {
    makeBroker();
    assert.strictEqual(authorize(request()).decision, 'ALLOW');
    assert.strictEqual(authorize(request()).code, 'SEQ_REPLAYED');
    assert.strictEqual(authorize(request({ seq: 3 })).code, 'SEQ_GAP');
  });

  test('a stale trust epoch invalidates an admitted session', () => {
    makeBroker();
    assert.strictEqual(authorize(request({ trustEpoch: 2 })).code, 'TRUST_EPOCH_STALE');
    const newTrust = rotateTrust({
      anchor: trust,
      nextPublicKey: keys().publicKey,
    }).anchor;
    broker.trust = newTrust;
    assert.strictEqual(authorize(request()).code, 'TRUST_EPOCH_STALE');
  });

  test('revocation and expiry are enforced', () => {
    makeBroker();
    broker.revoke('sess-1');
    assert.strictEqual(authorize(request()).code, 'SESSION_REVOKED');

    makeBroker();
    clock += 300001;
    assert.strictEqual(authorize(request()).code, 'SESSION_EXPIRED');
  });

  test('admission tickets are exact, single-use and expiring', () => {
    clock = 1_000_000;
    const material = anchorFor(1);
    trust = material.anchor;
    trustSigner = material.signer;
    broker = new BrokerProtocol({ trust, coreUid: 499, agentUid: 501, now: () => clock });
    peer = { uid: 501, pid: 4242, start: 777000 };
    const ticket = broker.issueAdmission({
      peer,
      sessionId: 'sess-ticket',
      actorId: 'actor-ticket',
      capabilities: ['state.read:policy.public'],
      ttlMs: 1000,
    });

    assert.strictEqual(broker.admit({ ticket: ticket.ticket, peer: { ...peer, pid: 1 } }).code, 'TICKET_PEER_MISMATCH');
    assert.strictEqual(broker.admit({ ticket: ticket.ticket, peer }).decision, 'ALLOW');
    assert.match(broker.admit({ ticket: ticket.ticket, peer }).code, /^TICKET_/);

    const expired = broker.issueAdmission({
      peer,
      sessionId: 'sess-expired',
      actorId: 'actor-expired',
      capabilities: ['state.read:policy.public'],
      ttlMs: 100,
    });
    clock += 101;
    assert.strictEqual(broker.admit({ ticket: expired.ticket, peer }).code, 'TICKET_EXPIRED');
  });

  test('admission refuses a non-agent uid and a wildcard capability', () => {
    clock = 1_000_000;
    const material = anchorFor(1);
    trust = material.anchor;
    trustSigner = material.signer;
    broker = new BrokerProtocol({ trust, coreUid: 499, agentUid: 501, now: () => clock });
    const okTicket = {
      peer: { uid: 501, pid: 2, start: 2 },
      sessionId: 's',
      actorId: 'a',
      capabilities: ['state.read:policy.public'],
    };
    assert.throws(() => broker.issueAdmission({ ...okTicket, peer: { uid: 0, pid: 2, start: 2 } }), /agent uid/);
    assert.throws(() => broker.issueAdmission({ ...okTicket, capabilities: ['state.read:*'] }), /exact/);
    assert.throws(() => broker.issueAdmission({ ...okTicket, capabilities: ['*'] }), /exact/);
  });

  test('the operation table has no spawn or write-policy entry', () => {
    assert.deepEqual(Object.keys(BROKER_OPERATIONS).sort(), [
      'policy.query', 'state.append', 'state.read', 'state.verify', 'tool.exec',
    ]);
    assert.strictEqual(BROKER_OPERATIONS['tool.exec'].effect, 'policy_decision_only');
  });
});

describe('Stage 2G service principal model', () => {
  function tempStore() {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2g-store-')));
    const uid = process.getuid();
    const file = path.join(root, SERVICE_STATE_FILES.trust.name);
    fs.writeFileSync(file, '{}', { mode: 0o600 });
    fs.chmodSync(root, 0o700);
    return { root, uid, file };
  }

  test('the state path is fixed and cannot be redirected by the environment', () => {
    const previous = process.env.KAVACH_SERVICE_STATE_ROOT;
    process.env.KAVACH_SERVICE_STATE_ROOT = '/tmp/user-owned';
    try {
      assert.strictEqual(resolveServiceFile('trust'), path.join(SERVICE_STATE_ROOT, 'trust.json'));
      assert.strictEqual(resolveServiceFile('signingKey'), path.join(SERVICE_STATE_ROOT, 'core-response-signing-key.pem'));
      assert.throws(() => resolveServiceFile('../user'), /unknown service state file/);
    } finally {
      if (previous === undefined) delete process.env.KAVACH_SERVICE_STATE_ROOT;
      else process.env.KAVACH_SERVICE_STATE_ROOT = previous;
    }
  });

  test('a private store owned by the service uid validates', () => {
    const store = tempStore();
    try {
      const result = validateServiceStore({ root: store.root, ownerUid: store.uid, files: ['trust.json'] });
      assert.strictEqual(result.root, store.root);
    } finally {
      fs.rmSync(store.root, { recursive: true, force: true });
    }
  });

  test('a symlink or a user-writable store is refused', () => {
    const store = tempStore();
    const outside = path.join(os.tmpdir(), `kavach-2g-outside-${process.pid}`);
    try {
      fs.writeFileSync(outside, 'not-service-state', { mode: 0o600 });
      fs.rmSync(store.file);
      fs.symlinkSync(outside, store.file);
      assert.throws(
        () => validateServiceStore({ root: store.root, ownerUid: store.uid, files: ['trust.json'] }),
        /symlink/,
      );
      fs.rmSync(store.file);
      fs.writeFileSync(store.file, '{}', { mode: 0o600 });
      fs.chmodSync(store.root, 0o777);
      assert.throws(
        () => validateServiceStore({ root: store.root, ownerUid: store.uid, files: ['trust.json'] }),
        /readable or writable outside its owner/,
      );
    } finally {
      fs.rmSync(store.root, { recursive: true, force: true });
      fs.rmSync(outside, { force: true });
    }
  });

  test('a trusted parent must be root-owned and not user writable', () => {
    const parent = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2g-parent-')));
    const uid = process.getuid();
    try {
      fs.chmodSync(parent, 0o700);
      assert.strictEqual(validateTrustedParent({ parent, ownerUid: uid }).parent, parent);
      fs.chmodSync(parent, 0o777);
      assert.throws(() => validateTrustedParent({ parent, ownerUid: uid }), /group\/world writable/);
      assert.throws(() => validateTrustedParent({ parent, ownerUid: uid + 1 }), /owned by uid/);
      assert.throws(() => validateTrustedParent({ parent: 'relative/path', ownerUid: uid }), /absolute/);
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });

  test('a store owned by another uid, or a readable file, is refused', () => {
    const store = tempStore();
    try {
      assert.throws(
        () => validateServiceStore({ root: store.root, ownerUid: store.uid + 1, files: [] }),
        /owned by uid/,
      );
      fs.chmodSync(store.file, 0o644);
      assert.throws(
        () => validateServiceStore({ root: store.root, ownerUid: store.uid, files: ['trust.json'] }),
        /readable or writable outside its owner/,
      );
    } finally {
      fs.rmSync(store.root, { recursive: true, force: true });
    }
  });

  test('no service identity means unavailable unless historical mode is explicit', () => {
    const unavailable = selectSecurityMode({});
    assert.deepEqual(unavailable, { mode: 'unavailable', isolation: 'none', downgraded: false, failClosed: true });
    const historical = selectSecurityMode({ allowA1Compatibility: true });
    assert.strictEqual(historical.mode, 'a1_only_compatibility');
    assert.strictEqual(historical.downgraded, true);
    assert.strictEqual(historical.isolation, 'A1-only');
    const proposed = selectSecurityMode({ serviceIdentityPresent: true, authenticatedCore: true });
    assert.strictEqual(proposed.mode, 'separate_principal');
    assert.strictEqual(proposed.isolation, 'proposed');
  });

  test('startup never provisions trust or a signing key', () => {
    assert.strictEqual(startPreflight({}).state, 'recovery_required');
    assert.strictEqual(startPreflight({ trustPresent: true }).state, 'recovery_required');
    assert.deepEqual(startPreflight({ trustPresent: true, keyPresent: true }), {
      start: true, state: 'starting', reason: null,
    });
  });

  test('startup failure and interrupted startup are recoverable, not ready', () => {
    assert.strictEqual(reduceServiceState('stopped', 'start'), 'starting');
    assert.strictEqual(reduceServiceState('starting', 'fail'), 'recovery_required');
    assert.strictEqual(reduceServiceState('recovery_required', 'recover'), 'starting');
    assert.strictEqual(reduceServiceState('starting', 'ready'), 'ready');
    assert.throws(() => reduceServiceState('ready', 'start'), /invalid service transition/);
  });

  test('the ownership matrix keeps all protected resources out of the agent write set', () => {
    const protectedNames = ['signing key', 'trust metadata', 'policy', 'evidence database', 'session registry', 'state'];
    for (const resource of RESOURCE_MATRIX) {
      if (protectedNames.includes(resource.resource)) {
        assert.ok(!resource.write.includes('I1'), `${resource.resource} must not be writable by the agent`);
      }
      assert.ok(resource.path.startsWith('/Library/Application Support/KAVACH'), resource.resource);
    }
    const key = RESOURCE_MATRIX.find((entry) => entry.resource === 'signing key');
    assert.ok(!key.read.includes('I1'));
    assert.strictEqual(key.mode, '0600');
  });
});
