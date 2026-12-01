#!/usr/bin/env node
'use strict';

// NEW-1 reproduction: the service verifier must never accept trust material
// (anchor, public key) from the response envelope. Before the fix, object
// spread let the envelope replace the authoritative anchor:
//
//   verifyTrustedResponse({ anchor, ...envelope })        // envelope.anchor wins
//   verifyHistoricalResponse({ publicKey: entry, ...envelope }) // envelope.publicKey wins
//
// This script builds a legitimate service trust store in a disposable temp
// root, then asks the verifier to verify responses signed by an ATTACKER key
// while smuggling the attacker's anchor/public key inside the envelope.
//
// Before the fix the answers are ok:true (EXPLOITED). After the fix the same
// inputs must be REJECTED. Exit code 0 only if both cases are rejected.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createServiceVerifier } from '../../src/ipc/service-trust.js';
import { createTrustAnchor, signTrustedResponse } from '../../src/ipc/trust-epoch.js';
import { createResponseSigner } from '../../src/ipc/core-signing.js';
import { SERVICE_TRUST_SCHEMA, SERVICE_TRUST_VERSION } from '../../src/runtime/service-state.js';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-new1-repro-'));
const RETIRED = 'a'.repeat(32);

function keyIdOf(publicKey) {
  return crypto.createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex').slice(0, 32);
}

// --- a legitimate store: current key C, one retired key R --------------------
const current = crypto.generateKeyPairSync('ed25519');
const currentDer = current.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const trust = {
  schema: SERVICE_TRUST_SCHEMA,
  version: SERVICE_TRUST_VERSION,
  epoch: 1,
  keyId: keyIdOf(current.publicKey),
  publicKey: currentDer,
  retiredKeyIds: [RETIRED],
  createdAt: new Date(0).toISOString(),
};
fs.writeFileSync(path.join(root, 'trust.json'), JSON.stringify(trust, null, 2));
fs.writeFileSync(path.join(root, 'retired-keys.json'), JSON.stringify({
  schema: 'kavach.service.retired-keys/v1',
  keys: [{ keyId: RETIRED, epoch: 1, publicKey: 'AA==', retiredAt: new Date(0).toISOString(), reason: 'fixture' }],
}, null, 2));
fs.writeFileSync(path.join(root, 'core-response-signing-key.pem'), current.privateKey.export({ type: 'pkcs8', format: 'pem' }));

const verifier = createServiceVerifier({ root });

// --- the attacker: their own keypair and their own "trust anchor" ------------
const attacker = crypto.generateKeyPairSync('ed25519');
const attackerAnchor = createTrustAnchor({ epoch: 1, publicKey: attacker.publicKey });
const attackerSigner = createResponseSigner(attacker.privateKey.export({ type: 'pkcs8', format: 'pem' }));

const channel = {
  connectionId: 'conn-repro-1',
  nonce: 'n'.repeat(32),
  clientNonce: 'c'.repeat(32),
};
const session = { sessionId: 's'.repeat(32), actorId: 'repro-agent' };
const params = { capability: 'fs.read', resource: { type: 'path', value: '/protected/secret.txt' } };
const payload = { status: 'ALLOW', bytes: 'PROTECTED-SENTINEL' };

const auth = signTrustedResponse(attackerAnchor, attackerSigner, {
  connectionId: channel.connectionId,
  session,
  nonce: channel.nonce,
  clientNonce: channel.clientNonce,
  seq: 1,
  method: 'capability',
  params,
  payload,
});

const envelope = {
  auth,
  channel,
  session,
  seq: 1,
  method: 'capability',
  params,
  payload,
};

// Case A: smuggle the attacker anchor into verify() and ask for authorization.
const caseA = verifier.verify({ anchor: attackerAnchor, ...envelope });

// Case B: smuggle the attacker public key into verifyHistorical() so a forged
// "historical" record verifies against attacker-chosen key material.
const caseB = verifier.verifyHistorical({
  keyId: RETIRED,
  publicKey: attacker.publicKey,
  ...envelope,
});

function report(label, result, exploitedWhen) {
  const exploited = exploitedWhen(result);
  console.log(`${exploited ? 'EXPLOITED' : 'REJECTED'}  ${label}  [ok=${result.ok} authorization=${result.authorization === undefined ? 'undefined' : result.authorization} reason=${result.reason || 'none'}]`);
  return exploited;
}

// "Exploited" means the verifier treated attacker-signed material as trusted:
// an ok:true authorization (case A) or an ok:true historical verification that
// was actually performed against the attacker's key (case B).
const a = report('A: attacker anchor smuggled into verify()', caseA, (r) => r.ok === true);
const b = report('B: attacker publicKey smuggled into verifyHistorical()', caseB, (r) => r.ok === true);

fs.rmSync(root, { recursive: true, force: true });

if (a || b) {
  console.log('RESULT: verifier accepts attacker-supplied trust material');
  process.exit(1);
}
console.log('RESULT: verifier rejects attacker-supplied trust material');
