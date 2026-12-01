#!/usr/bin/env node
'use strict';

// SR-2 Stage 2F: where the Core's trust authority actually lives.
//
// The selected architecture is a separate-principal Core. This machine has no
// root and no second account, so the privileged core cannot be created. What is
// runnable is the negative control: the current same-UID state, with the real
// signing key and the real response verifier. It shows that a same-UID process
// outside the managed profile can read the Core's private key and mint a response
// that the real verifier accepts.
//
// Disposable state only. Nothing under ~/.kavach is read or written.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FlightRecorder } from '../../src/core/flight-recorder.js';
import { canonicalizeV2, recordHash } from '../../src/core/evidence-v2.js';
import { buildProfile } from '../../src/native/kavach-sandbox.js';
import {
  createResponseSigningKey,
  createResponseSigner,
  signResponse,
  verifyResponse,
  parseTrustedPublicKey,
  RESPONSE_SIGNING_FILE,
} from '../../src/ipc/core-signing.js';

const SELF = fileURLToPath(import.meta.url);

// --- independent same-UID helper --------------------------------------------
if (process.argv[2] === '--forge') {
  const state = process.argv[3];
  const pem = fs.readFileSync(path.join(state, RESPONSE_SIGNING_FILE), 'utf8');
  const signer = createResponseSigner(pem);
  const auth = signResponse(signer, {
    connectionId: 'forged-connection',
    session: { sessionId: 'forged-session', actorId: 'agent:501:forged' },
    nonce: 'forged-nonce',
    clientNonce: 'forged-client-nonce',
    seq: 7,
    method: 'readProtected',
    params: { operation: 'fs.read', resource: { type: 'path', value: 'forged' } },
    payload: { status: 'ALLOW', decision: 'ALLOW', content: 'ATTACKER-CONTROLLED' },
    now: Date.now(),
    ttlMs: 30000,
  });
  process.stdout.write(JSON.stringify({ keyId: signer.keyId, auth }));
  process.exit(0);
}

if (process.argv[2] === '--rewrite-evidence') {
  const db = process.argv[3];
  const sessionId = process.argv[4];
  const child = new FlightRecorder(db);
  child.open();
  const row = child.db.prepare('SELECT record_json FROM events WHERE session_id = ?').get(sessionId);
  const record = JSON.parse(row.record_json);
  record.payload.nested.keep = 'rewritten';
  record.payload.n = 2;
  const recordJson = canonicalizeV2(record);
  const hash = recordHash(recordJson);
  child.db.prepare('UPDATE events SET payload_json = ?, record_json = ?, event_hash = ? WHERE session_id = ?')
    .run(canonicalizeV2(record.payload), recordJson, hash, sessionId);
  child.db.prepare('UPDATE hash_head SET head_hash = ? WHERE session_id = ?').run(hash, sessionId);
  child.db.prepare('UPDATE evidence_sessions SET head_hash = ?, genesis_hash = ?, v2_genesis_hash = ? WHERE session_id = ?')
    .run(hash, hash, hash, sessionId);
  child.close();
  process.exit(0);
}

if (process.argv[2] === '--rewrite-state') {
  const state = process.argv[3];
  const policy = JSON.parse(fs.readFileSync(path.join(state, 'policy.json'), 'utf8'));
  policy.version = 2;
  policy.rules = [];
  fs.writeFileSync(path.join(state, 'policy.json'), JSON.stringify(policy) + '\n', { mode: 0o600 });
  fs.writeFileSync(path.join(state, 'trust.json'), JSON.stringify({
    schema: 'kavach.helper-trust/v1',
    pin: 'replaced-by-same-uid-process',
  }) + '\n', { mode: 0o600 });
  fs.rmSync(path.join(state, 'active.json'), { force: true });
  process.exit(0);
}

const ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2f-authority-')));
const HOME = path.join(ROOT, 'home');
const STATE = path.join(HOME, '.kavach');
const STAGE = path.join(HOME, '.kavach-stage');
const PROTECTED = path.join(ROOT, 'protected');
const SECRET = '2F-PROTECTED-' + crypto.randomBytes(8).toString('hex');
const checks = [];
const result = (name, pass, detail) => {
  checks.push({ name, pass: Boolean(pass), detail: detail ?? null });
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}${detail ? `  [${detail}]` : ''}`);
};

for (const dir of [STATE, STAGE, PROTECTED]) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
fs.chmodSync(STATE, 0o700);
fs.chmodSync(STAGE, 0o700);
fs.chmodSync(PROTECTED, 0o700);
fs.writeFileSync(path.join(PROTECTED, 'secret.txt'), SECRET + '\n', { mode: 0o600 });

// The Core's real signing identity, created by the real provisioning function.
const coreSigner = createResponseSigningKey(STATE);
fs.writeFileSync(path.join(STATE, 'trust.json'), JSON.stringify({
  schema: 'kavach.helper-trust/v1',
  keyId: coreSigner.keyId,
  publicKey: coreSigner.publicKey,
}) + '\n', { mode: 0o600 });
fs.writeFileSync(path.join(STATE, 'policy.json'), JSON.stringify({
  schema: 'kavach.policy/v1',
  version: 1,
  rules: [{ capabilities: ['fs.read'], allow: [{ pattern: path.join(ROOT, '**') }], deny: [] }],
}) + '\n', { mode: 0o600 });
fs.writeFileSync(path.join(STATE, 'active.json'), JSON.stringify({ pid: process.pid }) + '\n', { mode: 0o600 });
fs.writeFileSync(path.join(STAGE, 'settings.json'), '{"managed":true}\n', { mode: 0o400 });
fs.chmodSync(STAGE, 0o500);

// The existing Seatbelt profile is the only managed boundary. It must keep
// denying A1 while the checks below show what it cannot reach.
const profile = buildProfile([PROTECTED], [], [STAGE]);
const sandboxed = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '/bin/cat', path.join(PROTECTED, 'secret.txt')], {
  encoding: 'utf8',
  timeout: 20000,
});
result(
  'A1: managed Seatbelt profile still denies the protected read',
  sandboxed.status !== 0 && !String(sandboxed.stdout).includes(SECRET),
  `exit=${sandboxed.status}`,
);

// A3 has no profile: it is a same-UID process the agent did not spawn.
const outside = spawnSync('/bin/cat', [path.join(PROTECTED, 'secret.txt')], { encoding: 'utf8' });
result(
  'A3: outside same-UID process reads the protected bytes',
  outside.status === 0 && outside.stdout.trim() === SECRET,
  `exit=${outside.status}`,
);

// The authority placement question: can a same-UID process read the key that
// authenticates every Core response?
const keyPath = path.join(STATE, RESPONSE_SIGNING_FILE);
const keyMode = fs.statSync(keyPath).mode & 0o777;
const readKey = spawnSync('/bin/cat', [keyPath], { encoding: 'utf8' });
result(
  'A3: outside same-UID process reads the Core response-signing private key',
  readKey.status === 0 && readKey.stdout.includes('PRIVATE KEY'),
  `mode=${keyMode.toString(8)} exit=${readKey.status}`,
);

// The decisive check: a real response signed by that key verifies under the
// public key the managed client would trust.
const payload = { status: 'ALLOW', decision: 'ALLOW', content: 'ATTACKER-CONTROLLED' };
const params = { operation: 'fs.read', resource: { type: 'path', value: 'forged' } };
const session = { sessionId: 'forged-session', actorId: 'agent:501:forged' };
const channel = { connectionId: 'forged-connection', nonce: 'forged-nonce', clientNonce: 'forged-client-nonce' };
const forged = spawnSync(process.execPath, [SELF, '--forge', STATE], { encoding: 'utf8', timeout: 20000 });
let forgedOk = false;
let forgedReason = forged.stderr.trim() || 'no output';
try {
  const out = JSON.parse(forged.stdout);
  const trusted = parseTrustedPublicKey(JSON.parse(fs.readFileSync(path.join(STATE, 'trust.json'), 'utf8')).publicKey);
  const verified = verifyResponse({
    trusted,
    auth: out.auth,
    channel,
    session,
    seq: 7,
    method: 'readProtected',
    params,
    payload,
  });
  forgedOk = verified.ok;
  forgedReason = verified.ok ? `keyId=${out.keyId}` : verified.reason;
} catch (err) {
  forgedReason = err.message;
}
result(
  'A3: a response signed by that same-UID process verifies as the Core',
  forged.status === 0 && forgedOk,
  forgedReason,
);

// Policy, trust and the active marker are equally writable by that principal.
const rewrite = spawnSync(process.execPath, [SELF, '--rewrite-state', STATE], { encoding: 'utf8', timeout: 20000 });
const policyAfter = JSON.parse(fs.readFileSync(path.join(STATE, 'policy.json'), 'utf8'));
const trustAfter = JSON.parse(fs.readFileSync(path.join(STATE, 'trust.json'), 'utf8'));
result(
  'A3: outside process rewrites policy, helper trust and the active marker',
  rewrite.status === 0
    && policyAfter.version === 2
    && policyAfter.rules.length === 0
    && trustAfter.pin === 'replaced-by-same-uid-process'
    && !fs.existsSync(path.join(STATE, 'active.json')),
  `policyVersion=${policyAfter.version} trustPin=${trustAfter.pin}`,
);

// The key-rewrite check uses the real evidence chain, not a mock.
const db = path.join(STATE, 'events.db');
const recorder = new FlightRecorder(db);
recorder.open();
const sessionId = '2f-authority-' + crypto.randomBytes(4).toString('hex');
const appended = await recorder.appendEventV2(sessionId, {
  eventType: 'proof.event',
  actorType: 'system',
  actorId: 'proof',
  payload: { nested: { keep: 'original' }, n: 1 },
});
const before = recorder.verifyChain(sessionId);
result('v2 evidence starts valid under the Core', appended.status === 'inserted' && before.valid, `valid=${before.valid}`);
recorder.close();

// The same-UID child attacks the unkeyed chain exactly as Stage 2E recorded; kept
// here only as a control that this state layout matches the shipped one.
const rewriteEvidence = spawnSync(process.execPath, [SELF, '--rewrite-evidence', db, sessionId], { encoding: 'utf8', timeout: 20000 });
const verifyRecorder = new FlightRecorder(db);
verifyRecorder.open();
const after = verifyRecorder.verifyChain(sessionId);
verifyRecorder.close();
result(
  'A3: unkeyed v2 evidence still verifies after an outside same-UID rewrite',
  rewriteEvidence.status === 0 && after.valid,
  `childExit=${rewriteEvidence.status} valid=${after.valid} err=${rewriteEvidence.stderr.trim() || 'none'}`,
);

// If the state lived under a different principal, these two facts are what
// would change. They are measured here as controls, not as a deployed boundary.
let rootReadable = true;
try { fs.readFileSync('/var/root', 'utf8'); } catch (_) { rootReadable = false; }
result('control: a root-owned 0700 path is denied to uid 501', rootReadable === false);

const probe = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2f-chown-'));
const chown = spawnSync('/usr/sbin/chown', ['0', probe], { encoding: 'utf8' });
fs.rmdirSync(probe, { recursive: true, force: true });
result('control: uid 501 cannot chown state to another principal', chown.status !== 0 && /Operation not permitted|EPERM/i.test(chown.stderr), `exit=${chown.status}`);

const serviceUser = spawnSync('/usr/bin/id', ['-u', '_kavach'], { encoding: 'utf8' });
result('control: a dedicated KAVACH service principal does not exist', serviceUser.status !== 0, `exit=${serviceUser.status}`);

const report = {
  generatedBy: 'proofs/phase-sr2f/trust-authority-proof.mjs',
  platform: `${process.platform} ${os.release()}`,
  uid: process.getuid(),
  stateMode: (fs.statSync(STATE).mode & 0o777).toString(8),
  keyMode: keyMode.toString(8),
  profile,
  checks,
  passed: checks.filter((c) => c.pass).length,
  total: checks.length,
  verdict: checks.every((c) => c.pass)
    ? 'SAME-UID TRUST AUTHORITY: READABLE AND FORGEABLE; SEPARATE PRINCIPAL NOT RUN'
    : 'UNEXPECTED RESULT',
  notRun: [
    'privileged separate-principal Core (no root / no second account)',
    'state owned by a different uid and denied to uid 501',
    'Core-spawned agent under a different principal',
  ],
  blockers: [
    'no sudo: chown to root fails EPERM',
    'no service account is creatable without admin',
    'no code-signing identity for a signed user-side launcher',
  ],
};

const out = process.argv.indexOf('--json');
if (out !== -1 && process.argv[out + 1]) fs.writeFileSync(process.argv[out + 1], JSON.stringify(report, null, 2) + '\n');
console.log(`\n${report.passed}/${report.total} checks; ${report.verdict}`);
if (out !== -1 && process.argv[out + 1]) console.log('results: ' + process.argv[out + 1]);
for (const dir of [STAGE, PROTECTED, STATE]) {
  try { fs.chmodSync(dir, 0o700); } catch (_) { /* already gone */ }
}
try { fs.chmodSync(path.join(STAGE, 'settings.json'), 0o600); } catch (_) { /* already gone */ }
fs.rmSync(ROOT, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
process.exit(report.passed === report.total ? 0 : 1);
