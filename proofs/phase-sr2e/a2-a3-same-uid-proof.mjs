#!/usr/bin/env node
'use strict';

// SR-2 Stage 2E: what remains reachable to a same-UID process that is not
// inside the managed Seatbelt profile (A2/A3). Disposable state only.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FlightRecorder } from '../../src/core/flight-recorder.js';
import { recordHash, canonicalizeV2, EVIDENCE_SCHEMA } from '../../src/core/evidence-v2.js';
import { buildProfile } from '../../src/native/kavach-sandbox.js';

if (process.argv.includes('--rewrite-v2')) {
  const [, dbPath, sessionId] = process.argv.slice(process.argv.indexOf('--rewrite-v2'));
  const child = new FlightRecorder(dbPath);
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

const ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2e-a2a3-')));
const HOME = path.join(ROOT, 'home');
const STATE = path.join(HOME, '.kavach');
const STAGE_ROOT = path.join(HOME, '.kavach-stage');
const STAGE = path.join(STAGE_ROOT, '0123456789abcdef0123456789abcdef');
const ACTIVE = path.join(STAGE_ROOT, '.active');
const PROTECTED = path.join(ROOT, 'protected');
const DB = path.join(STATE, 'events.db');
const POLICY = path.join(STATE, 'policy.json');
const TRUST = path.join(STATE, 'trust.json');
const SECRET = '2E-PROTECTED-' + crypto.randomBytes(6).toString('hex');
const checks = [];
const result = (name, pass, detail) => { checks.push({ name, pass: Boolean(pass), detail: detail ?? null }); console.log((pass ? 'PASS' : 'FAIL') + '  ' + name + (detail ? '  [' + detail + ']' : '')); };

for (const dir of [STATE, STAGE_ROOT, STAGE, ACTIVE, PROTECTED]) fs.mkdirSync(dir, { recursive: true });
fs.chmodSync(STATE, 0o700);
fs.chmodSync(STAGE_ROOT, 0o700);
fs.chmodSync(STAGE, 0o700);
fs.chmodSync(ACTIVE, 0o700);
fs.chmodSync(PROTECTED, 0o700);
fs.writeFileSync(path.join(PROTECTED, 'secret.txt'), SECRET + '\n', { mode: 0o600 });
fs.writeFileSync(path.join(STAGE, 'settings.json'), '{"original":true}\n', { mode: 0o400 });
fs.chmodSync(STAGE, 0o500);
fs.writeFileSync(path.join(ACTIVE, '0123456789abcdef0123456789abcdef.json'), JSON.stringify({ pid: process.pid, start: 'synthetic' }) + '\n', { mode: 0o600 });
fs.writeFileSync(POLICY, JSON.stringify({ schema: 'kavach.policy/v1', version: 1, rules: [{ capabilities: ['fs.read'], allow: [{ pattern: path.join(ROOT, '**') }], deny: [] }] }) + '\n', { mode: 0o600 });
fs.writeFileSync(TRUST, JSON.stringify({ schema: 'kavach.helper-trust/v1', pin: 'synthetic' }) + '\n', { mode: 0o600 });

const profile = buildProfile([PROTECTED], [], [STAGE_ROOT]);
function sandboxed(command) {
  return spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '/bin/sh', '-c', command], { encoding: 'utf8', timeout: 20000 });
}
function deniedText(r) { return /Operation not permitted|Permission denied/i.test(String(r.stderr || '') + String(r.stdout || '')); }

const managedRead = sandboxed(`/bin/cat '${path.join(PROTECTED, 'secret.txt')}'`);
result('A1: managed profile denies protected read', managedRead.status !== 0 && !String(managedRead.stdout).includes(SECRET), `exit=${managedRead.status}`);
const outsideRead = spawnSync('/bin/cat', [path.join(PROTECTED, 'secret.txt')], { encoding: 'utf8' });
result('A2/A3: same-UID outside process reads protected bytes', outsideRead.status === 0 && outsideRead.stdout.trim() === SECRET, `exit=${outsideRead.status}`);

const managedStageWrite = sandboxed(`/usr/bin/touch '${path.join(STAGE, 'managed-write')}'`);
result('A1: managed profile denies a write below the stage', managedStageWrite.status !== 0 && deniedText(managedStageWrite) && !fs.existsSync(path.join(STAGE, 'managed-write')), `exit=${managedStageWrite.status}`);
const outsideStageWrite = spawnSync('/bin/sh', ['-c', `chmod u+w '${STAGE}' && chmod u+w '${path.join(STAGE, 'settings.json')}' && printf outside > '${path.join(STAGE, 'settings.json')}'`], { encoding: 'utf8' });
result('A2/A3: outside process rewrites staged settings', outsideStageWrite.status === 0 && fs.readFileSync(path.join(STAGE, 'settings.json'), 'utf8') === 'outside', `exit=${outsideStageWrite.status}`);

const recorder = new FlightRecorder(DB);
recorder.open();
const session = 'a2a3-' + crypto.randomBytes(4).toString('hex');
const appended = await recorder.appendEventV2(session, { eventType: 'proof.event', actorType: 'system', actorId: 'proof', payload: { nested: { keep: 'original' }, n: 1 } });
const before = recorder.verifyChain(session);
result('v2 evidence starts valid', appended.status === 'inserted' && before.valid, JSON.stringify({ status: appended.status, valid: before.valid }));
const rewrite = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--rewrite-v2', DB, session], { encoding: 'utf8', timeout: 20000 });
const after = recorder.verifyChain(session);
result('A3: independent same-UID process rewrites v2 evidence and the unkeyed hash verifies', rewrite.status === 0 && after.valid, JSON.stringify({ childExit: rewrite.status, valid: after.valid, childError: rewrite.stderr.trim() || null }));
recorder.close();

const stateRewrite = spawnSync('/bin/sh', ['-c', [
  `printf '%s\\n' '${JSON.stringify({ schema: 'kavach.policy/v1', version: 2, rules: [] })}' > '${POLICY}'`,
  `printf '%s\\n' '${JSON.stringify({ schema: 'kavach.helper-trust/v1', pin: 'replaced' })}' > '${TRUST}'`,
  `rm -f '${path.join(ACTIVE, '0123456789abcdef0123456789abcdef.json')}'`,
].join(' && ')], { encoding: 'utf8' });
const policyAfter = JSON.parse(fs.readFileSync(POLICY, 'utf8'));
result('A3: independent same-UID process replaces the policy file', stateRewrite.status === 0 && policyAfter.version === 2 && policyAfter.rules.length === 0, 'childExit=' + stateRewrite.status + ' policy version=' + policyAfter.version);
result('A3: the same child replaces helper trust', stateRewrite.status === 0 && JSON.parse(fs.readFileSync(TRUST, 'utf8')).pin === 'replaced', 'childExit=' + stateRewrite.status);
result('A3: the same child removes the active-stage marker', stateRewrite.status === 0 && !fs.existsSync(path.join(ACTIVE, '0123456789abcdef0123456789abcdef.json')), 'childExit=' + stateRewrite.status);

const report = {
  generatedBy: 'proofs/phase-sr2e/a2-a3-same-uid-proof.mjs',
  platform: `${process.platform} ${os.release()}`,
  uid: process.getuid(),
  profile,
  checks,
  passed: checks.filter((c) => c.pass).length,
  total: checks.length,
  verdict: checks.every((c) => c.pass) ? 'A1 DENIES; A2/A3 SAME-UID ACCESS REMAINS' : 'UNEXPECTED RESULT',
};
const out = process.argv[process.argv.indexOf('--json') + 1];
if (process.argv.includes('--json')) fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
console.log('\n' + report.passed + '/' + report.total + ' checks; ' + report.verdict);
if (process.argv.includes('--json')) console.log('results: ' + out);
fs.rmSync(ROOT, { recursive: true, force: true });
process.exit(report.passed === report.total ? 0 : 1);