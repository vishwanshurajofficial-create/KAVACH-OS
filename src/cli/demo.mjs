// `kavach demo` — the security demonstration over disposable fixtures.
//
// Everything here runs the real production modules (trust-epoch signing,
// service-trust verification, the capability broker, evidence v2, the flight
// recorder, the IPC audit) against throwaway state in a temporary directory.
// It never reads or writes real protected user data, needs no privileged
// service installation, and cleans up after itself.
//
// Demonstrated: ALLOW · DENY · default-deny · signed decision verification ·
// evidence v2 verification · IPC audit · cleanup.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createTrustAnchor, signTrustedResponse } from '../ipc/trust-epoch.js';
import { createResponseVerifier } from '../ipc/service-trust.js';
import { BrokerProtocol } from '../ipc/broker-protocol.js';
import { FlightRecorder } from '../core/flight-recorder.js';
import { parseRecord, recordHash } from '../core/evidence-v2.js';

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const DEMO_EVENT = (eventId, decision) => ({
  eventId,
  eventType: 'tool.start',
  timestampNs: '1795249557145999872',
  actorType: 'agent',
  actorId: 'demo-agent',
  payload: { tool: 'fs.read', operation: 'read', decision },
});

export async function demoCommand(args, json) {
  const results = [];
  const record = (name, ok, detail) => results.push({ name, ok, detail });
  const skip = (name, detail) => results.push({ name, ok: true, skipped: true, detail });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-demo-'));

  try {
    // -- 1+2+3. Signed decisions: ALLOW and DENY, then verification ----------
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const anchor = createTrustAnchor({ epoch: 1, publicKey });
    const signer = { privateKey, keyId: anchor.keyId };
    const verify = createResponseVerifier({ anchor });

    const session = { sessionId: 'demo-session', actorId: 'demo-actor' };
    const channel = { connectionId: 'demo-connection', nonce: 'demo-nonce', clientNonce: 'demo-client-nonce' };
    const sign = (seq, payload) => {
      const params = { resource: 'policy.public' };
      const auth = signTrustedResponse(anchor, signer, {
        connectionId: channel.connectionId, session, nonce: channel.nonce, clientNonce: channel.clientNonce,
        seq, method: 'state.read', params, payload,
      });
      return { auth, channel, session, seq, method: 'state.read', params, payload };
    };

    const allow = verify(sign(1, { decision: 'ALLOW', resource: 'policy.public' }));
    record('signed ALLOW verifies', allow.ok === true, allow.ok ? `trust anchor keyId ${anchor.keyId.slice(0, 8)}…` : allow.reason);
    const deny = verify(sign(2, { decision: 'DENY', code: 'RESOURCE_NOT_GRANTED' }));
    record('signed DENY verifies', deny.ok === true, deny.ok ? 'a DENY is as signed as an ALLOW' : deny.reason);

    const tampered = sign(3, { decision: 'ALLOW', resource: 'policy.public' });
    tampered.payload = { decision: 'ALLOW', resource: '/etc/passwd' };
    const tamperedResult = verify(tampered);
    record('tampered decision is rejected', tamperedResult.ok === false, tamperedResult.reason || 'rejected');

    const rogue = crypto.generateKeyPairSync('ed25519');
    const rogueAnchor = createTrustAnchor({ epoch: 1, publicKey: rogue.publicKey });
    const forged = sign(4, { decision: 'ALLOW' });
    forged.auth.signature = signTrustedResponse(rogueAnchor, { privateKey: rogue.privateKey, keyId: rogueAnchor.keyId }, {
      connectionId: channel.connectionId, session, nonce: channel.nonce, clientNonce: channel.clientNonce,
      seq: 4, method: 'state.read', params: { resource: 'policy.public' }, payload: { decision: 'ALLOW' },
    }).signature;
    const forgedResult = verify(forged);
    record('forged signer is rejected', forgedResult.ok === false, forgedResult.reason || 'rejected');

    // -- 4. Default-deny at the capability broker ---------------------------
    // Synthetic distinct core/agent uids: this exercises decision logic, not an
    // OS identity boundary (cross-uid guarantees are NOT RUN).
    const peer = { uid: 501, pid: process.pid, start: 1 };
    const broker = new BrokerProtocol({ trust: { epoch: 1 }, coreUid: 499, agentUid: 501, now: () => Date.now() });
    const admission = broker.issueAdmission({
      peer, sessionId: 'demo-broker', actorId: 'demo-actor',
      capabilities: ['state.read:policy.public'], ttlMs: 60000,
    });
    broker.admit({ ticket: admission.ticket, peer });
    const base = { sessionId: 'demo-broker', actorId: 'demo-actor', trustEpoch: 1, params: { resource: 'policy.public' } };
    const allowed = broker.authorize({ peer, request: { ...base, method: 'state.read', seq: 1 } });
    record('ALLOW for a granted capability', allowed.decision === 'ALLOW', `${allowed.decision}${allowed.code ? ` ${allowed.code}` : ''} (synthetic peer identity — decision logic only)`);
    const denied = broker.authorize({ peer, request: { ...base, method: 'state.append', params: { resource: 'evidence.audit' }, seq: 2 } });
    record('DENY for an ungranted capability', denied.decision === 'DENY', `${denied.code}: ${denied.reason}`);
    const unknown = broker.authorize({ peer, request: { ...base, method: 'fs.unlink', params: { resource: '/tmp/x' }, seq: 2 } });
    record('default-deny: unknown operation never reaches an effect', unknown.decision === 'DENY', `${unknown.code}: ${unknown.reason}`);

    // -- 5. Evidence v2 verification (real chain, real tamper) -------------
    const db = path.join(tmp, 'events.db');
    const recorder = new FlightRecorder(db);
    recorder.open();
    await recorder.appendEventV2('demo', DEMO_EVENT('e1', 'ALLOW'));
    await recorder.appendEventV2('demo', DEMO_EVENT('e2', 'DENY'));
    const chain = await recorder.verifyChain('demo');
    record('evidence v2 chain verifies', chain.valid === true, `events=${chain.events ?? 2}`);
    const rows = recorder.getEvents('demo');
    // v2 record verification: canonical form via parseRecord, and the record
    // hash must equal the hash stored in the chain.
    const parsed = parseRecord(rows[0].record_json);
    const recomputed = recordHash(rows[0].record_json);
    record('stored record verifies (canonical form + hash link)', parsed.sessionId === 'demo' && recomputed === rows[0].event_hash,
      `schema ${parsed.schema}, hash ${recomputed.slice(0, 8)}… linked`);
    recorder.close();
    // Tamper with the stored hash chain behind the API's back. (appendEventV2
    // mints its own event ids, so target the last row by sequence.)
    const raw = new DatabaseSync(db);
    raw.prepare('UPDATE events SET event_hash = ? WHERE event_seq = (SELECT MAX(event_seq) FROM events)').run('0'.repeat(64));
    raw.close();
    const after = new FlightRecorder(db);
    after.open();
    const broken = await after.verifyChain('demo');
    record('tampered evidence fails verification', broken.valid === false, `corruptedSeq=${broken.corruptedSeq ?? 'detected'}`);
    after.close();

    // -- 6. IPC audit (the real audit script, read-only) --------------------
    // realpath: the installed tree is reached through the `current` symlink and
    // the audit's entry guard compares import.meta.url (resolved) to argv[1].
    const auditScript = fs.realpathSync(path.join(APP_ROOT, 'scripts', 'kavach-ipc-audit.js'));
    if (!fs.existsSync(path.join(APP_ROOT, 'src', 'native', 'kavach-peercred'))) {
      skip('IPC audit', 'SKIPPED — native helper not built (run scripts/build-native.sh); the audit pins it and refuses without');
    } else {
      const audit = spawnSync(process.execPath, [auditScript], { encoding: 'utf8', timeout: 120000 });
      const auditOk = audit.status === 0 && /true/.test(audit.stdout || '');
      record('IPC audit passes', auditOk, `exit=${audit.status}${auditOk ? '' : ' ' + String(audit.stderr || '').trim().slice(0, 120)}`);
    }

    // -- 7. Cleanup ---------------------------------------------------------
    fs.rmSync(tmp, { recursive: true, force: true });
    record('cleanup', fs.existsSync(tmp) === false, 'temporary fixtures removed; no real user state was read or modified');
  } catch (err) {
    record('demo completed without error', false, err.message);
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* already gone */ }
  }

  const ok = results.every((r) => r.ok);
  if (json) {
    console.log(JSON.stringify({ ok, results }, null, 2));
  } else {
    for (const r of results) console.log(`${r.skipped ? 'SKIP' : r.ok ? 'PASS' : 'FAIL'}  ${r.name.padEnd(52)} ${r.detail}`);
    console.log(`\n${ok ? 'DEMO PASS' : 'DEMO FAIL'} — disposable fixtures only; A1 tested, A2/A3/F1 unresolved.`);
  }
  return ok ? 0 : 1;
}
