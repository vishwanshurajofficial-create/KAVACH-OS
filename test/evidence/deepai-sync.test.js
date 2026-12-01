'use strict';

// DeepAI workspace observer: the two rules that must not regress are that a
// re-run over the same window appends nothing, and that a receipt append never
// rewrites or reorders what is already in the ledger. The T3 anchor itself is
// network work and is exercised by the live run, not here.

import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { FlightRecorder } from '../../src/core/flight-recorder.js';
import { createEvidencePacket } from '../../src/core/evidence/evidence-packet.js';
import { MockT3MapStore } from '../../src/adapters/t3/mock-t3-map-store.js';
import { DatabaseSync } from 'node:sqlite';
import { anchor, appendReceipt, readReceipts, renderReceiptsScript } from '../../scripts/sync-deepai-t3.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const SCRIPT = path.join(ROOT, 'scripts/sync-deepai-t3.mjs');

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-deepai-'));
}

function runSync(args) {
  return execFileSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, T3N_API_KEY: '' },
  });
}

describe('DeepAI workspace sync (local chain)', () => {
  it('records a verifiable chain, and a second identical run appends nothing', () => {
    const dir = tmpDir();
    const dbPath = path.join(dir, 'kavach.db');
    const receiptsPath = path.join(dir, 'receipts.jsonl');
    const uiDataPath = path.join(dir, 'receipts.js');
    const args = ['--dry-run', '--db', dbPath, '--receipts', receiptsPath, '--ui-data', uiDataPath];

    try {
      runSync(args);
      const db = new DatabaseSync(dbPath);
      const sessions = db.prepare('SELECT DISTINCT session_id FROM events').all();
      db.close();
      assert.strictEqual(sessions.length, 1, 'the run records exactly one session');
      const sessionId = sessions[0].session_id;
      assert.match(sessionId, /^deepai-[a-f0-9]{16}$/);

      const fr = new FlightRecorder(dbPath);
      fr.open();
      const rows = fr.getEvents(sessionId, 10000);
      assert.ok(rows.length > 0, 'at least one workspace_mutation event');
      assert.strictEqual(rows[0].event_type, 'workspace_mutation');
      assert.strictEqual(rows[0].actor_id, 'deepai-code');
      assert.strictEqual(fr.verifyChain(sessionId).valid, true);

      const before = rows.length;
      fr.close();
      runSync(args);

      const fr2 = new FlightRecorder(dbPath);
      fr2.open();
      assert.strictEqual(fr2.getEvents(sessionId, 10000).length, before, 're-run must not duplicate');
      assert.strictEqual(fr2.verifyChain(sessionId).valid, true);
      fr2.close();
      assert.strictEqual(fs.existsSync(receiptsPath), false, 'dry run writes no receipt');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('anchors a packet, verifies read-back, and appends the receipt', async () => {
    const dir = tmpDir();
    const dbPath = path.join(dir, 'kavach.db');
    const receiptsPath = path.join(dir, 'receipts.jsonl');
    const uiDataPath = path.join(dir, 'receipts.js');

    try {
      runSync(['--dry-run', '--db', dbPath, '--receipts', receiptsPath, '--ui-data', uiDataPath]);

      // Rebuild the same packet the sync builds, from the real chain.
      const db = new DatabaseSync(dbPath);
      const { session_id: sessionId } = db.prepare('SELECT DISTINCT session_id FROM events').get();
      db.close();
      const fr = new FlightRecorder(dbPath);
      fr.open();
      const rows = fr.getEvents(sessionId, 10000);
      const head = fr.getHead(sessionId);
      fr.close();

      const ts = rows.map((r) => r.timestamp_ns);
      const packet = createEvidencePacket({
        projectId: 'kavach-os',
        sourceId: 'deepai-observer',
        sequenceStart: rows[0].event_seq,
        sequenceEnd: head.head_seq,
        timestampStart: new Date(Math.min(...ts)).toISOString(),
        timestampEnd: new Date(Math.max(...ts)).toISOString(),
        eventCounts: { workspace_mutation: rows.length },
        chainHeadHash: head.head_hash,
        createdAt: new Date(Math.max(...ts)).toISOString(),
      });

      // The live run injects nothing; here the store stands in for testnet so
      // everything except the network call is the real code path.
      const mapStore = new MockT3MapStore({ mapTail: 'deepai_observer_v1' });
      const result = await anchor(packet, { mapStore });

      assert.strictEqual(result.readBackVerified, true, 'read-back must verify');
      assert.deepStrictEqual(result.detail, {
        digestMatches: true, canonicalMatches: true, found: true, packetValid: true,
      });
      assert.match(result.anchorKey, new RegExp(`^kavach-os_${rows[0].event_seq}-${head.head_seq}_.*_${packet.packetDigest.slice(0, 12)}$`));
      assert.strictEqual(mapStore.getSize(), 1, 'exactly one anchored record');

      appendReceipt(receiptsPath, {
        timestamp: new Date().toISOString(),
        mapTail: 'deepai_observer_v1',
        anchorKey: result.anchorKey,
        packetDigest: packet.packetDigest,
        eventCount: rows.length,
        readBackVerified: result.readBackVerified,
        source: 'deepai_observer_v1',
      });
      const receipts = readReceipts(receiptsPath);
      assert.strictEqual(receipts.length, 1);
      assert.strictEqual(receipts[0].readBackVerified, true);

      // Re-anchoring the same packet must stay idempotent, not conflict.
      const again = await anchor(packet, { mapStore });
      assert.strictEqual(again.anchorKey, result.anchorKey);
      assert.strictEqual(again.readBackVerified, true);
      assert.strictEqual(mapStore.getSize(), 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('appends receipts without touching existing lines', () => {
    const dir = tmpDir();
    const receiptsPath = path.join(dir, 'receipts.jsonl');
    const existing = '{"timestamp":"2026-11-14T12:29:12.405Z","mapTail":"kilo_observer_v1","anchorKey":"KAVACH OS_1-223628_76ff6c8d4dd2","readBackVerified":true}';
    fs.writeFileSync(receiptsPath, existing + '\n');

    try {
      appendReceipt(receiptsPath, { mapTail: 'deepai_observer_v1', anchorKey: 'A_1-2_x', readBackVerified: true });
      const lines = fs.readFileSync(receiptsPath, 'utf8').split('\n').filter(Boolean);
      assert.strictEqual(lines.length, 2);
      assert.strictEqual(lines[0], existing, 'the existing receipt must stay byte-identical');
      assert.strictEqual(JSON.parse(lines[1]).mapTail, 'deepai_observer_v1');

      const rendered = renderReceiptsScript(readReceipts(receiptsPath));
      const data = JSON.parse(rendered.slice(rendered.indexOf('['), rendered.lastIndexOf(']') + 1));
      assert.deepStrictEqual(data.map((r) => r.mapTail), ['kilo_observer_v1', 'deepai_observer_v1']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
