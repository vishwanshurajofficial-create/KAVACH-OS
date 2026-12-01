'use strict';

// The closure script's pipeline path, exercised offline with a mock T3 store.
// Proves packet -> anchor -> independent read-back -> local independence, so a
// live run can't be the first time this wiring is executed.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

import { FlightRecorder } from '../../src/core/flight-recorder.js';
import {
  createEvidencePacket,
  canonicalize,
  computePacketDigest,
} from '../../src/core/evidence/evidence-packet.js';
import { EvidencePipeline, AdapterType, SourceType } from '../../src/adapters/evidence-pipeline.js';
import { MockT3MapStore } from '../../src/adapters/t3/mock-t3-map-store.js';
import { buildVerdicts } from '../../scripts/t3-anchor-closure.js';

async function seedSyntheticSession() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-closure-dry-'));
  const fr = new FlightRecorder(path.join(dir, 'events.db'));
  fr.open();
  const sessionId = 'dry-' + crypto.randomBytes(6).toString('hex');
  const now = Date.now();
  const events = [
    { eventType: 'session.start', payload: { tool: 'session', operation: 'start', decision: 'ALLOW' } },
    { eventType: 'fs.read.decision', payload: { tool: 'fs.read', path: '/synthetic/fixture.txt', decision: 'ALLOW', reason: 'policy match' } },
    { eventType: 'fs.read.result', payload: { tool: 'fs.read', outputSize: 42, outputType: 'string' } },
  ];
  for (let i = 0; i < events.length; i++) {
    await fr.appendEvent(sessionId, {
      eventId: crypto.randomUUID(),
      eventType: events[i].eventType,
      timestampNs: now + i,
      actorType: 'agent',
      actorId: 'synthetic-agent',
      payload: events[i].payload,
    });
  }
  const chain = fr.verifyChain(sessionId);
  const head = fr.getHead(sessionId);
  const rows = fr.getEvents(sessionId);
  fr.close();
  fs.rmSync(dir, { recursive: true, force: true });

  return {
    sessionId,
    chainValid: chain.valid,
    headSeq: head.head_seq,
    headHash: head.head_hash,
    eventCount: rows.length,
    eventCounts: rows.reduce((acc, r) => {
      acc[r.event_type] = (acc[r.event_type] || 0) + 1;
      return acc;
    }, {}),
    timestampStart: new Date(now).toISOString(),
    timestampEnd: new Date(now + events.length - 1).toISOString(),
  };
}

describe('T3 closure dry run (mock store, no key)', () => {
  it('anchors one packet, reads it back, and keeps the local adapter independent', async () => {
    const synthetic = await seedSyntheticSession();
    assert.equal(synthetic.chainValid, true);
    assert.equal(synthetic.headSeq, synthetic.eventCount);

    const packet = createEvidencePacket({
      projectId: 'kavach-os',
      sourceId: SourceType.FLIGHT_RECORDER,
      sequenceStart: 1,
      sequenceEnd: synthetic.headSeq,
      timestampStart: synthetic.timestampStart,
      timestampEnd: synthetic.timestampEnd,
      eventCounts: synthetic.eventCounts,
      chainHeadHash: synthetic.headHash,
      metadata: { synthetic: true, session: synthetic.sessionId, milestone: 'p1-time-travel-t3-anchor' },
    });

    const evidenceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-closure-local-'));
    const pipeline = new EvidencePipeline({
      projectId: 'kavach-os',
      sourceId: SourceType.FLIGHT_RECORDER,
      adapters: [AdapterType.LOCAL, AdapterType.T3],
      adapterConfigs: {
        [AdapterType.LOCAL]: { evidenceRoot },
        [AdapterType.T3]: {
          enabled: true,
          environment: 'testnet',
          mapTail: 'kavach_evidence_v1',
          mapStore: new MockT3MapStore({ mapTail: 'kavach_evidence_v1' }),
        },
      },
    });

    try {
      await pipeline.initialize();
      const t3Adapter = pipeline.getAdapter(AdapterType.T3);
      const store = t3Adapter.mapStore;

      // The store the script uses must be the pipeline's own instance.
      assert.ok(store instanceof MockT3MapStore);

      const results = await pipeline.anchorEvidence(packet);
      assert.equal(results.local.success, true);
      assert.equal(results.t3.success, true, results.t3.error);
      assert.equal(results.t3.verified, true);
      assert.ok(results.t3.anchorKey);

      // Independent read-back: digest and canonical content both match.
      const raw = await store.get(results.t3.anchorKey);
      assert.equal(raw.success, true);
      const stored = JSON.parse(raw.value);
      assert.equal(stored.packetDigest, packet.packetDigest);
      assert.equal(computePacketDigest(stored), packet.packetDigest);
      assert.equal(canonicalize(stored), canonicalize(packet));

      const pipelineVerify = await pipeline.verifyEvidence(results.t3.anchorKey, AdapterType.T3);
      assert.equal(pipelineVerify.found, true);
      assert.equal(pipelineVerify.packetValid, true);

      // The local adapter still works on its own.
      const localVerify = await pipeline.verifyEvidence(results.local.recordId, AdapterType.LOCAL);
      assert.equal(localVerify.success, true);

      // The anchor key is a map-safe reference, not content.
      assert.doesNotMatch(results.t3.anchorKey, /[\/\\]/);
      assert.doesNotMatch(results.t3.anchorKey, /prompt|secret/i);
    } finally {
      fs.rmSync(evidenceRoot, { recursive: true, force: true });
    }
  });

  it('the activity client is null without a live store, never a crash', async () => {
    const pipeline = new EvidencePipeline({
      projectId: 'kavach-os',
      sourceId: SourceType.FLIGHT_RECORDER,
      adapters: [AdapterType.T3],
      adapterConfigs: {
        [AdapterType.T3]: { enabled: true, mapStore: new MockT3MapStore({}) },
      },
    });
    await pipeline.initialize();

    const adapter = pipeline.getAdapter(AdapterType.T3);
    assert.equal(adapter.getActivityClient(), null);
  });
});

describe('Closure verdicts', () => {
  const ALL_HEALTH = [
    'T3_AUTHENTICATED',
    'T3_EVIDENCE_PIPELINE_LIVE',
    'T3_READBACK_VERIFIED',
    'T3_ACTIVITY_LOG_VERIFIED',
    'LOCAL_ADAPTER_INDEPENDENT',
  ];

  it('LOCAL_ADAPTER_INDEPENDENT is true when the local adapter verified', () => {
    const verdicts = buildVerdicts({
      health: ALL_HEALTH,
      digestMatches: true,
      canonicalMatches: true,
      localVerifySuccess: true,
    });
    assert.equal(verdicts.LOCAL_ADAPTER_INDEPENDENT, true);
    assert.equal(verdicts.JUDGE_EVIDENCE_PACKAGE_READY, true);
  });

  it('LOCAL_ADAPTER_INDEPENDENT is false when local verification failed', () => {
    const verdicts = buildVerdicts({
      health: ALL_HEALTH,
      digestMatches: true,
      canonicalMatches: true,
      localVerifySuccess: false,
    });
    assert.equal(verdicts.LOCAL_ADAPTER_INDEPENDENT, false);
    // A failed local check must also block the package verdict.
    assert.equal(verdicts.JUDGE_EVIDENCE_PACKAGE_READY, false);
  });

  it('LOCAL_ADAPTER_INDEPENDENT is false when the health state was never reached', () => {
    const verdicts = buildVerdicts({
      health: ALL_HEALTH.filter((s) => s !== 'LOCAL_ADAPTER_INDEPENDENT'),
      digestMatches: true,
      canonicalMatches: true,
      localVerifySuccess: true,
    });
    assert.equal(verdicts.LOCAL_ADAPTER_INDEPENDENT, false);
  });

  it('every verdict is false for an empty run', () => {
    const verdicts = buildVerdicts({});
    assert.deepEqual(Object.values(verdicts), Object.values(verdicts).map(() => false));
    assert.equal(verdicts.LOCAL_ADAPTER_INDEPENDENT, false);
  });
});
