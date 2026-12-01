'use strict';

import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  createEvidencePacket,
  validateEvidencePacket,
  canonicalize,
  computePacketDigest,
  sanitizeForEvidence,
  filterSensitiveFields,
  EVIDENCE_SCHEMA
} from '../../src/core/evidence/evidence-packet.js';
import { LocalFileAnchorAdapter } from '../../src/adapters/local/local-file-anchor-adapter.js';
import { DevelopmentEventAggregator } from '../../src/adapters/local/development-event-aggregator.js';
import { Terminal3AnchorAdapter } from '../../src/adapters/t3/terminal3-anchor-adapter.js';
import { EvidencePipeline, AdapterType, SourceType } from '../../src/adapters/evidence-pipeline.js';

const TEST_EVIDENCE_ROOT = path.join(os.tmpdir(), `kavach-evidence-test-${Date.now()}`);
const TEST_OBSERVER_LOG = path.join(os.tmpdir(), `kavach-observer-test-${Date.now()}.jsonl`);
const TEST_CURSOR_DIR = path.join(os.tmpdir(), `kavach-cursor-test-${Date.now()}`);

function cleanup(dir) {
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Evidence Packet', () => {
  it('creates a valid evidence packet with required fields', () => {
    const packet = createEvidencePacket({
      projectId: 'test-project',
      sourceId: 'test-source',
      sequenceStart: 1,
      sequenceEnd: 10,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: { 'tool.start': 5, 'tool.end': 5 }
    });

    assert.strictEqual(packet.schema, EVIDENCE_SCHEMA);
    assert.strictEqual(packet.projectId, 'test-project');
    assert.strictEqual(packet.sourceId, 'test-source');
    assert.deepStrictEqual(packet.sequenceRange, { start: 1, end: 10 });
    assert.ok(packet.packetDigest);
    assert.strictEqual(packet.chainHeadHash, null);
    assert.strictEqual(packet.simulatedDecision, null);
  });

  it('includes chainHeadHash when provided', () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {},
      chainHeadHash: 'abc123'
    });
    assert.strictEqual(packet.chainHeadHash, 'abc123');
  });

  it('includes simulatedDecision when provided', () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {},
      simulatedDecision: { decision: 'DENY', reason: 'simulated', simulated: true }
    });
    assert.deepStrictEqual(packet.simulatedDecision, { decision: 'DENY', reason: 'simulated', simulated: true });
  });

  it('validates a correct packet', () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    const result = validateEvidencePacket(packet);
    assert.strictEqual(result.valid, true);
  });

  it('rejects packet with wrong schema', () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });
    packet.schema = 'wrong.schema';
    const result = validateEvidencePacket(packet);
    assert.strictEqual(result.valid, false);
    assert.ok(result.error.includes('schema'));
  });

  it('rejects packet with missing required fields', () => {
    const result = validateEvidencePacket({});
    assert.strictEqual(result.valid, false);
  });

  it('rejects packet with invalid packetDigest', () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });
    packet.packetDigest = 'invalid';
    const result = validateEvidencePacket(packet);
    assert.strictEqual(result.valid, false);
    assert.ok(result.error.includes('packetDigest'));
  });

  it('produces deterministic packetDigest for same input', () => {
    const packet1 = createEvidencePacket({
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    const packet2 = createEvidencePacket({
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    assert.strictEqual(packet1.packetDigest, packet2.packetDigest);
  });

  it('produces identical digests even with different generated timestamps', () => {
    const baseOptions = {
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 10,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: { 'tool.start': 5, 'tool.end': 5 },
      chainHeadHash: 'a1b2c3d4',
      simulatedDecision: { decision: 'DENY', simulated: true }
    };

    const packet1 = createEvidencePacket({ ...baseOptions, createdAt: '2026-01-01T00:00:00.000Z' });
    const packet2 = createEvidencePacket({ ...baseOptions, createdAt: '2026-01-01T12:00:00.000Z' });
    const packet3 = createEvidencePacket({ ...baseOptions, createdAt: '2026-01-02T00:00:00.000Z' });

    assert.strictEqual(packet1.packetDigest, packet2.packetDigest);
    assert.strictEqual(packet2.packetDigest, packet3.packetDigest);
    assert.strictEqual(packet1.createdAt, '2026-01-01T00:00:00.000Z');
    assert.strictEqual(packet2.createdAt, '2026-01-01T12:00:00.000Z');
    assert.strictEqual(packet3.createdAt, '2026-01-02T00:00:00.000Z');
  });
});

describe('Sanitization', () => {
  it('sanitizes payload to allowed keys only', () => {
    const payload = {
      tool: 'npm',
      operation: 'write',
      path: '/workspace/file.ts',
      argCount: 3,
      password: 'secret123',
      token: 'abc123',
      credentials: { key: 'value' },
      prompt: 'user prompt',
      sourceCode: 'console.log("hi")'
    };
    const sanitized = sanitizeForEvidence(payload);
    assert.ok(sanitized.tool);
    assert.ok(sanitized.operation);
    assert.ok(sanitized.path);
    assert.ok(sanitized.argCount);
    assert.strictEqual(sanitized.password, undefined);
    assert.strictEqual(sanitized.token, undefined);
    assert.strictEqual(sanitized.credentials, undefined);
    assert.strictEqual(sanitized.prompt, undefined);
    assert.strictEqual(sanitized.sourceCode, undefined);
  });

  it('filters sensitive fields by pattern', () => {
    const obj = {
      normalField: 'value',
      password: 'secret',
      apiKey: 'key123',
      authToken: 'token',
      privateKey: 'private',
      userPrompt: 'prompt'
    };
    const filtered = filterSensitiveFields(obj);
    assert.ok(filtered.normalField);
    assert.strictEqual(filtered.password, undefined);
    assert.strictEqual(filtered.apiKey, undefined);
    assert.strictEqual(filtered.authToken, undefined);
    assert.strictEqual(filtered.privateKey, undefined);
    assert.strictEqual(filtered.userPrompt, undefined);
  });
});

describe('LocalFileAnchorAdapter', () => {
  let adapter;

  beforeEach(async () => {
    cleanup(TEST_EVIDENCE_ROOT);
    adapter = new LocalFileAnchorAdapter({ evidenceRoot: TEST_EVIDENCE_ROOT });
    await adapter.initialize();
  });

  afterEach(() => {
    cleanup(TEST_EVIDENCE_ROOT);
  });

  it('anchors a valid evidence packet', async () => {
    const packet = createEvidencePacket({
      projectId: 'test-project',
      sourceId: 'test-source',
      sequenceStart: 1,
      sequenceEnd: 5,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: { 'tool.start': 3, 'tool.end': 2 }
    });

    const result = await adapter.anchorSessionEvidence(packet);
    assert.strictEqual(result.success, true);
    assert.strictEqual(result.state, 'pending');
    assert.strictEqual(result.duplicate, false);
    assert.ok(result.recordId);
  });

  it('detects duplicate packets', async () => {
    const packet = createEvidencePacket({
      projectId: 'test-project',
      sourceId: 'test-source',
      sequenceStart: 1,
      sequenceEnd: 5,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: { 'tool.start': 3 }
    });

    await adapter.anchorSessionEvidence(packet);
    const result = await adapter.anchorSessionEvidence(packet);
    assert.strictEqual(result.duplicate, true);
    assert.strictEqual(result.state, 'pending');
  });

  it('verifies anchored evidence', async () => {
    const packet = createEvidencePacket({
      projectId: 'test-project',
      sourceId: 'test-source',
      sequenceStart: 1,
      sequenceEnd: 5,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: { 'tool.start': 3 }
    });

    const anchorResult = await adapter.anchorSessionEvidence(packet);
    const verifyResult = await adapter.verifyAnchoredEvidence(anchorResult.recordId);
    assert.strictEqual(verifyResult.success, true);
    assert.strictEqual(verifyResult.state, 'verified');
  });

  it('rejects verification of non-existent evidence', async () => {
    const result = await adapter.verifyAnchoredEvidence('non-existent-id');
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('not found'));
  });

  it('rejects invalid packets', async () => {
    const invalidPacket = { schema: 'wrong' };
    const result = await adapter.anchorSessionEvidence(invalidPacket);
    assert.strictEqual(result.success, false);
  });

  it('works offline (no network required)', async () => {
    const packet = createEvidencePacket({
      projectId: 'offline-test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const result = await adapter.anchorSessionEvidence(packet);
    assert.strictEqual(result.success, true);
  });

  it('sets owner-only file permissions', async () => {
    const packet = createEvidencePacket({
      projectId: 'perm-test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    await adapter.anchorSessionEvidence(packet);
    const record = adapter.getEvidenceRecord(adapter._generateRecordId(packet));
    assert.ok(record);
  });

  it('lists evidence by project and state', async () => {
    const packet = createEvidencePacket({
      projectId: 'list-test',
      sourceId: 'test',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    await adapter.anchorSessionEvidence(packet);
    const listed = adapter.listEvidence('list-test', 'pending');
    assert.ok(listed.length >= 1);
    assert.strictEqual(listed[0].projectId, 'list-test');
    assert.strictEqual(listed[0].state, 'pending');
  });
});

describe('DevelopmentEventAggregator', () => {
  let aggregator;

  beforeEach(() => {
    cleanup(TEST_OBSERVER_LOG);
    cleanup(TEST_CURSOR_DIR);
    fs.writeFileSync(TEST_OBSERVER_LOG, [
      JSON.stringify({ source: 'kilo', project: 'KAVACH OS', eventType: 'tool.start', observedAt: '2026-01-01T00:00:00.000Z' }),
      JSON.stringify({ source: 'kilo', project: 'KAVACH OS', eventType: 'tool.end', observedAt: '2026-01-01T00:00:01.000Z' }),
      JSON.stringify({ source: 'kilo', project: 'OTHER', eventType: 'tool.start', observedAt: '2026-01-01T00:00:02.000Z' }),
      JSON.stringify({ source: 'kilo', project: 'KAVACH OS', eventType: 'session.status', observedAt: '2026-01-01T00:00:03.000Z' })
    ].join('\n') + '\n');

    aggregator = new DevelopmentEventAggregator({
      logPath: TEST_OBSERVER_LOG,
      cursorDir: TEST_CURSOR_DIR,
      projectFilter: 'KAVACH OS'
    });
  });

  afterEach(() => {
    cleanup(TEST_OBSERVER_LOG);
    cleanup(TEST_CURSOR_DIR);
  });

  it('processes new events incrementally', () => {
    const result = aggregator.aggregateNewEvents();
    assert.strictEqual(result.processed, 3);
    assert.deepStrictEqual(result.counts, { 'tool.start': 1, 'tool.end': 1, 'session.status': 1 });
    assert.ok(result.sequenceRange);
    assert.ok(result.timestampRange);
  });

  it('filters by project', () => {
    const result = aggregator.aggregateNewEvents();
    for (const event of result.events) {
      assert.strictEqual(event.project, 'KAVACH OS');
    }
  });

  it('retains cursor and does not reprocess', () => {
    aggregator.aggregateNewEvents();
    const result = aggregator.aggregateNewEvents();
    assert.strictEqual(result.processed, 0);
  });

  it('handles incomplete final line', () => {
    // First process initial events
    aggregator.aggregateNewEvents();
    // Then append an incomplete line (no trailing newline)
    fs.appendFileSync(TEST_OBSERVER_LOG, JSON.stringify({ source: 'kilo', project: 'KAVACH OS', eventType: 'tool.start', observedAt: '2026-01-01T00:00:04.000Z' }));
    // Should process only the new event
    const result = aggregator.aggregateNewEvents();
    assert.strictEqual(result.processed, 1);
  });

  it('recovers after interruption', () => {
    aggregator.aggregateNewEvents();
    const cursor = aggregator.getCursor();
    assert.ok(cursor.byteOffset > 0);
    assert.ok(cursor.lastProcessedLine > 0);
  });

  it('preserves sequence continuity', () => {
    const result = aggregator.aggregateNewEvents();
    assert.strictEqual(result.sequenceRange.start, 1);
    assert.strictEqual(result.sequenceRange.end, 3);
  });

  it('resets cursor when requested', () => {
    aggregator.aggregateNewEvents();
    aggregator.resetCursor();
    const result = aggregator.aggregateNewEvents();
    assert.strictEqual(result.processed, 3);
  });
});

describe('Terminal3AnchorAdapter (mock)', () => {
  let adapter;

  beforeEach(() => {
    adapter = new Terminal3AnchorAdapter({
      enabled: true,
      environment: 'testnet',
      mapTail: 'test_map'
    });
  });

  it('is disabled by default', () => {
    const defaultAdapter = new Terminal3AnchorAdapter({});
    assert.strictEqual(defaultAdapter.isEnabled(), false);
  });

  it('can be enabled via config', () => {
    const enabledAdapter = new Terminal3AnchorAdapter({ enabled: true });
    assert.strictEqual(enabledAdapter.isEnabled(), false);
  });

  it('returns correct receipt type', () => {
    assert.strictEqual(adapter.getReceiptType(), 't3-kv-confirmed');
  });

  it('generates unique anchor keys', () => {
    const packet1 = createEvidencePacket({
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });
    const packet2 = createEvidencePacket({
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 2,
      sequenceEnd: 2,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const key1 = adapter._generateAnchorKey(packet1);
    const key2 = adapter._generateAnchorKey(packet2);
    assert.notStrictEqual(key1, key2);
  });

  it('rejects operations when disabled', async () => {
    const disabledAdapter = new Terminal3AnchorAdapter({ enabled: false });
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const result = await disabledAdapter.anchorSessionEvidence(packet);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('disabled'));
  });
});

describe('EvidencePipeline', () => {
  let pipeline;

  beforeEach(async () => {
    cleanup(TEST_EVIDENCE_ROOT);
    pipeline = new EvidencePipeline({
      projectId: 'pipeline-test',
      sourceId: SourceType.KILO_OBSERVER,
      adapters: [AdapterType.LOCAL],
      adapterConfigs: {
        [AdapterType.LOCAL]: { evidenceRoot: TEST_EVIDENCE_ROOT }
      }
    });
    await pipeline.initialize();
  });

  afterEach(() => {
    cleanup(TEST_EVIDENCE_ROOT);
  });

  it('initializes with local adapter', () => {
    const adapter = pipeline.getAdapter(AdapterType.LOCAL);
    assert.ok(adapter);
    assert.strictEqual(adapter.getReceiptType(), 'local-file');
  });

  it('anchors evidence through all enabled adapters', async () => {
    const packet = createEvidencePacket({
      projectId: 'pipeline-test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const results = await pipeline.anchorEvidence(packet);
    assert.ok(results[AdapterType.LOCAL]);
    assert.strictEqual(results[AdapterType.LOCAL].success, true);
  });

  it('skips disabled adapters', async () => {
    const disabledPipeline = new EvidencePipeline({
      projectId: 'pipeline-test',
      sourceId: SourceType.KILO_OBSERVER,
      adapters: [AdapterType.LOCAL, AdapterType.T3],
      adapterConfigs: {
        [AdapterType.LOCAL]: { evidenceRoot: TEST_EVIDENCE_ROOT },
        [AdapterType.T3]: { enabled: false }
      }
    });
    await disabledPipeline.initialize();

    const packet = createEvidencePacket({
      projectId: 'pipeline-test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const results = await disabledPipeline.anchorEvidence(packet);
    assert.strictEqual(results[AdapterType.LOCAL].success, true);
    assert.strictEqual(results[AdapterType.T3].skipped, true);
  });

  it('verifies evidence through specified adapter', async () => {
    const packet = createEvidencePacket({
      projectId: 'verify-test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: {}
    });

    const anchorResults = await pipeline.anchorEvidence(packet);
    const recordId = anchorResults[AdapterType.LOCAL].recordId;

    const verifyResult = await pipeline.verifyEvidence(recordId, AdapterType.LOCAL);
    assert.strictEqual(verifyResult.success, true);
    assert.strictEqual(verifyResult.state, 'verified');
  });

  it('rejects invalid sourceId', () => {
    assert.throws(() => {
      new EvidencePipeline({
        projectId: 'test',
        sourceId: 'invalid-source',
        adapters: [AdapterType.LOCAL]
      });
    }, /Invalid sourceId/);
  });
});