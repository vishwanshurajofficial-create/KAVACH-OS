'use strict';

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { T3BridgeMapStore } from '../../src/adapters/t3/t3-bridge-map-store.js';
import { validateEvidencePacket, createEvidencePacket, canonicalize } from '../../src/core/evidence/evidence-packet.js';

function cleanup(socketPath) {
  try { fs.unlinkSync(socketPath); } catch (_) {}
}

describe('T3 Bridge Map Store (mock)', () => {
  let bridgeStore;
  const TEST_SOCKET = path.join(os.tmpdir(), `kavach-t3-bridge-test-${Date.now()}.sock`);

  before(async () => {
    bridgeStore = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-t3-bridge-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
  });

  after(async () => {
    await bridgeStore.disconnect();
  });

  it('creates instance with correct config', () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-t3-bridge-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
    assert.strictEqual(store.config.mapTail, 'test_evidence_v1');
    assert.ok(store.config.socketPath);
    assert.strictEqual(store.connected, false);
  });

  it('validates evidence packet before put', async () => {
    const invalidValue = JSON.stringify({ invalid: 'packet' });
    const result = await bridgeStore.put('test-key', invalidValue);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('Invalid evidence packet'));
  });

  it('rejects non-JSON values', async () => {
    const result = await bridgeStore.put('test-key', 'not-json');
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('valid JSON'));
  });

  it('validates packet digest before put', async () => {
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'kilo-observer',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    packet.packetDigest = 'invalid-digest';
    const value = JSON.stringify(packet);

    const result = await bridgeStore.put('test-key', value);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('packetDigest mismatch'));
  });
});

describe('T3 Bridge IPC (mock)', () => {
  it('handles connection failure gracefully', async () => {
    const store = new T3BridgeMapStore({ socketPath: '/nonexistent/path/socket' });
    const result = await store.ensureMap();
    assert.strictEqual(result.success, false);
    assert.ok(
      result.error.includes('ECONNREFUSED') ||
      result.error.includes('ENOENT') ||
      result.error.includes('not connected') ||
      result.error.includes('ENXIO') ||
      result.error.includes('ECONNRESET') ||
      result.error.includes('EPIPE')
    );
  });

  it('rejects put when not connected', async () => {
    const store = new T3BridgeMapStore({ socketPath: '/nonexistent/path/socket' });
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'kilo-observer',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    const result = await store.put('test-key', JSON.stringify(packet));
    assert.strictEqual(result.success, false);
    assert.ok(result.error);
  });

  it('rejects get when not connected', async () => {
    const store = new T3BridgeMapStore({ socketPath: '/nonexistent/path/socket' });
    const result = await store.get('test-key');
    assert.strictEqual(result.success, false);
    assert.ok(result.error);
  });
});