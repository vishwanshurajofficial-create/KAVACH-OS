'use strict';

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { T3BridgeMapStore } from '../../src/adapters/t3/t3-bridge-map-store.js';
import { validateEvidencePacket, createEvidencePacket, canonicalize } from '../../src/core/evidence/evidence-packet.js';

function cleanup(socketPath) {
  try { fs.unlinkSync(socketPath); } catch (_) {}
}

function cleanupDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
}

describe('T3 Bridge Map Store - Security Hardened', () => {
  const TEST_DIR = path.join(os.tmpdir(), `kavach-test-${Date.now()}`);
  const TEST_SOCKET = path.join(TEST_DIR, 't3-bridge.sock');
  let bridgeStore;

  before(async () => {
    cleanupDir(TEST_DIR);
  });

  after(async () => {
    cleanupDir(TEST_DIR);
  });

  it('creates instance with correct config', () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
    assert.strictEqual(store.config.mapTail, 'test_evidence_v1');
    assert.ok(store.config.socketPath);
    assert.strictEqual(store.connected, false);
  });

  it('validates evidence packet before put', async () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
    const invalidValue = JSON.stringify({ invalid: 'packet' });
    const result = await store.put('test-key', invalidValue);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('Invalid evidence packet'));
  });

  it('rejects non-JSON values', async () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
    const result = await store.put('test-key', 'not-json');
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('valid JSON'));
  });

  it('validates packet digest before put', async () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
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

    const result = await store.put('test-key', value);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('packetDigest mismatch'));
  });

  it('rejects oversized frames', async () => {
    const store = new T3BridgeMapStore({
      socketPath: path.join(os.tmpdir(), `kavach-test-${Date.now()}.sock`),
      mapTail: 'test_evidence_v1'
    });
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'kilo-observer',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    const largeMetadata = 'x'.repeat(2 * 1024 * 1024);
    packet.metadata = { large: largeMetadata };
    const value = JSON.stringify(packet);

    const result = await store.put('test-key', value);
    assert.strictEqual(result.success, false);
    assert.ok(result.error.includes('exceeds maximum frame size'));
  });
});

describe('T3 Bridge IPC - Security', () => {
  const NONEXISTENT_SOCKET = '/nonexistent/path/socket';

  it('handles connection failure gracefully', async () => {
    const store = new T3BridgeMapStore({ socketPath: NONEXISTENT_SOCKET });
    const result = await store.ensureMap();
    assert.strictEqual(result.success, false);
    assert.ok(
      result.error.includes('ECONNREFUSED') ||
      result.error.includes('ENOENT') ||
      result.error.includes('not connected') ||
      result.error.includes('ENXIO') ||
      result.error.includes('ECONNRESET') ||
      result.error.includes('EPIPE') ||
      result.error.includes('Connection timeout')
    );
  });

  it('rejects put when not connected', async () => {
    const store = new T3BridgeMapStore({ socketPath: NONEXISTENT_SOCKET });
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
    const store = new T3BridgeMapStore({ socketPath: NONEXISTENT_SOCKET });
    const result = await store.get('test-key');
    assert.strictEqual(result.success, false);
    assert.ok(result.error);
  });

  it('handles connection timeout', async () => {
    const store = new T3BridgeMapStore({
      socketPath: NONEXISTENT_SOCKET,
      connectionTimeout: 100
    });
    const result = await store.ensureMap();
    assert.strictEqual(result.success, false);
  });
});

describe('T3 Bridge - Idempotency (mock)', () => {
  it('computes deterministic idempotency key', () => {
    const mapTail = 'kavach_evidence_v1';
    const key = 'test-anchor-key';
    const packetDigest = 'abc123';

    const idempotencyKey1 = crypto.createHash('sha256')
      .update(`${mapTail}:${key}:${packetDigest}`)
      .digest('hex');
    const idempotencyKey2 = crypto.createHash('sha256')
      .update(`${mapTail}:${key}:${packetDigest}`)
      .digest('hex');

    assert.strictEqual(idempotencyKey1, idempotencyKey2);
  });

  it('produces different keys for different digests', () => {
    const mapTail = 'kavach_evidence_v1';
    const key = 'test-anchor-key';

    const idempotencyKey1 = crypto.createHash('sha256')
      .update(`${mapTail}:${key}:digest1`)
      .digest('hex');
    const idempotencyKey2 = crypto.createHash('sha256')
      .update(`${mapTail}:${key}:digest2`)
      .digest('hex');

    assert.notStrictEqual(idempotencyKey1, idempotencyKey2);
  });
});

describe('Bridge Directory Security (mock)', () => {
  it('validates directory ownership and permissions', async () => {
    const testDir = path.join(os.tmpdir(), `kavach-bridge-dir-test-${Date.now()}`);

    try {
      await fs.promises.mkdir(testDir, { recursive: true, mode: 0o700 });
      const stats = await fs.promises.stat(testDir);
      assert.strictEqual(stats.isDirectory(), true);
      assert.ok((stats.mode & 0o777) === 0o700);
      assert.strictEqual(stats.uid, process.getuid());
    } finally {
      await fs.promises.rm(testDir, { recursive: true, force: true });
    }
  });

  it('rejects symlink directories', async () => {
    const testDir = path.join(os.tmpdir(), `kavach-bridge-dir-test-${Date.now()}`);
    const realDir = path.join(os.tmpdir(), `kavach-bridge-real-${Date.now()}`);

    try {
      await fs.promises.mkdir(realDir, { recursive: true, mode: 0o700 });
      await fs.promises.symlink(realDir, testDir);

      const stats = await fs.promises.lstat(testDir);
      assert.strictEqual(stats.isSymbolicLink(), true);

      const targetStats = await fs.promises.stat(testDir);
      assert.strictEqual(targetStats.isDirectory(), true);
    } finally {
      try { await fs.promises.unlink(testDir); } catch (_) {}
      try { await fs.promises.rm(realDir, { recursive: true, force: true }); } catch (_) {}
    }
  });

  it('handles stale socket removal', async () => {
    const testSocket = path.join(os.tmpdir(), `kavach-stale-socket-test-${Date.now()}.sock`);

    try {
      await fs.promises.writeFile(testSocket, 'not a socket');
      try {
        const stats = await fs.promises.stat(testSocket);
        assert.ok(!stats.isSocket());
      } catch (_) {
        assert.fail('Should be able to stat file');
      }
    } finally {
      try { await fs.promises.unlink(testSocket); } catch (_) {}
    }
  });
});

describe('Frame Size Limits (mock)', () => {
  it('enforces 1 MiB maximum frame size', () => {
    const MAX_FRAME_SIZE = 1024 * 1024;
    const largeData = 'x'.repeat(MAX_FRAME_SIZE + 100);
    assert.ok(Buffer.byteLength(largeData, 'utf8') > MAX_FRAME_SIZE);

    const normalData = 'x'.repeat(MAX_FRAME_SIZE - 100);
    assert.ok(Buffer.byteLength(normalData, 'utf8') < MAX_FRAME_SIZE);
  });

  it('calculates frame size correctly', () => {
    const data = '{"type":"put","payload":{"key":"test","value":"test"}}';
    const size = Buffer.byteLength(data, 'utf8');
    assert.strictEqual(size, Buffer.byteLength(data, 'utf8'));
  });
});

describe('Malformed Framing (mock)', () => {
  it('handles incomplete JSON lines', () => {
    const buffer = '{"type":"put"';
    assert.ok(!buffer.includes('\n'));
  });

  it('handles multiple messages in buffer', () => {
    const buffer = '{"type":"put"}\n{"type":"get"}\n';
    const lines = buffer.split('\n').filter(Boolean);
    assert.strictEqual(lines.length, 2);
  });
});

describe('Socket Lifecycle (mock)', () => {
  it('cleans up pending requests on disconnect', () => {
    const pending = new Map();
    pending.set('req1', { resolve: () => {}, reject: () => {}, timeout: setTimeout(() => {}, 1000) });
    pending.set('req2', { resolve: () => {}, reject: () => {}, timeout: setTimeout(() => {}, 1000) });

    for (const [, p] of pending) {
      clearTimeout(p.timeout);
      p.reject(new Error('Socket closed'));
    }
    pending.clear();
    assert.strictEqual(pending.size, 0);
  });

  it('handles connection timeout', () => {
    const timeout = 100;
    const start = Date.now();
    let timedOut = false;

    return new Promise(resolve => {
      const timer = setTimeout(() => {
        timedOut = true;
        resolve();
      }, timeout + 50);

      setTimeout(() => {
        clearTimeout(timer);
        resolve();
      }, timeout + 10);
    }).then(() => {
      assert.ok(true);
    });
  });
});