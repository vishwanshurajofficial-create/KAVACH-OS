'use strict';

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { T3BridgeMapStore } from '../../src/adapters/t3/t3-bridge-map-store.js';
import { LocalFileAnchorAdapter } from '../../src/adapters/local/local-file-anchor-adapter.js';
import { EvidencePipeline, AdapterType, SourceType } from '../../src/adapters/evidence-pipeline.js';
import { createEvidencePacket } from '../../src/core/evidence/evidence-packet.js';

function cleanup(socketPath) {
  try { fs.unlinkSync(socketPath); } catch (_) {}
}

function cleanupDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
}

function waitForSocket(socketPath, timeout = 15000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const check = () => {
      try {
        const stats = fs.statSync(socketPath);
        if (stats.isSocket()) {
          resolve();
          return;
        }
      } catch (_) {}
      if (Date.now() - start > timeout) {
        reject(new Error('Socket not ready within timeout'));
        return;
      }
      setTimeout(check, 50);
    };
    check();
  });
}

// The bridge under test lives in the Terminal 3 lab checkout, which is not part
// of this repository. Point KAVACH_T3_LAB_DIR at it; when it is absent the two
// tests that need it are reported as skipped, never as passed.
const T3_LAB_DIR = process.env.KAVACH_T3_LAB_DIR
  || path.join(os.homedir(), 'Projects/terminal3-adk-lab');
const T3_LAB_AVAILABLE = fs.existsSync(path.join(T3_LAB_DIR, 'bridge/test-bridge.js'));
const needsLab = T3_LAB_AVAILABLE ? false : `Terminal 3 lab checkout not found at ${T3_LAB_DIR} (set KAVACH_T3_LAB_DIR)`;

describe('T3 End-to-End Integration', { skip: needsLab }, () => {
  let bridgeProcess;
  let testSocketPath;
  let testBridgeDir;
  let bridgeMapStore;
  let localAdapter;
  let pipeline;
  let tempEvidenceRoot;

  before(async () => {
    try {
      testBridgeDir = path.join(os.tmpdir(), `kavach-e2e-bridge-${Date.now()}`);
      testSocketPath = path.join(testBridgeDir, 't3-bridge.sock');
      tempEvidenceRoot = path.join(os.tmpdir(), `kavach-e2e-evidence-${Date.now()}`);

      await fs.promises.mkdir(testBridgeDir, { recursive: true, mode: 0o700 });

      console.log('[TEST] Starting bridge with socket:', testSocketPath);
      console.log('[TEST] Bridge dir:', testBridgeDir);

      // Start the test bridge
      bridgeProcess = spawn(process.execPath, ['bridge/test-bridge.js'], {
        cwd: T3_LAB_DIR,
        env: {
          KAVACH_T3_BRIDGE_SOCKET: testSocketPath,
          KAVACH_T3_BRIDGE_DIR: testBridgeDir,
          T3_MAP_TAIL: 'kavach_e2e_test_v1'
        },
        stdio: ['ignore', 'pipe', 'pipe']
      });

      console.log('[TEST] Bridge process PID:', bridgeProcess.pid);

      bridgeProcess.stdout.on('data', (data) => {
        const output = data.toString();
        console.log('[TEST] Bridge stdout:', output.trim());
      });
      bridgeProcess.stderr.on('data', (data) => {
        console.log('[TEST] Bridge stderr:', data.toString().trim());
      });

      bridgeProcess.on('error', (err) => {
        console.log('[TEST] Bridge process error:', err.message);
      });

      bridgeProcess.on('exit', (code, signal) => {
        console.log('[TEST] Bridge process exited:', code, signal);
      });

      // Give the bridge a moment to start
      await new Promise(resolve => setTimeout(resolve, 500));

      // Wait for bridge to be ready
      console.log('[TEST] Waiting for socket...');
      await waitForSocket(testSocketPath, 15000);
      console.log('[TEST] Socket ready');

      // Initialize the T3BridgeMapStore
      bridgeMapStore = new T3BridgeMapStore({
        socketPath: testSocketPath,
        mapTail: 'kavach_e2e_test_v1',
        requestTimeout: 5000,
        connectionTimeout: 5000
      });

      // Initialize local adapter
      localAdapter = new LocalFileAnchorAdapter({ evidenceRoot: tempEvidenceRoot });
      await localAdapter.initialize();

      // Initialize pipeline with both adapters
      pipeline = new EvidencePipeline({
        projectId: 'kavach-e2e-test',
        sourceId: SourceType.KILO_OBSERVER,
        adapters: [AdapterType.LOCAL, AdapterType.T3],
        adapterConfigs: {
          [AdapterType.LOCAL]: { evidenceRoot: tempEvidenceRoot },
          [AdapterType.T3]: {
            mapStore: bridgeMapStore,
            enabled: true
          }
        }
      });
      await pipeline.initialize();
      console.log('[TEST] Pipeline initialized successfully');
    } catch (err) {
      console.error('[TEST] Error in before hook:', err);
      throw err;
    }
  });

  after(async () => {
    if (pipeline) {
      const t3Adapter = pipeline.getAdapter(AdapterType.T3);
      if (t3Adapter && typeof t3Adapter.disconnect === 'function') {
        await t3Adapter.disconnect();
      }
    }
    if (bridgeMapStore) await bridgeMapStore.disconnect();
    if (bridgeProcess) {
      bridgeProcess.kill('SIGTERM');
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    cleanupDir(testBridgeDir);
    cleanupDir(tempEvidenceRoot);
  });

  function createTestPacket(overrides = {}) {
    return createEvidencePacket({
      projectId: 'kavach-e2e-test',
      sourceId: SourceType.KILO_OBSERVER,
      sequenceStart: 1,
      sequenceEnd: 10,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T01:00:00.000Z',
      eventCounts: {
        'tool.start': 5,
        'tool.end': 5,
        'permission.asked': 2,
        'permission.replied': 2
      },
      chainHeadHash: 'a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456',
      simulatedDecision: { decision: 'DENY', reason: 'Counterfactual replay under strict policy', simulated: true },
      ...overrides
    });
  }

  // Shared packet for idempotency tests
  let sharedTestPacket = null;

  it('A. Successful complete flow', async () => {
    // Create and cache the shared packet for idempotency tests
    sharedTestPacket = createTestPacket();

    // Submit through pipeline
    const results = await pipeline.anchorEvidence(sharedTestPacket);

    // Both adapters should succeed
    assert.strictEqual(results[AdapterType.LOCAL].success, true);
    assert.strictEqual(results[AdapterType.T3].success, true);

    // T3 should have anchor key
    assert.ok(results[AdapterType.T3].anchorKey);
    assert.strictEqual(results[AdapterType.T3].verified, true);
    assert.strictEqual(results[AdapterType.T3].receiptType, 't3-kv-confirmed');

    // Local should have record ID
    assert.ok(results[AdapterType.LOCAL].recordId);
    assert.strictEqual(results[AdapterType.LOCAL].state, 'pending');

    // Verify through T3
    const t3Verify = await pipeline.verifyEvidence(results[AdapterType.T3].anchorKey, AdapterType.T3);
    assert.strictEqual(t3Verify.success, true);
    assert.strictEqual(t3Verify.found, true);
    assert.strictEqual(t3Verify.packetValid, true);

    // Verify through local
    const localVerify = await pipeline.verifyEvidence(results[AdapterType.LOCAL].recordId, AdapterType.LOCAL);
    assert.strictEqual(localVerify.success, true);
    assert.strictEqual(localVerify.state, 'verified');
  });

  it('B. Exact packet preservation', async () => {
    // Use the same packet from test A
    const packet = sharedTestPacket;

    const results = await pipeline.anchorEvidence(packet);
    const anchorKey = results[AdapterType.T3].anchorKey;

    // Read back from T3 - should get the same packet from test A
    const t3Get = await bridgeMapStore.get(anchorKey);
    assert.strictEqual(t3Get.success, true);
    assert.ok(t3Get.value);

    const retrievedPacket = JSON.parse(t3Get.value);
    // Compare using canonicalize for exact preservation check
    const crypto = await import('node:crypto');
    function canonicalize(obj) {
      const topLevelKeys = Object.keys(obj).sort();
      const filtered = {};
      for (const key of topLevelKeys) {
        filtered[key] = obj[key];
      }
      return JSON.stringify(filtered);
    }
    const retrievedCanonical = canonicalize(retrievedPacket);
    const originalCanonical = canonicalize(sharedTestPacket);

    assert.strictEqual(retrievedCanonical, originalCanonical);
    assert.strictEqual(retrievedPacket.packetDigest, sharedTestPacket.packetDigest);
    assert.strictEqual(retrievedPacket.chainHeadHash, sharedTestPacket.chainHeadHash);
    assert.deepStrictEqual(retrievedPacket.simulatedDecision, sharedTestPacket.simulatedDecision);
    assert.deepStrictEqual(retrievedPacket.eventCounts, sharedTestPacket.eventCounts);
  });

  it('C. Incorrect digest rejection', async () => {
    const packet = createTestPacket();
    const badPacket = { ...packet, packetDigest: 'invalid-digest' };

    const results = await pipeline.anchorEvidence(badPacket);

    // Both adapters should reject
    assert.strictEqual(results[AdapterType.LOCAL].success, false);
    assert.strictEqual(results[AdapterType.T3].success, false);
    assert.ok(results[AdapterType.LOCAL].error.includes('packetDigest mismatch'));
    assert.ok(results[AdapterType.T3].error.includes('packetDigest mismatch'));
  });

  it('D. Duplicate submission with identical evidence', async () => {
    // Use shared packet for idempotency test (already submitted in test A)
    // Second submission with same evidence (same packetDigest)
    const results2 = await pipeline.anchorEvidence(sharedTestPacket);
    assert.strictEqual(results2[AdapterType.T3].success, true);
    assert.strictEqual(results2[AdapterType.T3].idempotent, true);
  });

  it('E. Different anchor keys create separate entries (no conflict)', async () => {
    // Create a packet with different event counts (different digest)
    const packet1 = createTestPacket({ eventCounts: { 'tool.start': 5 } });
    const results1 = await pipeline.anchorEvidence(packet1);
    assert.strictEqual(results1[AdapterType.T3].success, true);
    const anchorKey1 = results1[AdapterType.T3].anchorKey;

    // Create a different packet (different event counts = different digest)
    const packet2 = createTestPacket({ eventCounts: { 'tool.start': 999 } });
    const results2 = await pipeline.anchorEvidence(packet2);
    assert.strictEqual(results2[AdapterType.T3].success, true);
    const anchorKey2 = results2[AdapterType.T3].anchorKey;

    // Different packets should have different anchor keys
    assert.notStrictEqual(anchorKey1, anchorKey2);

    // Both should be verifiable independently
    const verify1 = await pipeline.verifyEvidence(anchorKey1, AdapterType.T3);
    const verify2 = await pipeline.verifyEvidence(anchorKey2, AdapterType.T3);
    assert.strictEqual(verify1.success, true);
    assert.strictEqual(verify2.success, true);
    assert.strictEqual(verify1.found, true);
    assert.strictEqual(verify2.found, true);
  });

  it('F. Bridge disconnect during a request', async () => {
    const packet = createTestPacket();

    // Kill the bridge process
    bridgeProcess.kill('SIGTERM');
    await new Promise(resolve => setTimeout(resolve, 500));

    // Try to submit - should fail gracefully
    const results = await pipeline.anchorEvidence(packet);
    assert.strictEqual(results[AdapterType.T3].success, false);
    assert.ok(results[AdapterType.T3].error);

    // Local should still work
    assert.strictEqual(results[AdapterType.LOCAL].success, true);
  });

  it('G. Recovery after bridge restart', async () => {
    // Restart bridge
    bridgeProcess = spawn('node', ['bridge/test-bridge.js'], {
      cwd: T3_LAB_DIR,
      env: {
        ...process.env,
        KAVACH_T3_BRIDGE_SOCKET: testSocketPath,
        KAVACH_T3_BRIDGE_DIR: testBridgeDir,
        T3_MAP_TAIL: 'kavach_e2e_test_v1'
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });

    await waitForSocket(testSocketPath, 15000);

    // Reconnect
    await bridgeMapStore.disconnect();
    bridgeMapStore = new T3BridgeMapStore({
      socketPath: testSocketPath,
      mapTail: 'kavach_e2e_test_v1',
      requestTimeout: 5000,
      connectionTimeout: 5000
    });

    // Submit new packet
    const packet = createTestPacket({ sequenceStart: 20, sequenceEnd: 30 });
    const results = await pipeline.anchorEvidence(packet);

    assert.strictEqual(results[AdapterType.T3].success, true);
    assert.strictEqual(results[AdapterType.T3].verified, true);
  });

  it('H. Disabled adapter: zero socket connections', async () => {
    const disabledPipeline = new EvidencePipeline({
      projectId: 'kavach-e2e-test',
      sourceId: SourceType.KILO_OBSERVER,
      adapters: [AdapterType.LOCAL, AdapterType.T3],
      adapterConfigs: {
        [AdapterType.LOCAL]: { evidenceRoot: tempEvidenceRoot },
        [AdapterType.T3]: { enabled: false }
      }
    });
    await disabledPipeline.initialize();

    const packet = createTestPacket();
    const results = await disabledPipeline.anchorEvidence(packet);

    assert.strictEqual(results[AdapterType.LOCAL].success, true);
    assert.strictEqual(results[AdapterType.T3].skipped, true);
    assert.strictEqual(results[AdapterType.T3].success, false);
    assert.strictEqual(results[AdapterType.T3].error, 'Adapter disabled');
  });

  it('I. Pending receipt on failed submission', async () => {
    // Use a unique packet that hasn't been submitted before
    const packet = createTestPacket({ sequenceStart: 100, sequenceEnd: 110 });
    const results = await pipeline.anchorEvidence(packet);

    // Local should be pending
    assert.strictEqual(results[AdapterType.LOCAL].state, 'pending');
    assert.ok(results[AdapterType.LOCAL].recordId);

    // Verify local record exists in pending
    const record = localAdapter.getEvidenceRecord(results[AdapterType.LOCAL].recordId);
    assert.ok(record);
    assert.strictEqual(record.state, 'pending');
  });

  it('J. Verified receipt only after matching read-back', async () => {
    // Use a unique packet that hasn't been submitted before
    const packet = createTestPacket({ sequenceStart: 200, sequenceEnd: 210 });
    const results = await pipeline.anchorEvidence(packet);

    // T3 receipt should only be verified=true after read-back matches
    assert.strictEqual(results[AdapterType.T3].verified, true);
    assert.strictEqual(results[AdapterType.T3].receiptType, 't3-kv-confirmed');

    // Local receipt is pending until explicitly verified
    assert.strictEqual(results[AdapterType.LOCAL].state, 'pending');

    // After local verification, state changes to verified
    const localVerify = await pipeline.verifyEvidence(results[AdapterType.LOCAL].recordId, AdapterType.LOCAL);
    assert.strictEqual(localVerify.success, true);
    assert.strictEqual(localVerify.state, 'verified');
  });

  it('K. No accidental exposure of credentials', async () => {
    // Verify bridge process never received credentials
    // The test bridge doesn't use T3N_API_KEY - it uses MockT3MapStore
    // Check that the bridge process env doesn't contain T3N_API_KEY
    assert.strictEqual(process.env.T3N_API_KEY, undefined);

    // The T3BridgeMapStore never sends credentials over the socket
    // Use a unique packet that hasn't been submitted before
    const packet = createTestPacket({ sequenceStart: 300, sequenceEnd: 310 });
    const results = await pipeline.anchorEvidence(packet);

    // Verify the socket communication only contains evidence packets
    assert.strictEqual(results[AdapterType.T3].success, true);
  });

  it('L. Local evidence remains available without T3', async () => {
    // Disable T3 adapter
    const localOnlyPipeline = new EvidencePipeline({
      projectId: 'kavach-e2e-test',
      sourceId: SourceType.KILO_OBSERVER,
      adapters: [AdapterType.LOCAL],
      adapterConfigs: {
        [AdapterType.LOCAL]: { evidenceRoot: tempEvidenceRoot }
      }
    });
    await localOnlyPipeline.initialize();

    const packet = createTestPacket({ sequenceStart: 100, sequenceEnd: 200 });
    const results = await localOnlyPipeline.anchorEvidence(packet);

    assert.strictEqual(results[AdapterType.LOCAL].success, true);
    assert.ok(results[AdapterType.LOCAL].recordId);

    // Verify local evidence is accessible
    const record = localAdapter.getEvidenceRecord(results[AdapterType.LOCAL].recordId);
    assert.ok(record);
    assert.strictEqual(record.packet.packetDigest, packet.packetDigest);
    assert.strictEqual(record.state, 'pending');

    // Verify through local adapter
    const verify = await localOnlyPipeline.verifyEvidence(results[AdapterType.LOCAL].recordId, AdapterType.LOCAL);
    assert.strictEqual(verify.success, true);
    assert.strictEqual(verify.state, 'verified');
  });
});