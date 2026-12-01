'use strict';

// Pins the map-lifecycle handling that the SDK docs make easy to get wrong:
// getStatus reports lifecycle, not existence, and a private map with no
// readers is write-only even for its creator.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

const { createEvidenceMapStore } = await import('../../src/adapters/t3/evidence-map-store.js');
const { Terminal3AnchorAdapter } = await import('../../src/adapters/t3/terminal3-anchor-adapter.js');

function storeWithFakeClient(status, created = []) {
  const store = createEvidenceMapStore('t3', { mapTail: 'kavach_evidence_v1' });
  store.initialized = true;
  store.tenantDid = 'did:t3n:test';
  store.tenantClient = {
    maps: {
      getStatus: async () => status,
      create: async (input) => { created.push({ op: 'create', ...input }); },
      update: async (tail, patch) => { created.push({ op: 'update', tail, ...patch }); },
    },
  };
  return { store, created };
}

describe('T3 map lifecycle', () => {
  test('an absent map is created, not treated as existing', async () => {
    const { store, created } = storeWithFakeClient('absent');
    const result = await store.ensureMap();
    assert.strictEqual(result.success, true);
    assert.strictEqual(result.created, true);
    assert.ok(created.some((c) => c.op === 'create'), 'map must actually be created');
  });

  test('an absent map is made admin-readable after creation', async () => {
    const { store, created } = storeWithFakeClient('absent');
    await store.ensureMap();
    const update = created.find((c) => c.op === 'update');
    assert.ok(update, 'a private map with no readers must be made admin-readable');
    assert.strictEqual(update.adminReadable, true);
    assert.strictEqual(created[0].visibility, 'private');
  });

  test('an active map is not recreated', async () => {
    const { store, created } = storeWithFakeClient('active');
    const result = await store.ensureMap();
    assert.strictEqual(result.success, true);
    assert.strictEqual(result.created, false);
    assert.strictEqual(created.length, 0, 'an active map must not be recreated');
  });

  test('a deleting map fails instead of racing the sweeper', async () => {
    const { store, created } = storeWithFakeClient('deleting');
    const result = await store.ensureMap();
    assert.strictEqual(result.success, false);
    assert.match(result.error, /delet/i);
    assert.strictEqual(created.length, 0);
  });

  test('health reports FAILED when the key is absent', async () => {
    const store = createEvidenceMapStore('t3', { mapTail: 'kavach_evidence_v1', apiKeyEnvVar: 'KAVACH_T3_ABSENT_KEY' });
    delete process.env.KAVACH_T3_ABSENT_KEY;
    const health = await store.health();
    assert.strictEqual(health.state, 'FAILED');
    assert.match(health.error, /KAVACH_T3_ABSENT_KEY/);
  });

  test('the activity client is read from config.t3n, where the SDK keeps it', () => {
    const store = storeWithFakeClient('active').store;
    const client = { getActivityLog: async () => ({ entries: [], next_seq: null }) };
    store.tenantClient = { config: { t3n: client } };
    const adapter = new Terminal3AnchorAdapter({ enabled: true, mapStore: store });
    assert.strictEqual(adapter.getActivityClient(), client);
  });
});
