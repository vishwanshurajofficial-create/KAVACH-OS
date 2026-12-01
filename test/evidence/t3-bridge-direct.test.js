'use strict';

import { T3BridgeMapStore } from '../../src/adapters/t3/t3-bridge-map-store.js';
import { createEvidencePacket } from '../../src/core/evidence/evidence-packet.js';

const testSocketPath = '/tmp/test-bridge-direct.sock';
const store = new T3BridgeMapStore({
  socketPath: testSocketPath,
  mapTail: 'kavach_e2e_test_v1',
  requestTimeout: 5000,
  connectionTimeout: 5000
});

async function test() {
  try {
    console.log('Connecting...');
    const connectResult = await store.connect();
    console.log('Connect result:', connectResult);
    
    console.log('Ensuring map...');
    const ensureResult = await store.ensureMap();
    console.log('EnsureMap result:', ensureResult);
    
    console.log('Testing put...');
    const packet = createEvidencePacket({
      projectId: 'test',
      sourceId: 'kilo-observer',
      sequenceStart: 1,
      sequenceEnd: 1,
      timestampStart: '2026-01-01T00:00:00.000Z',
      timestampEnd: '2026-01-01T00:00:00.000Z',
      eventCounts: { 'tool.start': 1 }
    });
    const value = JSON.stringify(packet);
    
    console.log('Testing put...');
    const putResult = await store.put('test-key', value);
    console.log('Put result:', putResult);
    
    console.log('Testing get...');
    const getResult = await store.get('test-key');
    console.log('Get result:', getResult);
  } catch (err) {
    console.error('Error:', err);
  }
}

test();