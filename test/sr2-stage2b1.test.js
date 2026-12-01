import test from 'node:test';
import assert from 'node:assert/strict';

import { canonical, createChannel, signedRequest, verifyRequest } from '../src/ipc/managed-channel.js';

// Regression for the Stage 2B.1 managed-test flake: Kilo event timestamps are
// objects with toJSON. The MAC was computed over the in-memory object while the
// Core verified the JSON-round-tripped object, so an ordinary event rejected
// its own frame ('integrity check failed') and the session fell back to DENY.
test('canonical form matches the JSON wire form for toJSON values', () => {
  const eventTimestamp = { epochMilliseconds: 1795778684649, toJSON() { return '2026-11-27T11:24:44.649Z'; } };
  assert.equal(
    canonical({ payload: { timestamp: eventTimestamp } }),
    canonical({ payload: { timestamp: '2026-11-27T11:24:44.649Z' } }),
  );
});

test('a signed frame with toJSON, function and undefined members still verifies', () => {
  const channel = createChannel('stage2b1-regression-nonce');
  const params = {
    timestamp: { epochMilliseconds: 1795778684649, toJSON() { return '2026-11-27T11:24:44.649Z'; } },
    callback: () => 'not on the wire',
    absent: undefined,
    list: [undefined, { at: { toJSON() { return 'x'; } } }],
  };
  const frame = signedRequest(channel, 'ingestEvent', params, 1);
  // The Core sees what the client wrote, not the client's live object.
  const onWire = JSON.parse(JSON.stringify(frame));
  assert.deepEqual(verifyRequest(channel, onWire), { ok: true, seq: 1 });
});