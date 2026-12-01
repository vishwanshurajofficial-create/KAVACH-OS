'use strict';

// T3 testnet smoke test.
//
// Run it yourself in a terminal that has T3N_API_KEY in the environment. The key
// is read once, checked, and never printed, logged or written anywhere - it is
// not echoed, not included in any output, error message or receipt.
//
//   T3N_API_KEY=... node scripts/t3-smoke.js
//
// Testnet only. Creates one private map and writes one synthetic record.

import process from 'node:process';
import {
  T3nClient,
  TenantClient,
  setEnvironment,
  loadWasmComponent,
  resolveTrustAnchor,
  eth_get_address,
  metamask_sign,
  createEthAuthInput,
  getNodeUrl,
} from '@terminal3/t3n-sdk';

const ENVIRONMENT = 'testnet';
const MAP_TAIL = 'kavach_evidence_v1';
const HEALTH = ['INITIALIZED', 'AUTHENTICATED', 'MAP_READY', 'WRITE_VERIFIED', 'READBACK_VERIFIED'];

function fail(state, message) {
  console.error(`\nFAILED at ${state}: ${message}`);
  process.exitCode = 1;
}

function report(health) {
  console.log('\nHealth states reached:');
  for (const state of HEALTH) {
    console.log(`  ${health.includes(state) ? '[x]' : '[ ]'} ${state}`);
  }
}

async function main() {
  const apiKey = process.env.T3N_API_KEY;

  // Presence only. Never print, never log, never write.
  if (!apiKey || !apiKey.trim()) {
    console.error('T3N_API_KEY is not set. Run this in a terminal that has it in the environment.');
    process.exitCode = 2;
    return;
  }

  const health = [];

  // Refuse anything but testnet. Production must never be reachable from here.
  setEnvironment(ENVIRONMENT);
  health.push('INITIALIZED');
  console.log(`Environment : ${ENVIRONMENT}`);
  console.log(`Node        : ${getNodeUrl()}`);
  console.log(`Map tail    : ${MAP_TAIL}`);
  console.log('API key     : [present, not printed]');

  const address = eth_get_address(apiKey);
  console.log(`ETH address : ${address} (derived locally from the key)`);

  const wasmComponent = await loadWasmComponent();
  const trustAnchor = await resolveTrustAnchor(ENVIRONMENT);
  console.log(`Trust anchor: resolved (${Array.isArray(trustAnchor.expected_peer_ids)
    ? trustAnchor.expected_peer_ids.length
    : 0} peer ids)`);

  const t3n = new T3nClient({
    trustAnchor,
    wasmComponent,
    handlers: { EthSign: metamask_sign(address, undefined, apiKey) },
  });

  await t3n.handshake();
  const did = await t3n.authenticate(createEthAuthInput(address));
  const tenantDid = did.value;
  health.push('AUTHENTICATED');
  console.log(`Authenticated DID: ${tenantDid}`);

  const tenant = new TenantClient({
    t3n,
    baseUrl: getNodeUrl(),
    tenantDid,
    environment: ENVIRONMENT,
  });

  const me = await tenant.tenant.me();
  console.log('Tenant identity from the SDK:');
  console.log(JSON.stringify(me, null, 2));

  // Ensure the private map exists. Absent is a success answer, not an error.
  const status = await tenant.maps.getStatus(MAP_TAIL);
  if (status === 'deleting') {
    fail('MAP_READY', 'map is still draining from a previous delete');
    report(health);
    return;
  }
  if (status !== 'active') {
    await tenant.maps.create({
      tail: MAP_TAIL,
      visibility: 'private',
      writers: { only: [] },
      readers: { only: [] },
    });
    // Without this the private map is write-only, including for its creator.
    await tenant.maps.update(MAP_TAIL, { adminReadable: true });
    console.log('Map         : created (private, admin-readable)');
  } else {
    console.log('Map         : already active');
  }
  health.push('MAP_READY');

  // One synthetic record. No real project data, no prompts, no source.
  const key = `smoke_${Date.now()}`;
  const value = JSON.stringify({
    kind: 'kavach.t3.smoke.v1',
    synthetic: true,
    environment: ENVIRONMENT,
    mapTail: MAP_TAIL,
    writtenAt: new Date().toISOString(),
  });

  // Activity log before the write, so the delta is attributable.
  let before = null;
  try {
    before = await t3n.getActivityLog({ limit: 20 });
    console.log(`Activity log: ${before.entries.length} entries before write (next_seq=${before.next_seq})`);
  } catch (error) {
    console.log(`Activity log: unavailable before write (${error.message})`);
  }

  await tenant.maps.entrySet(MAP_TAIL, key, value);
  health.push('WRITE_VERIFIED');
  console.log(`Wrote key   : ${key}`);

  const readBack = await tenant.maps.entryGet(MAP_TAIL, key);
  const canonicalInput = JSON.stringify(JSON.parse(value));
  if (readBack !== value || JSON.stringify(JSON.parse(readBack)) !== canonicalInput) {
    fail('READBACK_VERIFIED', 'read-back did not match the written value exactly');
    report(health);
    return;
  }
  health.push('READBACK_VERIFIED');
  console.log('Read back   : exact match');
  console.log(`Receipt     : ${tenantDid} / ${MAP_TAIL} / ${key} @ ${new Date().toISOString()}`);

  let after = null;
  try {
    after = await t3n.getActivityLog({ limit: 20 });
    console.log(`Activity log: ${after.entries.length} entries after write (next_seq=${after.next_seq})`);
    if (before && after) {
      const seen = new Set(before.entries.map((e) => e.seq_no));
      const fresh = after.entries.filter((e) => !seen.has(e.seq_no));
      console.log(`New entries : ${fresh.length}`);
      for (const entry of fresh.slice(0, 5)) {
        console.log(`  seq_no=${entry.seq_no} contract=${entry.contract} function=${entry.function} outcome=${entry.outcome}`);
      }
      if (fresh.length === 0) {
        console.log('  (the write did not produce an activity entry visible in this window)');
      }
    }
  } catch (error) {
    console.log(`Activity log: unavailable after write (${error.message})`);
  }

  report(health);
}

main().catch((error) => {
  // A caught SDK error can echo key fragments (it prints a masked form like
  // "sk-D...-123"). Redact every run of 4+ characters taken from the key, and
  // drop the message entirely if it still contains one.
  const key = process.env.T3N_API_KEY || '';
  let message = String(error && error.message ? error.message : error);
  if (key) {
    message = message.split(key).join('[redacted]');
    for (let len = Math.min(key.length, 4); len < key.length; len++) {
      for (let i = 0; i + len <= key.length; i++) {
        const frag = key.slice(i, i + len);
        if (frag.length >= 4) message = message.split(frag).join('[redacted]');
      }
    }
  }
  const stillLeaks = key && message.includes(key.slice(0, 4));
  console.error(stillLeaks ? 'FAILED: error detail suppressed (would have exposed key material).' : `FAILED: ${message}`);
  process.exitCode = 1;
});
