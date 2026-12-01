'use strict';

// T3 live-integration closure.
//
// Anchors ONE real evidence packet through the actual EvidencePipeline, using
// the pipeline's own T3EvidenceMapStore (no second SDK client), then reads it
// back and records the reference in a sanitized judge export.
//
//   T3N_API_KEY=... node scripts/t3-anchor-closure.js [--out path]
//
// Testnet only. The key is read from the environment, never printed, and is
// never written to the export.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

import { FlightRecorder } from '../src/core/flight-recorder.js';
import { createEvidencePacket, canonicalize, computePacketDigest } from '../src/core/evidence/evidence-packet.js';
import { EvidencePipeline, AdapterType, SourceType } from '../src/adapters/evidence-pipeline.js';
import { buildJudgeEvidence } from './judge-evidence.js';

const ENVIRONMENT = 'testnet';
const MAP_TAIL = 'kavach_evidence_v1';
const PROJECT_ID = 'kavach-os';
const MILESTONE = { id: 'p1-time-travel-t3-anchor', title: 'T3 evidence anchoring on testnet' };

const health = [];
const state = (s) => { health.push(s); console.log(`[health] ${s}`); };

// A verdict is true only when the run actually earned it, so a partial run
// still produces a truthful export. LOCAL_ADAPTER_INDEPENDENT needs both the
// observed health state and the verification result, not just one of them.
export function buildVerdicts({ health = [], digestMatches = false, canonicalMatches = false, localVerifySuccess = false } = {}) {
  return {
    T3_AUTHENTICATED: health.includes('T3_AUTHENTICATED'),
    T3_EVIDENCE_PIPELINE_LIVE: health.includes('T3_EVIDENCE_PIPELINE_LIVE'),
    T3_READBACK_VERIFIED: health.includes('T3_READBACK_VERIFIED'),
    T3_ACTIVITY_LOG_VERIFIED: health.includes('T3_ACTIVITY_LOG_VERIFIED'),
    LOCAL_ADAPTER_INDEPENDENT: health.includes('LOCAL_ADAPTER_INDEPENDENT') && localVerifySuccess === true,
    JUDGE_EVIDENCE_PACKAGE_READY: digestMatches && canonicalMatches && localVerifySuccess === true,
  };
}

function redact(message) {
  const key = process.env.T3N_API_KEY || '';
  let out = String(message);
  if (!key) return out;
  out = out.split(key).join('[redacted]');
  // The SDK masks keys as e.g. "sk-D...-123"; scrub any 4+ char run from the key.
  for (let i = 0; i + 4 <= key.length; i++) {
    out = out.split(key.slice(i, i + 4)).join('[redacted]');
  }
  return out;
}

// A synthetic session in a throwaway DB. The user's real Flight Recorder is
// never opened, so this cannot pollute their audit history.
async function seedSyntheticSession() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-t3-closure-'));
  const dbPath = path.join(dir, 'events.db');
  const fr = new FlightRecorder(dbPath);
  fr.open();

  const sessionId = 't3-closure-' + crypto.randomBytes(6).toString('hex');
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

  if (!chain.valid) throw new Error('synthetic flight-recorder chain failed to verify');

  return {
    sessionId,
    chainValid: chain.valid,
    headSeq: head.head_seq,
    headHash: head.head_hash,
    sequenceStart: 1,
    sequenceEnd: head.head_seq,
    timestampStart: new Date(now).toISOString(),
    timestampEnd: new Date(now + events.length - 1).toISOString(),
    eventCounts: rows.reduce((acc, r) => {
      acc[r.event_type] = (acc[r.event_type] || 0) + 1;
      return acc;
    }, {}),
  };
}

async function main() {
  const outIndex = process.argv.indexOf('--out');
  const outPath = outIndex !== -1 && process.argv[outIndex + 1]
    ? process.argv[outIndex + 1]
    : path.join(os.homedir(), '.kavach', 'judge-evidence.json');

  if (!process.env.T3N_API_KEY || !process.env.T3N_API_KEY.trim()) {
    console.error('T3N_API_KEY is not set. Run this in a terminal that has it in the environment.');
    process.exitCode = 2;
    return;
  }

  // 1-2. One pipeline, both adapters, T3 store is the pipeline's own instance.
  // The local adapter writes to a throwaway root so a synthetic record never
  // lands in the user's real evidence store; the export says so.
  const evidenceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-t3-local-'));
  const pipeline = new EvidencePipeline({
    projectId: PROJECT_ID,
    sourceId: SourceType.FLIGHT_RECORDER,
    adapters: [AdapterType.LOCAL, AdapterType.T3],
    adapterConfigs: {
      [AdapterType.LOCAL]: { evidenceRoot },
      [AdapterType.T3]: { enabled: true, environment: ENVIRONMENT, mapTail: MAP_TAIL },
    },
  });
  await pipeline.initialize();

  const t3Adapter = pipeline.getAdapter(AdapterType.T3);
  const store = t3Adapter.mapStore;
  console.log(`T3 map store: ${store.constructor.name} (pipeline-owned, no second client)`);

  // 7. Health states before anchoring. health() has already run ensureMap, so
  // MAP_READY is the only success state it can report.
  const before = await t3Adapter.health();
  console.log(`Health: ${before.state} (tenant ${before.tenantDid || 'unknown'})`);
  if (before.state !== 'MAP_READY') {
    console.error(`FAILED: adapter health is ${before.state}: ${before.error}`);
    process.exitCode = 1;
    return;
  }
  state('T3_AUTHENTICATED');

  // 3. One packet from a real synthetic Flight Recorder event chain.
  const synthetic = await seedSyntheticSession();
  console.log(`Synthetic chain: ${synthetic.sequenceEnd} events, verified=${synthetic.chainValid}`);

  const packet = createEvidencePacket({
    projectId: PROJECT_ID,
    sourceId: SourceType.FLIGHT_RECORDER,
    sequenceStart: synthetic.sequenceStart,
    sequenceEnd: synthetic.sequenceEnd,
    timestampStart: synthetic.timestampStart,
    timestampEnd: synthetic.timestampEnd,
    eventCounts: synthetic.eventCounts,
    chainHeadHash: synthetic.headHash,
    metadata: { synthetic: true, session: synthetic.sessionId, milestone: MILESTONE.id },
  });
  console.log(`Packet digest: ${packet.packetDigest}`);

  // Activity log before the write, so the delta is attributable.
  const activityClient = t3Adapter.getActivityClient();
  let logBefore = null;
  try {
    if (!activityClient) throw new Error('the pipeline store exposes no authenticated client');
    logBefore = await activityClient.getActivityLog({ limit: 20 });
  } catch (error) {
    console.log(`Activity log before write: unavailable (${redact(error.message)})`);
  }

  // 4. Anchor through the pipeline.
  const results = await pipeline.anchorEvidence(packet);
  console.log('Anchor results:', JSON.stringify({
    local: { success: results.local?.success, state: results.local?.state },
    t3: { success: results.t3?.success, verified: results.t3?.verified, anchorKey: results.t3?.anchorKey },
  }, null, 2));

  if (!results.local?.success) {
    console.error(`FAILED: local adapter failed: ${results.local?.error}`);
    process.exitCode = 1;
    return;
  }
  if (!results.t3?.success) {
    console.error(`FAILED: T3 anchor failed: ${results.t3?.error}`);
    process.exitCode = 1;
    return;
  }
  state('T3_EVIDENCE_PIPELINE_LIVE');
  if (results.t3.verified) state('WRITE_VERIFIED');

  const anchorKey = results.t3.anchorKey;

  // 5. Independent read-back: digest and canonical content.
  const raw = await store.get(anchorKey);
  if (!raw.success || typeof raw.value !== 'string') {
    console.error(`FAILED: read-back failed: ${raw.error || 'no value'}`);
    process.exitCode = 1;
    return;
  }

  const stored = JSON.parse(raw.value);
  const digestMatches = stored.packetDigest === packet.packetDigest
    && computePacketDigest(stored) === packet.packetDigest;
  const canonicalMatches = canonicalize(stored) === canonicalize(packet);

  console.log(`Read-back digest match   : ${digestMatches}`);
  console.log(`Read-back canonical match: ${canonicalMatches}`);
  if (!digestMatches || !canonicalMatches) {
    console.error('FAILED: read-back content does not match the anchored packet');
    process.exitCode = 1;
    return;
  }
  state('T3_READBACK_VERIFIED');

  const pipelineVerify = await pipeline.verifyEvidence(anchorKey, AdapterType.T3);
  console.log(`Pipeline verify          : found=${pipelineVerify.found} packetValid=${pipelineVerify.packetValid}`);

  // 8. The local adapter must still work on its own.
  const localVerify = await pipeline.verifyEvidence(results.local.recordId, AdapterType.LOCAL);
  console.log(`Local adapter verify     : ${localVerify.success} state=${localVerify.state}`);
  if (!localVerify.success) {
    console.error(`FAILED: local adapter no longer works: ${localVerify.error}`);
    process.exitCode = 1;
    return;
  }
  state('LOCAL_ADAPTER_INDEPENDENT');

  // 9. Activity log semantics: next_seq is a cursor, seq_no is the ledger id.
  let activity = null;
  try {
    if (!activityClient) throw new Error('the pipeline store exposes no authenticated client');
    const logAfter = await activityClient.getActivityLog({ limit: 20 });
    const beforeSeqs = new Set((logBefore?.entries || []).map((e) => e.seq_no));
    const fresh = logAfter.entries.filter((e) => !beforeSeqs.has(e.seq_no));
    const newest = logAfter.entries[0]?.seq_no ?? null;
    const lowest = logAfter.entries.length
      ? Math.min(...logAfter.entries.map((e) => e.seq_no))
      : null;

    activity = {
      // A delta needs both reads: with no "before" page every row looks new.
      deltaAttributable: logBefore !== null,
      entriesBefore: logBefore?.entries.length ?? null,
      entriesAfter: logAfter.entries.length,
      newEntries: logBefore === null ? null : fresh.length,
      newestSeqNo: newest,
      nextSeq: logAfter.next_seq,
      // next_seq is the inclusive upper bound of the NEXT page, not a count and
      // not the newest id. Pages walk downwards, so a live cursor must sit below
      // the lowest seq_no this page returned; null means the window is exhausted.
      cursorConsistent: logAfter.next_seq === null
        || (lowest !== null && logAfter.next_seq < lowest),
      operations: fresh.slice(0, 5).map((e) => ({
        seq_no: e.seq_no,
        contract: e.contract,
        function: e.function,
        outcome: e.outcome,
        timestamp_ms: e.timestamp_ms,
      })),
    };
    console.log('Activity log:', JSON.stringify(activity, null, 2));
  } catch (error) {
    console.log(`Activity log unavailable: ${redact(error.message)}`);
    activity = { available: false, error: redact(error.message) };
  }
  if (activity && activity.deltaAttributable && activity.newEntries > 0 && activity.cursorConsistent) {
    state('T3_ACTIVITY_LOG_VERIFIED');
  }

  // 6. Sanitized export. Digests and references only - never the record body.
  const exportDoc = buildJudgeEvidence({
    projectId: PROJECT_ID,
    milestones: [{ ...MILESTONE, status: 'anchored' }],
    packetDigests: [packet.packetDigest],
    verification: {
      status: 'verified',
      readback: { digestMatches, canonicalMatches, pipelineVerify: pipelineVerify.found === true },
      localAdapter: {
        verified: localVerify.success,
        recordId: results.local.recordId,
        // The local record lived in a throwaway root; the check above proved the
        // adapter works, but the file is gone once this script exits.
        persisted: false,
      },
      activity,
      tests: {},
    },
    t3Receipt: {
      tenantDid: before.tenantDid,
      mapTail: MAP_TAIL,
      anchorKey,
      receiptType: results.t3.receiptType,
      anchoredAt: new Date().toISOString(),
    },
  });

  exportDoc.visibility = {
    private: `T3 private map "${MAP_TAIL}" - the packet body and map contents stay in T3; nothing here can be read back from this export`,
    judgeAccessible: 'this export - project id, milestone, packet digest, tenant DID, map name, anchor key, timestamps, verification booleans',
  };
  exportDoc.health = health;
  exportDoc.verdicts = buildVerdicts({
    health,
    digestMatches,
    canonicalMatches,
    localVerifySuccess: localVerify.success,
  });

  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(outPath, JSON.stringify(exportDoc, null, 2) + '\n', { mode: 0o600 });
  console.log(`\nSanitized export: ${outPath}`);
  console.log(`Health: ${health.join(' -> ')}`);
  console.log(`Verdicts: ${Object.entries(exportDoc.verdicts).map(([k, v]) => `${k}=${v}`).join(' ')}`);

  fs.rmSync(evidenceRoot, { recursive: true, force: true });
}

// Compared as file URLs so a path containing spaces or %-escapes still matches.
// Without this guard, importing buildVerdicts() for a test would run the live
// closure - network calls included.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`FAILED: ${redact(error && error.message ? error.message : error)}`);
    process.exitCode = 1;
  });
}
