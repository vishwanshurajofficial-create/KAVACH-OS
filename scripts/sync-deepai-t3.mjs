#!/usr/bin/env node
'use strict';

// DeepAI Code workspace observer -> Flight Recorder -> T3 anchor.
//
// Records what happened in this workspace during a DeepAI Code session as a
// deterministic, SHA-256 hash-chained `workspace_mutation` session in the local
// Flight Recorder, then anchors ONE aggregate EvidencePacket to the T3 testnet
// map `deepai_observer_v1` and appends a receipt.
//
//   T3N_API_KEY=... node scripts/sync-deepai-t3.mjs
//   node scripts/sync-deepai-t3.mjs --dry-run        # local chain only, no network
//
// Event ids are derived from the observed data, so re-running over the same
// window and HEAD appends nothing new. The API key is read from the environment
// and never printed, echoed or written.
//
// Receipts are append-only: an existing line is never rewritten or removed.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { FlightRecorder } from '../src/core/flight-recorder.js';
import { createEvidencePacket, canonicalize, computePacketDigest } from '../src/core/evidence/evidence-packet.js';
import { EvidencePipeline, AdapterType, SourceType } from '../src/adapters/evidence-pipeline.js';

const PROJECT_ID = 'kavach-os';
const ACTOR_ID = 'deepai-code';
const HARNESS = 'pi';
const SOURCE = 'deepai_observer_v1';
const MAP_TAIL = 'deepai_observer_v1';
const ENVIRONMENT = 'testnet';
const EVENT_TYPE = 'workspace_mutation';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOME = os.homedir();
const DB_PATH = process.env.KAVACH_DB_PATH || path.join(HOME, '.kavach', 'kavach.db');
const RECEIPTS_PATH = path.join(HOME, '.kavach', 'evidence', 'dev-sync-receipts.jsonl');
const UI_DATA_PATH = path.join(ROOT, 'ui', 'receipts.js');

function sha256(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function git(args) {
  return execFileSync('git', ['-C', ROOT, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

// One observation per changed thing: a commit (tree hash stands in for the file
// contents) or a working-tree file (content hash). Both carry a timestamp that
// comes from the data, never from the clock, so the payload is reproducible.
function scanWorkspace({ since, until }) {
  const commits = git(['log', `--since=${since}`, `--until=${until}`, '--no-color', '--format=%H%x1f%cI%x1f%s'])
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const [sha, ts, subject] = line.split('\x1f');
      return {
        kind: 'commit',
        ref: sha,
        ts,
        summary: subject,
        contentHash: git(['rev-parse', `${sha}^{tree}`]).trim(),
      };
    })
    .reverse(); // oldest first, so the chain reads in chronological order

  // Collapsed untracked directories ("dir/") are skipped: they have no content
  // hash, and node_modules alone would drown the record.
  const worktree = git(['status', '--porcelain=v1', '-z', '--untracked-files=normal'])
    .split('\0')
    .filter(Boolean)
    .map((raw) => ({ status: raw.slice(0, 2).trim(), file: raw.slice(3) }))
    .filter((entry) => entry.file && !entry.file.endsWith('/') && !entry.file.startsWith('..'))
    .filter((entry) => entry.file !== 'node_modules/' && !entry.file.startsWith('node_modules/'))
    .sort((a, b) => a.file.localeCompare(b.file))
    .map(({ status, file }) => {
      const abs = path.join(ROOT, file);
      let contentHash = 'absent';
      let ts = null;
      try {
        const stat = fs.statSync(abs);
        if (stat.isFile()) {
          contentHash = sha256(fs.readFileSync(abs));
          ts = new Date(stat.mtimeMs).toISOString();
        }
      } catch (_) { /* deleted entry: recorded as absent */ }
      return {
        kind: 'worktree',
        ref: file,
        ts: ts || since,
        summary: status,
        contentHash,
      };
    });

  return [...commits, ...worktree];
}

// The session is keyed by HEAD, not by the window: re-running with a wider or
// narrower window still lands in the same session, so unchanged observations
// deduplicate instead of accumulating a second copy.
function buildSessionId(head) {
  return 'deepai-' + sha256(`${PROJECT_ID}|${head}`).slice(0, 16);
}

function toEvents(sessionId, observations) {
  return observations.map((obs) => ({
    // Derived, not random: identical observation -> identical id -> duplicate,
    // never a second copy.
    eventId: sha256([sessionId, obs.kind, obs.ref, obs.contentHash].join('\u0000')),
    eventType: EVENT_TYPE,
    timestampNs: Date.parse(obs.ts),
    actorType: 'agent',
    actorId: ACTOR_ID,
    payload: {
      harness: HARNESS,
      source: SOURCE,
      kind: obs.kind,
      ref: obs.ref,
      summary: obs.summary,
      contentHash: obs.contentHash,
    },
  }));
}

async function recordSession({ dbPath, observations, sessionId }) {
  const dir = path.dirname(dbPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const fr = new FlightRecorder(dbPath);
  fr.open();
  try {
    const counts = { inserted: 0, duplicate: 0, corrupted: 0 };
    for (const event of toEvents(sessionId, observations)) {
      const result = await fr.appendEvent(sessionId, event);
      if (result.status === 'corrupted') {
        // A corrupt append is not a "partial success": the chain is now
        // untrustworthy, so stop before anything is anchored.
        throw new Error(`flight recorder rejected event: ${result.error || result.status}`);
      }
      counts[result.status] += 1;
    }

    const chain = fr.verifyChain(sessionId);
    if (!chain.valid) throw new Error(`chain failed to verify at seq ${chain.corruptedSeq}`);

    const head = fr.getHead(sessionId);
    const rows = fr.getEvents(sessionId, 100000);
    if (rows.length === 0) throw new Error('no events recorded for this session');

    const timestamps = rows.map((r) => r.timestamp_ns);
    return {
      counts,
      total: rows.length,
      chainValid: chain.valid,
      headSeq: head.head_seq,
      headHash: head.head_hash,
      sequenceStart: rows[0].event_seq,
      timestampStart: new Date(Math.min(...timestamps)).toISOString(),
      timestampEnd: new Date(Math.max(...timestamps)).toISOString(),
      eventCounts: rows.reduce((acc, r) => {
        acc[r.event_type] = (acc[r.event_type] || 0) + 1;
        return acc;
      }, {}),
    };
  } finally {
    fr.close();
  }
}

// Append-only by construction: O_APPEND writes at end of file, so an existing
// receipt is never rewritten, truncated or reordered.
export function appendReceipt(receiptsPath, receipt) {
  fs.mkdirSync(path.dirname(receiptsPath), { recursive: true, mode: 0o700 });
  fs.appendFileSync(receiptsPath, JSON.stringify(receipt) + '\n', { mode: 0o600 });
}

export function readReceipts(receiptsPath) {
  let raw;
  try {
    raw = fs.readFileSync(receiptsPath, 'utf8');
  } catch (_) {
    return [];
  }
  return raw.split('\n').filter(Boolean).flatMap((line) => {
    try { return [JSON.parse(line)]; } catch (_) { return []; }
  });
}

// Public, judge-facing fields only. No packet body, no key material. Emitted as
// a script tag source so the ledger page also works from file://.
export function renderReceiptsScript(receipts) {
  const public_ = receipts.map((r) => ({
    timestamp: r.timestamp ?? null,
    mapTail: r.mapTail ?? null,
    tenantDid: r.tenantDid ?? null,
    anchorKey: r.anchorKey ?? null,
    packetDigest: r.packetDigest ?? null,
    eventCount: r.eventCount ?? null,
    readBackVerified: r.readBackVerified === true,
    source: r.source ?? null,
  }));
  return '// Generated by scripts/sync-deepai-t3.mjs. Derived from\n'
    + '// ~/.kavach/evidence/dev-sync-receipts.jsonl - do not edit by hand.\n'
    + 'window.KAVACH_RECEIPTS = ' + JSON.stringify(public_, null, 2) + ';\n';
}

// adapterConfig lets a test inject a map store. The live path passes nothing
// and the pipeline builds its own T3 store from the environment.
export async function anchor(packet, adapterConfig = {}) {
  const pipeline = new EvidencePipeline({
    projectId: PROJECT_ID,
    sourceId: SourceType.DEEPAI_OBSERVER,
    adapters: [AdapterType.T3],
    adapterConfigs: {
      [AdapterType.T3]: { enabled: true, environment: ENVIRONMENT, mapTail: MAP_TAIL, ...adapterConfig },
    },
  });
  await pipeline.initialize();

  const adapter = pipeline.getAdapter(AdapterType.T3);
  const health = await adapter.health();
  if (health.state !== 'MAP_READY') {
    throw new Error(`T3 not ready: ${health.state}: ${health.error || 'unknown error'}`);
  }

  const results = await pipeline.anchorEvidence(packet);
  const t3 = results[AdapterType.T3];
  if (!t3 || !t3.success) {
    throw new Error(`T3 anchor failed: ${(t3 && t3.error) || 'no result'}`);
  }

  const stored = await adapter.mapStore.get(t3.anchorKey);
  if (!stored.success || typeof stored.value !== 'string') {
    throw new Error(`T3 read-back failed: ${stored.error || 'no value'}`);
  }
  const readBack = JSON.parse(stored.value);
  const digestMatches = readBack.packetDigest === packet.packetDigest
    && computePacketDigest(readBack) === packet.packetDigest;
  const canonicalMatches = canonicalize(readBack) === canonicalize(packet);
  const verified = await pipeline.verifyEvidence(t3.anchorKey, AdapterType.T3);

  return {
    anchorKey: t3.anchorKey,
    receiptType: t3.receiptType,
    tenantDid: adapter.mapStore.getTenantDid ? adapter.mapStore.getTenantDid() : null,
    readBackVerified: digestMatches && canonicalMatches && verified.found === true && verified.packetValid === true,
    detail: { digestMatches, canonicalMatches, found: verified.found === true, packetValid: verified.packetValid === true },
  };
}

function parseArgs(argv) {
  const opts = {
    // Default window: the whole workspace history. The commits that built this
    // project are the session's own record, so an empty window would be wrong.
    since: null,
    until: new Date().toISOString(),
    dbPath: DB_PATH,
    receiptsPath: RECEIPTS_PATH,
    uiDataPath: UI_DATA_PATH,
    dryRun: false,
    source: SOURCE,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--since') opts.since = argv[++i];
    else if (arg === '--until') opts.until = argv[++i];
    else if (arg === '--db') opts.dbPath = path.resolve(argv[++i]);
    else if (arg === '--receipts') opts.receiptsPath = path.resolve(argv[++i]);
    else if (arg === '--ui-data') opts.uiDataPath = path.resolve(argv[++i]);
    else if (arg === '--source') opts.source = argv[++i];
    else throw new Error(`unknown argument: ${arg}`);
  }
  return opts;
}

export async function syncWorkspace(argv = []) {
  const opts = parseArgs(argv);
  if (opts.source !== SOURCE) {
    throw new Error(`unsupported source: ${opts.source}. Supported: ${SOURCE}`);
  }

  const head = git(['rev-parse', 'HEAD']).trim();
  const since = opts.since || git(['log', '--format=%cI']).trim().split('\n').pop();
  const observations = scanWorkspace({ since, until: opts.until });
  const sessionId = buildSessionId(head);

  console.log(`Workspace  : ${ROOT}`);
  console.log(`HEAD       : ${head}`);
  console.log(`Window     : ${since} .. ${opts.until}`);
  console.log(`Session    : ${sessionId}`);
  console.log(`Flight DB  : ${opts.dbPath}`);
  console.log(`Observed   : ${observations.length} mutations`);

  const session = await recordSession({ dbPath: opts.dbPath, observations, sessionId });
  console.log(`Recorded   : session holds ${session.total} events `
    + `(this run: inserted ${session.counts.inserted}, duplicate ${session.counts.duplicate})`);
  console.log(`Chain      : seq ${session.sequenceStart}..${session.headSeq} verified=${session.chainValid}`);
  console.log(`Head hash  : ${session.headHash}`);

  // createdAt is the newest observed timestamp, so the packet digest depends on
  // the data alone: the same window re-anchors to the same key.
  const packet = createEvidencePacket({
    projectId: PROJECT_ID,
    sourceId: SourceType.DEEPAI_OBSERVER,
    sequenceStart: session.sequenceStart,
    sequenceEnd: session.headSeq,
    timestampStart: session.timestampStart,
    timestampEnd: session.timestampEnd,
    eventCounts: session.eventCounts,
    chainHeadHash: session.headHash,
    metadata: {
      harness: HARNESS,
      actor: ACTOR_ID,
      source: SOURCE,
      session: sessionId,
      window: { since, until: opts.until },
      head,
    },
    createdAt: session.timestampEnd,
  });
  console.log(`Packet     : ${packet.packetDigest} (${session.eventCounts[EVENT_TYPE]} ${EVENT_TYPE})`);

  // Derived UI snapshot first: the ledger must reflect reality even when the
  // anchor below is skipped or fails.
  fs.mkdirSync(path.dirname(opts.uiDataPath), { recursive: true });
  fs.writeFileSync(opts.uiDataPath, renderReceiptsScript(readReceipts(opts.receiptsPath)), { mode: 0o644 });

  if (opts.dryRun) {
    console.log('Dry run    : no T3 call, no receipt written.');
    return 0;
  }

  if (!process.env.T3N_API_KEY || !process.env.T3N_API_KEY.trim()) {
    console.error('T3N_API_KEY is not set. Nothing was anchored and no receipt was written.');
    return 2;
  }

  const result = await anchor(packet);
  console.log(`Anchor     : ${result.anchorKey}`);
  console.log(`Read-Back Verified: ${result.readBackVerified ? 'TRUE' : 'FALSE'} `
    + `${JSON.stringify(result.detail)}`);

  if (!result.readBackVerified) {
    console.error('Read-back did not verify. Receipt NOT written.');
    return 1;
  }

  appendReceipt(opts.receiptsPath, {
    timestamp: new Date().toISOString(),
    tenantDid: result.tenantDid,
    mapTail: MAP_TAIL,
    anchorKey: result.anchorKey,
    packetDigest: packet.packetDigest,
    eventCount: session.total,
    readBackVerified: true,
    source: SOURCE,
    sessionId,
    receiptType: result.receiptType,
  });
  fs.writeFileSync(opts.uiDataPath, renderReceiptsScript(readReceipts(opts.receiptsPath)), { mode: 0o644 });
  console.log(`Receipt    : appended to ${opts.receiptsPath}`);
  return 0;
}

async function main() {
  try {
    process.exitCode = await syncWorkspace(process.argv.slice(2));
  } catch (error) {
    // The message only ever names a state, never key material.
    console.error(`FAILED: ${error && error.message ? error.message : error}`);
    process.exitCode = 1;
  }
}

// Compared as file URLs so importing the helpers from a test cannot run the
// sync (which would touch the live database and the receipt ledger).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
