'use strict';

// Sanitized judge-evidence export.
//
// Emits only the non-sensitive facts a reviewer needs. It deliberately carries
// no prompts, no source, no PSKs, no API keys and no map contents - the T3
// receipt is a reference (tenant DID + map tail + anchor key), not the record.
//
//   node scripts/judge-evidence.js [--out path.json]

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function readJson(relative) {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, relative), 'utf8'));
  } catch (_) {
    return null;
  }
}

function sdkVersion() {
  const pkg = readJson('node_modules/@terminal3/t3n-sdk/package.json');
  return pkg ? pkg.version : null;
}

export function buildJudgeEvidence({
  projectId = 'kavach-os',
  milestones = [],
  packetDigests = [],
  verification = {},
  t3Receipt = null,
  timestamp = new Date().toISOString(),
} = {}) {
  return {
    schema: 'kavach.judge-evidence.v1',
    projectId,
    environment: 'testnet',
    timestamp,
    milestones: milestones.map((m) => ({
      id: m.id,
      title: m.title,
      status: m.status,
    })),
    evidence: {
      packetDigests,
      digestCount: packetDigests.length,
    },
    verification: {
      status: verification.status || 'unverified',
      // Only the facts a reviewer needs. Never the packet body or map contents.
      readback: verification.readback || null,
      localAdapter: verification.localAdapter || null,
      activity: verification.activity || null,
      tests: verification.tests || {},
      sdkVersion: sdkVersion(),
    },
    t3Receipt: t3Receipt
      ? {
          tenantDid: t3Receipt.tenantDid,
          mapTail: t3Receipt.mapTail,
          anchorKey: t3Receipt.anchorKey,
          receiptType: t3Receipt.receiptType || 't3-kv-confirmed',
          anchoredAt: t3Receipt.anchoredAt || null,
        }
      : null,
  };
}

function main() {
  const outIndex = process.argv.indexOf('--out');
  const outPath = outIndex !== -1 ? process.argv[outIndex + 1] : null;

  const exportDoc = buildJudgeEvidence({
    milestones: [],
    packetDigests: [],
    verification: { status: 'not-run', tests: {} },
  });

  const json = JSON.stringify(exportDoc, null, 2);
  if (outPath) {
    fs.writeFileSync(outPath, json + '\n');
    console.log(`Wrote sanitized export to ${outPath}`);
  } else {
    console.log(json);
  }
}

// Compared as file URLs so a path containing spaces or %-escapes still matches.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
