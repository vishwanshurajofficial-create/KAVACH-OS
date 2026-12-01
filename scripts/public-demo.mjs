#!/usr/bin/env node
// KAVACH public demonstration runner (v0.1.0 publication).
//
// Chains the repository's existing, unprivileged, disposable-fixture proofs into
// one reproducible demonstration. No root, no installation, no production
// credentials, no production ~/.kavach state. Each stage runs a command that
// already exists; this script only sequences them and summarises the result.
//
//   node scripts/public-demo.mjs
//   KAVACH_DEMO_CLAUDE=1 node scripts/public-demo.mjs   # include the managed-Claude stage
//
// Prerequisites: node_modules present (npm ci), native helpers built (done by
// the pretest hook or scripts/build-native.sh).
//
// Publication note (v0.1.0): the managed-Claude stage is opt-in because current
// Claude CLI/model versions no longer reproduce the historical 39/39 proof
// (5 of 39 checks degrade; identical at the untouched baseline — CLI/model
// drift, documented in proofs/PUBLIC-EVIDENCE-SUMMARY.md).

import { execSync } from 'node:child_process';

const stages = [
  {
    name: '1. Managed launch, Seatbelt boundary, mediated reads (A1-era boundary proof)',
    cmd: 'node scripts/kavach-boundary-proof.js',
  },
  {
    name: '2. Managed Claude launch (real CLI, disposable everything) — historical, degraded on current CLIs',
    cmd: 'npm run prove:claude-v2',
    requires: ['claude'],
    optIn: true,
  },
  {
    name: '3. Signed authorization decisions: ALLOW and DENY, fail-closed (broker/trust/legacy suites)',
    cmd: 'npm run test:broker',
  },
  {
    name: '4. Evidence v2 verification (chain verify, tamper rejection)',
    cmd: 'npm run test:evidence',
  },
  {
    name: '5. IPC trust audit (forged-message rejection, fail-closed summary)',
    cmd: 'npm run audit:ipc',
  },
];

function have(binary) {
  try {
    execSync(`command -v ${binary}`, { stdio: 'pipe', shell: '/bin/bash' });
    return true;
  } catch {
    return false;
  }
}

const results = [];
for (const stage of stages) {
  if (stage.optIn && !process.env.KAVACH_DEMO_CLAUDE) {
    console.log(`\n=== ${stage.name} === SKIPPED (opt-in: set KAVACH_DEMO_CLAUDE=1)`);
    results.push([stage.name, 'SKIPPED']);
    continue;
  }
  const missing = (stage.requires || []).filter((b) => !have(b));
  if (missing.length) {
    console.log(`\n=== ${stage.name} === SKIPPED (needs: ${missing.join(', ')})`);
    results.push([stage.name, 'SKIPPED']);
    continue;
  }
  console.log(`\n=== ${stage.name} ===`);
  try {
    const out = execSync(stage.cmd, { stdio: 'pipe', encoding: 'utf8', timeout: 600_000 });
    process.stdout.write(out.slice(-4000));
    results.push([stage.name, 'PASS']);
  } catch (err) {
    process.stdout.write(String(err.stdout || '').slice(-4000));
    process.stderr.write(String(err.stderr || '').slice(-4000));
    results.push([stage.name, stage.optIn ? 'DEGRADED' : 'FAIL']);
  }
}

console.log('\n=== DEMO SUMMARY ===');
let failed = false;
for (const [name, status] of results) {
  console.log(`${status.padEnd(8)} ${name}`);
  if (status === 'FAIL') failed = true;
}
process.exit(failed ? 1 : 0);
