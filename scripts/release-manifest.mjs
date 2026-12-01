#!/usr/bin/env node
// Describe exactly what the release snapshot contains: one row per file with
// its category, size, SHA-256 and why it is in the snapshot. Generated, not
// hand-maintained, so it cannot drift from the tree without saying so.
//
//   node scripts/release-manifest.mjs [--check]
//
// --check re-derives the manifest and exits non-zero if the on-disk file no
// longer matches the tree (the G9 gate: manifest equals contents).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname, '..');
const MANIFEST = path.join(ROOT, 'release-manifest.json');
const checkOnly = process.argv.includes('--check');

// Categories are assigned by rule, first match wins, so every file has exactly
// one reason for being included and the reason is visible in the report.
const RULES = [
  [/^src\/native\/.*\.c$/, 'native-source', 'C source of a helper or broker primitive; compiled by scripts/build-native.sh'],
  [/^src\/runtime\//, 'runtime-contract', 'Runtime Contract v1 and the runtime adapters'],
  [/^src\//, 'source', 'product source'],
  [/^spawner$/, 'source', 'installed spawner entrypoint (launch listener and drop-exec child)'],
  [/^test\/fixtures\//, 'test-fixture', 'test fixture or isolation preload'],
  [/^test\//, 'test', 'test suite'],
  [/^proofs\/.*\/(harness|native)\//, 'proof-harness', 'proof harness or its native source; regenerates its own run/ output'],
  [/^proofs\/.*\.(mjs|js)$/, 'proof-harness', 'proof driver'],
  [/^proofs\/.*\.sh$/, 'proof-harness', 'proof shell harness'],
  [/^proofs\/.*(results|checks|measurements|baseline|escape-record|run|run-[a-z-]+|compatibility|h3-results)\.json$/, 'proof-evidence', 'measured proof output, developer paths replaced by $REPO_ROOT/$HOME/$FIXTURE_ROOT'],
  [/^proofs\/SANITIZATION-REPORT\.json$/, 'proof-evidence', 'record of the evidence sanitisation: substitutions, identity leaves preserved'],
  [/^proofs\/.*\.log$/, 'proof-evidence', 'captured harness output, published as measured'],
  [/^docs\/.*\.md$/, 'doc', 'reviewed design, identity, security-review or phase report'],
  [/^\.kilo\/plugin\//, 'integration', 'project-local Kilo plugin entry that loads the real plugin factory'],
  [/^proofs\/.*\.(md|txt)$/, 'proof-report', 'decision record, measurement note or captured output'],
  [/^ui\//, 'ui', 'read-only evidence ledger page'],
  [/^scripts\//, 'script', 'proof runner, audit, sanitizer, native build or release tooling'],
  [/^(PHASE|KAVACH)-.*\.md$/, 'phase-report', 'phase decision record and engineering report'],
  [/^README\.md$/, 'doc', 'entry point: claims, limits, reproduce instructions'],
  [/^(LICENSE|SECURITY\.md|CONTRIBUTING\.md|CHANGELOG\.md)$/, 'doc', 'publication metadata: license, security policy, contributing guide, changelog'],
  [/^package(-lock)?\.json$/, 'metadata', 'package metadata / resolved dependency lock'],
  [/^(release-[a-z-]+\.json)$/, 'metadata', 'machine-readable release gate results'],
  [/^\.gitignore$/, 'metadata', 'exclusion rules for generated output'],
];
const EXCLUDED_ALWAYS = [/^\.git$/,
  /^\.git\//, /^node_modules\//, /(^|\/)node_modules\//, /\/run\//, /^release-manifest\.json$/];

function classify(rel) {
  for (const [pattern, category, reason] of RULES) {
    if (pattern.test(rel)) return { category, reason };
  }
  return { category: 'unclassified', reason: 'NO RULE - visible so it cannot hide' };
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    const rel = path.relative(ROOT, abs).split(path.sep).join('/');
    if (EXCLUDED_ALWAYS.some((p) => p.test(rel))) continue;
    if (entry.isDirectory()) walk(abs, out);
    else if (entry.isFile()) out.push(rel);
  }
  return out;
}

// .gitignore is the single statement of what is generated output, so the
// manifest asks git rather than keeping a second list that can drift from it.
function gitIgnored(paths) {
  const result = spawnSync('git', ['check-ignore', '--stdin', '-z'], {
    cwd: ROOT,
    input: paths.join('\0'),
    encoding: 'utf8',
  });
  if (result.status !== 0 && result.status !== 1) return new Set();
  return new Set(result.stdout.split('\0').filter(Boolean));
}

const candidates = walk(ROOT).sort();
const ignored = gitIgnored(candidates);
const files = candidates.filter((rel) => !ignored.has(rel));
const rows = files.map((rel) => {
  const abs = path.join(ROOT, rel);
  const buf = fs.readFileSync(abs);
  const { category, reason } = classify(rel);
  return {
    path: rel,
    category,
    reason,
    bytes: buf.length,
    // Git stores only the executable bit; local 0600 files are checked out 0644
    // elsewhere. Record the portable mode so a clean clone can reproduce this.
    mode: (fs.statSync(abs).mode & 0o111) ? '755' : '644',
    sha256: crypto.createHash('sha256').update(buf).digest('hex'),
  };
});

const byCategory = {};
for (const row of rows) {
  const bucket = (byCategory[row.category] ||= { files: 0, bytes: 0 });
  bucket.files += 1;
  bucket.bytes += row.bytes;
}

const manifest = {
  name: 'KAVACH OS',
  version: '1.0.0-rc1',
  generatedBy: 'scripts/release-manifest.mjs',
  note: 'Excludes node_modules/, proofs/**/run/, compiled native helpers and other generated output. Regenerate with `node scripts/release-manifest.mjs`; verify with `--check`.',
  totals: {
    files: rows.length,
    bytes: rows.reduce((sum, r) => sum + r.bytes, 0),
    unclassified: rows.filter((r) => r.category === 'unclassified').length,
  },
  byCategory,
  files: rows,
};

const text = JSON.stringify(manifest, null, 2) + '\n';
if (checkOnly) {
  const current = fs.existsSync(MANIFEST) ? fs.readFileSync(MANIFEST, 'utf8') : '';
  if (current !== text) {
    console.error('FAIL release-manifest.json does not match the tree; regenerate it');
    process.exit(1);
  }
  console.log(`ok   manifest matches the tree: ${rows.length} files, ${(manifest.totals.bytes / 1048576).toFixed(2)} MB`);
  process.exit(0);
}
fs.writeFileSync(MANIFEST, text);
console.log(`wrote release-manifest.json: ${rows.length} files, ${(manifest.totals.bytes / 1048576).toFixed(2)} MB, unclassified=${manifest.totals.unclassified}`);
for (const [category, bucket] of Object.entries(byCategory)) {
  console.log(`  ${category.padEnd(18)} ${String(bucket.files).padStart(3)} files  ${(bucket.bytes / 1024).toFixed(0).padStart(6)} KB`);
}
