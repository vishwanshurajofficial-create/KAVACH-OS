#!/usr/bin/env node
'use strict';

// Preflight gate for the maintained root test commands.
//
// It checks two things that can otherwise drift apart silently:
//   1. every test file listed by a `node --test` script exists; and
//   2. every `test/**/*.test.{js,mjs}` file is reachable from at least one of
//      those scripts (so a new security regression test cannot be orphaned).
//
// `test/evidence/t3-bridge-direct.test.js` is a manual diagnostic against a
// hard-coded /tmp socket, not a node:test suite. It is named .test.js for
// historical reasons and is listed here as the only deliberate exclusion.

import fs from 'node:fs';
import path from 'node:path';

const MANUAL_ONLY = new Set(['test/evidence/t3-bridge-direct.test.js']);
const TEST_FILE = /\.test\.(?:js|mjs)$/;

function walk(dir) {
  const out = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.isFile() && TEST_FILE.test(entry.name)) out.push(full);
  }
  return out;
}

function main() {
  const packageJsonPath = path.join(process.cwd(), 'package.json');
  const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
  const scripts = packageJson.scripts || {};

  console.log('Preflight: Checking required test files...');
  const testScripts = Object.entries(scripts).filter(([, command]) =>
    /\bnode\s+(?:--watch\s+)?--test\b/.test(command));
  console.log(`Test commands: ${testScripts.map(([name]) => name).join(', ')}`);
  console.log();

  const missing = [];
  const covered = new Set();

  for (const [name, command] of testScripts) {
    const tokens = command.match(/[^\s'"]+/g) || [];
    for (const token of tokens.filter((t) => TEST_FILE.test(t))) {
      const normalized = path.normalize(token);
      covered.add(normalized);
      if (!fs.existsSync(path.join(process.cwd(), normalized))) {
        missing.push({ script: name, file: normalized });
      }
    }
  }

  if (missing.length > 0) {
    console.error('ERROR: Test scripts reference missing files:');
    for (const { script, file } of missing) console.error(`  - ${script}: ${file}`);
    process.exit(1);
  }
  console.log('✓ All test files listed by npm scripts exist');

  const discovered = walk(path.join(process.cwd(), 'test')).map((full) =>
    path.relative(process.cwd(), full).split(path.sep).join('/'));
  const orphans = discovered.filter((file) => !covered.has(file) && !MANUAL_ONLY.has(file));

  if (orphans.length > 0) {
    console.error('\nERROR: Test files not reachable from any maintained npm test command:');
    for (const file of orphans.sort()) console.error(`  - ${file}`);
    console.error('\nRegister the file in an appropriate script or document why it is manual-only.');
    process.exit(1);
  }
  for (const manual of MANUAL_ONLY) {
    if (discovered.includes(manual) && !covered.has(manual)) {
      console.log(`• manual diagnostic (not a node:test suite): ${manual}`);
    }
  }
  console.log(`✓ All ${discovered.length} discovered test files are registered (manual diagnostics excluded)`);
  console.log('✓ Preflight check passed');
}

main();
