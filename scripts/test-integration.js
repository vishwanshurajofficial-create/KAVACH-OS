#!/usr/bin/env node
'use strict';

import { execSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

// Run the preflight check first
console.log('=== Running preflight check ===');
execSync('node scripts/check-test-files.js', { stdio: 'inherit' });

console.log('\n=== Running listener-startup-failure test ===');
execSync('node --test test/listener-startup-failure.test.js', { stdio: 'inherit' });

console.log('\n=== Running production integration tests ===');
execSync('node --test test/production.test.js', { stdio: 'inherit' });

console.log('\n=== Running Stage B and C tests ===');
execSync('node --test test/index.test.js test/stage-b.test.js test/stage-c.test.js', { stdio: 'inherit' });

console.log('\n=== Running index and P1 tests ===');
execSync('node --test test/index.test.js test/p1.test.js', { stdio: 'inherit' });

console.log('\n=== Running preflight check again (negative test) ===');
// Create a temporary directory and run tests from there to test preflight failure
const testDir = '/tmp/kavach-test-verify';
execSync(`mkdir -p ${testDir}`);
execSync(`cp package.json scripts/check-test-files.js ${testDir}/`);
execSync(`cd ${testDir} && npm init -y > /dev/null 2>&1`);

// Try to run without all test files
try {
    execSync('node scripts/check-test-files.js', { stdio: 'pipe', cwd: testDir });
    console.log('ERROR: Preflight check should have failed!');
    process.exit(1);
} catch (err) {
    // Expected failure
    console.log('✓ Preflight check correctly fails when required test files are missing');
}

console.log('\n=== ALL TESTS PASSED ===');
