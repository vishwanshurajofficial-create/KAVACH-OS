#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import path from 'node:path';

function main() {
  const packageJsonPath = path.join(process.cwd(), 'package.json');
  const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
  const testScript = packageJson.scripts.test || '';
  
  // Parse test script to get required test files
  const testCommand = testScript.replace(/^node scripts\/check-test-files\.js && node --test /, '');
  const testFiles = testCommand.split(' ').filter(f => f && !f.startsWith('--'));
  
  console.log('Preflight: Checking required test files...');
  console.log(`Test script: ${testScript}`);
  console.log(`Required test files: ${testFiles.join(', ')}`);
  console.log();
  
  const missingFiles = [];
  
  for (const file of testFiles) {
    const fullPath = path.join(process.cwd(), file);
    if (!fs.existsSync(fullPath)) {
      missingFiles.push(file);
    }
  }
  
  if (missingFiles.length > 0) {
    console.error('ERROR: Missing required test files:');
    for (const file of missingFiles) {
      console.error(`  - ${file}`);
    }
    console.error('\nRun: git status to see untracked files');
    console.error('The default npm test command cannot run without all required test files.');
    process.exit(1);
  }
  
  console.log('✓ All required test files present');
  console.log('✓ Preflight check passed');
}

main();
