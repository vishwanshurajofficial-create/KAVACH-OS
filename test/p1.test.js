'use strict';

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execSync } from 'node:child_process';

import { CheckpointEngine } from '../src/core/checkpoint-engine.js';
import { ReplayEngine } from '../src/core/replay-engine.js';
import { KavachCore } from '../src/core/kavach-core.js';
import {
  DECISION_ALLOW, DECISION_DENY, DECISION_REQUIRE_APPROVAL, DECISION_NEEDS_REVIEW,
} from '../src/core/policy-engine.js';
import { ActionContext, buildActionContextFromEvent, isActionContextComplete } from '../src/core/action-context.js';

// A Core in a test never uses the production key: the test supplies its own,
// so a missing ~/.kavach/ipc-psk cannot make a test pass or fail.
const SYNTHETIC_PSK = 'kavach-test-psk-not-a-secret';

// ---------- Helper functions ----------

function makeTestWorkspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-checkpoint-test-${Date.now()}-${process.pid}-`));
  return dir;
}

function makeTestDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'events.db');
}

function makeTestSocket() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-test-${Date.now()}-${process.pid}-`));
  return path.join(dir, 'kavach-core.sock');
}

function cleanup(filePath) {
  try { fs.unlinkSync(filePath); } catch (_) {}
  const dir = path.dirname(filePath);
  try { fs.rmdirSync(dir); } catch (_) {}
}

function cleanupWorkspace(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
}

function writeFile(dir, relPath, content) {
  const fullPath = path.join(dir, relPath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, content);
  return fullPath;
}

// ---------- Checkpoint Engine Tests ----------

describe('CheckpointEngine', () => {

test('creates a bare repository for checkpoints', () => {
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      const engine = new CheckpointEngine({ checkpointRoot: path.join(cpDir, 'checkpoints.bare') });
      engine.init();
      assert.ok(engine.isInitialized());
      assert.ok(fs.existsSync(engine.checkpointRoot));
      // Verify it's a bare repo
      const isBare = execSync('git rev-parse --is-bare-repository', {
        cwd: engine.checkpointRoot,
        stdio: 'pipe',
      }).toString().trim();
      assert.strictEqual(isBare, 'true');
    } finally {
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('creates a checkpoint capturing tracked files', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      // Initialize a git repo in workspace
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Create tracked files
      writeFile(wsDir, 'src/file1.ts', 'console.log("hello");');
      writeFile(wsDir, 'src/file2.ts', 'console.log("world");');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      // Create checkpoint
      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'my-checkpoint', workspacePath: wsDir });

      assert.ok(result.id);
      assert.strictEqual(result.label, 'my-checkpoint');
      assert.ok(result.commitHash);
      assert.ok(result.treeHash);
      assert.ok(result.timestamp);
      assert.ok(result.includedCount > 0);
      assert.ok(Array.isArray(result.excludedFiles));
      assert.ok(Array.isArray(result.secretFindings));

      // Verify metadata file exists
      const metaPath = path.join(engine.checkpointRoot, 'metadata', `${result.id}.json`);
      assert.ok(fs.existsSync(metaPath));
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('captures dirty (modified) and untracked files', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Tracked file
      writeFile(wsDir, 'tracked.ts', 'original');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      // Modify tracked file (dirty)
      writeFile(wsDir, 'tracked.ts', 'modified content');

      // Create untracked file
      writeFile(wsDir, 'untracked.ts', 'new file');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'dirty-untracked', workspacePath: wsDir });

      // Both dirty and untracked should be included
      const included = result.includedFiles;
      assert.ok(included.includes('tracked.ts'), 'tracked.ts should be included (dirty)');
      assert.ok(included.includes('untracked.ts'), 'untracked.ts should be included (untracked)');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('excludes sensitive files by default', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'src/app.ts', 'console.log("app");');
      writeFile(wsDir, '.env', 'SECRET=abc123');
      writeFile(wsDir, 'id_rsa', '-----BEGIN RSA PRIVATE KEY-----');
      writeFile(wsDir, 'secrets.json', '{"key": "value"}');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'exclusions', workspacePath: wsDir });

      // Sensitive files should be excluded
      assert.ok(result.excludedFiles.some(f => f.includes('.env')), '.env should be excluded');
      assert.ok(result.excludedFiles.some(f => f.includes('id_rsa')), 'id_rsa should be excluded');
      assert.ok(result.excludedFiles.some(f => f.includes('secrets.json')), 'secrets.json should be excluded');

      // Secret findings should be detected
      assert.ok(result.secretFindings.length > 0, 'Secret findings should be detected');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('excludes nested secret files (.env.local, .aws/credentials, etc.)', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Nested .env files
      writeFile(wsDir, 'config/.env.local', 'DB_PASSWORD=secret');
      writeFile(wsDir, 'config/.env.production', 'API_KEY=abc123');
      // AWS credentials
      fs.mkdirSync(path.join(wsDir, '.aws'), { recursive: true });
      writeFile(wsDir, '.aws/credentials', '[default]\naws_access_key_id = AKIA...\naws_secret_access_key = ...');
      writeFile(wsDir, '.aws/config', '[default]\nregion = us-east-1');
      // SSH keys
      fs.mkdirSync(path.join(wsDir, '.ssh'), { recursive: true });
      writeFile(wsDir, '.ssh/id_rsa', '-----BEGIN OPENSSH PRIVATE KEY-----');
      writeFile(wsDir, '.ssh/id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----');
      // PEM and KEY files
      writeFile(wsDir, 'certs/server.pem', '-----BEGIN CERTIFICATE-----');
      writeFile(wsDir, 'certs/server.key', '-----BEGIN PRIVATE KEY-----');
      // Service account
      writeFile(wsDir, 'config/service-account.json', '{"type": "service_account"}');
      // Normal file should be included
      writeFile(wsDir, 'src/app.ts', 'console.log("app");');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'nested-secrets', workspacePath: wsDir });

      const excluded = result.excludedFiles;
      assert.ok(excluded.some(f => f.includes('.env.local')), '.env.local should be excluded');
      assert.ok(excluded.some(f => f.includes('.env.production')), '.env.production should be excluded');
      assert.ok(excluded.some(f => f.includes('.aws/credentials')), '.aws/credentials should be excluded');
      assert.ok(excluded.some(f => f.includes('.aws/config')), '.aws/config should be excluded');
      assert.ok(excluded.some(f => f.includes('.ssh/id_rsa')), '.ssh/id_rsa should be excluded');
      assert.ok(excluded.some(f => f.includes('.ssh/id_ed25519')), '.ssh/id_ed25519 should be excluded');
      assert.ok(excluded.some(f => f.includes('.pem')), 'server.pem should be excluded');
      assert.ok(excluded.some(f => f.includes('.key')), 'server.key should be excluded');
      assert.ok(excluded.some(f => f.includes('service-account.json')), 'service-account.json should be excluded');

      // Normal file should be included
      assert.ok(result.includedFiles.some(f => f.includes('src/app.ts')), 'src/app.ts should be included');

      // Secret findings should be detected for PEM/KEY files
      assert.ok(result.secretFindings.length > 0, 'Secret findings should be detected');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('excludes symlinks to excluded files within workspace', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Create a real .env file (excluded)
      writeFile(wsDir, '.env', 'SECRET=abc123');
      // Create a symlink to .env - should be excluded because target is excluded
      fs.symlinkSync('.env', path.join(wsDir, 'secrets.env'));
      // Create a symlink to a normal file - should be included
      writeFile(wsDir, 'normal.txt', 'hello');
      fs.symlinkSync('normal.txt', path.join(wsDir, 'link-to-normal.txt'));
      // Normal file should be included
      writeFile(wsDir, 'src/app.ts', 'console.log("app");');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'symlink-test', workspacePath: wsDir });

      const excluded = result.excludedFiles;
      const included = result.includedFiles;

      // Symlink to excluded file should be excluded
      assert.ok(excluded.some(f => f.includes('secrets.env')), 'Symlink to .env should be excluded');

      // Symlink to normal file should be included
      assert.ok(included.some(f => f.includes('link-to-normal.txt')), 'Symlink to normal.txt should be included');

      // Normal file should be included
      assert.ok(included.some(f => f.includes('src/app.ts')), 'src/app.ts should be included');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('excludes symlinks to external paths', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Symlink to external path (outside workspace)
      const externalPath = path.join(os.tmpdir(), 'external-secret.env');
      writeFile(path.dirname(externalPath), path.basename(externalPath), 'EXTERNAL_SECRET=xyz');
      fs.symlinkSync(externalPath, path.join(wsDir, 'link-to-external.env'));

      writeFile(wsDir, 'src/app.ts', 'console.log("app");');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'external-symlink', workspacePath: wsDir });

      const excluded = result.excludedFiles;
      assert.ok(excluded.some(f => f.includes('link-to-external.env')), 'Symlink to external path should be excluded');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('lists checkpoints', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'content1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });

      // Initially empty
      assert.strictEqual(engine.listCheckpoints().length, 0);

      // Create two checkpoints
      engine.createCheckpoint({ label: 'first', workspacePath: wsDir });
      engine.createCheckpoint({ label: 'second', workspacePath: wsDir });

      const list = engine.listCheckpoints();
      assert.strictEqual(list.length, 2);
      // Should be sorted by timestamp descending (newest first)
      assert.strictEqual(list[0].label, 'second');
      assert.strictEqual(list[1].label, 'first');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('inspects a checkpoint', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file.ts', 'content');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'inspect-test', workspacePath: wsDir });

      const inspected = engine.inspectCheckpoint(result.id);
      assert.strictEqual(inspected.id, result.id);
      assert.strictEqual(inspected.label, 'inspect-test');
      assert.strictEqual(inspected.commitHash, result.commitHash);
      assert.ok(inspected.timestamp);
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('restores checkpoint into isolated worktree', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    const restoreDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-restore-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'important.ts', 'important content');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'restore-test', workspacePath: wsDir });

      // Restore to isolated destination
      const restored = engine.restoreCheckpoint(result.id, restoreDir);

      assert.ok(restored.treeMatch, 'Restored tree should match checkpoint');
      assert.ok(fs.existsSync(path.join(restoreDir, 'important.ts')), 'Restored file should exist');
      assert.strictEqual(
        fs.readFileSync(path.join(restoreDir, 'important.ts'), 'utf8'),
        'important content',
        'Restored content should match'
      );

      // Original workspace should be unchanged
      assert.ok(fs.existsSync(path.join(wsDir, 'important.ts')), 'Original file should still exist');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
      fs.rmSync(restoreDir, { recursive: true, force: true });
    }
  });

  test('refuses to restore to non-empty destination', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    const restoreDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-restore-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file.ts', 'content');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      // Put something in restore dir
      writeFile(restoreDir, 'existing.txt', 'already here');

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'test', workspacePath: wsDir });

      assert.throws(() => {
        engine.restoreCheckpoint(result.id, restoreDir);
      }, /not empty/);
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
      fs.rmSync(restoreDir, { recursive: true, force: true });
    }
  });

  test('symlinks preserved in checkpoint and restore', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    const restoreDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-restore-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'real.txt', 'real content');
      fs.symlinkSync('real.txt', path.join(wsDir, 'link-to-real.txt'));

      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'symlink-test', workspacePath: wsDir });

      // Symlink should be included
      assert.ok(result.includedFiles.some(f => f.includes('link-to-real.txt')), 'Symlink should be included');

      // Restore and verify symlink preserved
      const restored = engine.restoreCheckpoint(result.id, restoreDir);
      const restoredLink = path.join(restoreDir, 'link-to-real.txt');
      assert.ok(fs.existsSync(restoredLink), 'Symlink should exist in restored workspace');
      assert.strictEqual(fs.readlinkSync(restoredLink), 'real.txt', 'Symlink target should be preserved');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
      fs.rmSync(restoreDir, { recursive: true, force: true });
    }
  });

  test('interrupted checkpoint creation handled safely', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'content1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
        execFileSyncFn: (file, args, options) => {
          if (file === 'git' && Array.isArray(args) && args.includes('commit')) {
            throw new Error('Simulated commit failure');
          }
          return execFileSync(file, args, options);
        },
      });

      assert.throws(() => {
        engine.createCheckpoint({ label: 'failing-checkpoint', workspacePath: wsDir });
      }, /Checkpoint commit failed/);

      // Original workspace should be unchanged
      assert.ok(fs.existsSync(path.join(wsDir, 'file1.ts')), 'Original file should still exist');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });


  test('workspace integrity: original Git state unchanged after checkpoint', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      // Create initial commit
      writeFile(wsDir, 'file1.ts', 'version1');
      writeFile(wsDir, 'modified.ts', 'original content');
      writeFile(wsDir, 'deleted.ts', 'to be deleted');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      // Capture original state
      const originalHead = execSync('git rev-parse HEAD', { cwd: wsDir, stdio: 'pipe' }).toString().trim();
      const originalStatus = execSync('git status --porcelain', { cwd: wsDir, stdio: 'pipe' }).toString().trim();
      
      // Make changes: staged, unstaged, untracked, deleted
      writeFile(wsDir, 'staged.ts', 'staged content');
      execSync('git add staged.ts', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'modified.ts', 'modified content'); // unstaged change

      writeFile(wsDir, 'untracked.ts', 'untracked content'); // untracked

      execSync('git rm -f deleted.ts', { cwd: wsDir, stdio: 'pipe' });

      // Capture the staged index after intentional user changes,
      // immediately before checkpoint creation.
      const originalIndex = execSync('git ls-files --stage', {
        cwd: wsDir,
        stdio: 'pipe'
      }).toString().trim(); // deleted

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'integrity-test', workspacePath: wsDir });

      // Verify original HEAD unchanged
      const newHead = execSync('git rev-parse HEAD', { cwd: wsDir, stdio: 'pipe' }).toString().trim();
      assert.strictEqual(newHead, originalHead, 'HEAD should not change after checkpoint');

      // Verify original index unchanged
      const newIndex = execSync('git ls-files --stage', {
        cwd: wsDir,
        stdio: 'pipe'
      }).toString().trim();
      assert.strictEqual(newIndex, originalIndex, 'Git index should not change after checkpoint');

      // Verify working tree status still shows pending changes
      const newStatus = execSync('git status --porcelain', { cwd: wsDir, stdio: 'pipe' }).toString().trim();
      const statusLines = newStatus.split('\n');
      assert.ok(statusLines.some(line => line.slice(0, 2) === 'A ' && line.slice(3) === 'staged.ts'), 'staged.ts should remain staged');
      assert.ok(statusLines.some(line => line.slice(0, 2) === ' M' && line.slice(3) === 'modified.ts'), 'modified.ts should remain unstaged modification');
      assert.ok(statusLines.some(line => line.startsWith('?? ') && line.slice(3) === 'untracked.ts'), 'untracked.ts should remain untracked');
      assert.ok(statusLines.some(line => line.slice(0, 2) === 'D ' && line.slice(3) === 'deleted.ts'), 'deleted.ts should remain staged deletion');

      // Verify checkpoint captured all changes
      assert.ok(result.includedFiles.some(f => f.includes('staged.ts')), 'staged.ts should be captured');
      assert.ok(result.includedFiles.some(f => f.includes('untracked.ts')), 'untracked.ts should be captured');
      // Deleted file should not be in included files
      assert.ok(result.includedFiles.some(f => f.includes('modified.ts')), 'Modified file should be captured');
      assert.ok(!result.includedFiles.some(f => f.includes('deleted.ts')), 'Deleted file should not be captured');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('existing branches and commits preserved after checkpoint', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'version1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git branch -m main', { cwd: wsDir, stdio: 'pipe' });

      // Create a branch
      execSync('git checkout -b feature-branch', { cwd: wsDir, stdio: 'pipe' });
      writeFile(wsDir, 'feature.ts', 'feature content');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "feature commit"', { cwd: wsDir, stdio: 'pipe' });

      // Switch back to main
      execSync('git checkout main', { cwd: wsDir, stdio: 'pipe' });

      const branchesBefore = execSync('git branch', { cwd: wsDir, stdio: 'pipe' }).toString();
      const commitsBefore = execSync('git log --oneline', { cwd: wsDir, stdio: 'pipe' }).toString();

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      engine.createCheckpoint({ label: 'branch-test', workspacePath: wsDir });

      // Verify branches and commits unchanged
      const branchesAfter = execSync('git branch', { cwd: wsDir, stdio: 'pipe' }).toString();
      const commitsAfter = execSync('git log --oneline', { cwd: wsDir, stdio: 'pipe' }).toString();

      assert.strictEqual(branchesAfter, branchesBefore, 'Branches should not change after checkpoint');
      assert.strictEqual(commitsAfter, commitsBefore, 'Commits should not change after checkpoint');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('diffs two checkpoints', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'version1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const cp1 = engine.createCheckpoint({ label: 'first', workspacePath: wsDir });

      // Modify file
      writeFile(wsDir, 'file1.ts', 'version2');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "update"', { cwd: wsDir, stdio: 'pipe' });

      const cp2 = engine.createCheckpoint({ label: 'second', workspacePath: wsDir });

      const diff = engine.diffCheckpoints(cp1.id, cp2.id);
      assert.ok(diff.checkpoint1.commitHash);
      assert.ok(diff.checkpoint2.commitHash);
      assert.ok(typeof diff.diff === 'string');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('checkpoint returns status success on successful creation', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'content1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
      });
      const result = engine.createCheckpoint({ label: 'success-test', workspacePath: wsDir });

      assert.strictEqual(result.status, 'success');
      assert.ok(result.commitHash);
      assert.ok(result.treeHash);
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('checkpoint returns status incomplete when file copy fails', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));

    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'secret.txt', 'fixture content');
      writeFile(wsDir, 'normal.ts', 'normal content');

      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
        copyFileFn: (src, dest) => {
          if (path.basename(src) === 'secret.txt') {
            const error = new Error('Simulated copy failure');
            error.code = 'EACCES';
            throw error;
          }
          return fs.copyFileSync(src, dest);
        },
      });

      const result = engine.createCheckpoint({
        label: 'incomplete-test',
        workspacePath: wsDir,
      });

      assert.strictEqual(result.status, 'incomplete');
      assert.ok(
        result.failedFiles.some(f => f.path === 'secret.txt'),
        'Failed file should be recorded'
      );
      assert.ok(
        result.includedFiles.includes('normal.ts'),
        'Normal file should still be captured'
      );
      assert.strictEqual(result.commitHash, '');
      assert.strictEqual(result.metadata, null);

    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

  test('checkpoint commit failure throws error', () => {
    const wsDir = makeTestWorkspace();
    const cpDir = fs.mkdtempSync(path.join(os.tmpdir(), `kavach-cp-test-${Date.now()}-`));
    try {
      execSync('git init', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.email "test@test.com"', { cwd: wsDir, stdio: 'pipe' });
      execSync('git config user.name "Test"', { cwd: wsDir, stdio: 'pipe' });

      writeFile(wsDir, 'file1.ts', 'content1');
      execSync('git add -A', { cwd: wsDir, stdio: 'pipe' });
      execSync('git commit -m "initial"', { cwd: wsDir, stdio: 'pipe' });

      const engine = new CheckpointEngine({
        checkpointRoot: path.join(cpDir, 'checkpoints.bare'),
        projectId: 'test-project',
        execFileSyncFn: (file, args, options) => {
          if (file === 'git' && Array.isArray(args) && args.includes('commit')) {
            throw new Error('Simulated commit failure');
          }
          return execFileSync(file, args, options);
        },
      });

      assert.throws(() => {
        engine.createCheckpoint({ label: 'failing-checkpoint', workspacePath: wsDir });
      }, /Checkpoint commit failed/);

      // Original workspace should be unchanged
      assert.ok(fs.existsSync(path.join(wsDir, 'file1.ts')), 'Original file should still exist');
      const head = execSync('git rev-parse HEAD', { cwd: wsDir, stdio: 'pipe' }).toString().trim();
      assert.ok(head, 'HEAD should still exist');
    } finally {
      cleanupWorkspace(wsDir);
      fs.rmSync(cpDir, { recursive: true, force: true });
    }
  });

// ---------- ActionContext Tests ----------

describe('ActionContext', () => {
  test('creates action context with all fields', () => {
    const ctx = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'path',
      resource: { type: 'path', value: '/workspace/src/file.ts' },
      operation: 'write',
      safeParams: { argCount: 2 },
      policyVersion: 'v1',
      originalDecision: DECISION_ALLOW,
      originalReason: 'All checks passed',
    });

    assert.strictEqual(ctx.eventId, 'evt-1');
    assert.strictEqual(ctx.sessionId, 'session-1');
    assert.strictEqual(ctx.actionType, 'tool.call');
    assert.strictEqual(ctx.resourceType, 'path');
    assert.strictEqual(ctx.resource.value, '/workspace/src/file.ts');
    assert.strictEqual(ctx.originalDecision, DECISION_ALLOW);
  });

  test('canonicalizePath normalizes paths', () => {
    const canon = ActionContext.canonicalizePath('src/../src/file.ts', '/workspace');
    assert.strictEqual(canon, path.normalize('/workspace/src/file.ts'));
  });

  test('canonicalizeCommand returns basename', () => {
    assert.strictEqual(ActionContext.canonicalizeCommand('/usr/bin/npm'), 'npm');
    assert.strictEqual(ActionContext.canonicalizeCommand('npm'), 'npm');
  });

  test('toCanonicalJSON produces deterministic output', () => {
    const ctx1 = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'command',
      resource: { type: 'command', name: 'npm' },
      operation: 'exec',
      safeParams: { argCount: 1 },
      policyVersion: 'v1',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const ctx2 = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'command',
      resource: { type: 'command', name: 'npm' },
      operation: 'exec',
      safeParams: { argCount: 1 },
      policyVersion: 'v1',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    assert.strictEqual(ctx1.toCanonicalJSON(), ctx2.toCanonicalJSON());
    assert.strictEqual(ctx1.hash(), ctx2.hash());
  });

  test('fromCanonicalJSON restores context', () => {
    const original = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'command',
      resource: { type: 'command', name: 'npm' },
      operation: 'exec',
      safeParams: { argCount: 1 },
      policyVersion: 'v1',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const restored = ActionContext.fromCanonicalJSON(original.toCanonicalJSON());
    assert.strictEqual(restored.eventId, original.eventId);
    assert.strictEqual(restored.actionType, original.actionType);
    assert.strictEqual(restored.resource.name, original.resource.name);
  });

  test('buildActionContextFromEvent extracts safe metadata', () => {
    const event = {
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      payload: {
        tool: 'npm',
        argCount: 3,
        outputSize: 1024,
        outputType: 'text',
      },
    };

    const ctx = buildActionContextFromEvent(event, {
      workspaceRoot: '/workspace',
      policyVersion: 'v1',
    });

    assert.strictEqual(ctx.eventId, 'evt-1');
    assert.strictEqual(ctx.actionType, 'tool.start');
    assert.strictEqual(ctx.resourceType, 'command');
    assert.strictEqual(ctx.resource.name, 'npm');
    assert.strictEqual(ctx.safeParams.argCount, 3);
    assert.strictEqual(ctx.safeParams.outputSize, 1024);
    assert.strictEqual(ctx.originalDecision, DECISION_NEEDS_REVIEW);
  });

  test('isActionContextComplete validates required fields', () => {
    const complete = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'command',
      resource: { type: 'command', name: 'npm' },
      operation: 'exec',
      safeParams: {},
      policyVersion: 'v1',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });
    assert.ok(isActionContextComplete(complete));

    const incomplete = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: '',
      resourceType: '',
      resource: null,
      operation: '',
      safeParams: {},
      policyVersion: 'v1',
      originalDecision: DECISION_NEEDS_REVIEW,
      originalReason: 'Incomplete',
    });
    assert.ok(!isActionContextComplete(incomplete));
  });
});

// ---------- End-to-End ActionContext Flow Tests ----------

describe('ActionContext End-to-End', () => {
  test('Core IPC → SQLite → ActionContext → Replay → Counterfactual replay', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();
    const core = new KavachCore({
      workspaceRoot: '/workspace',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;
    core.start();

    try {
      // 1. Start session (simulating Kilo plugin connecting)
      const session = await core.ipcServer.handler('startSession', {
        sessionId: 'e2e-session',
        actorType: 'agent',
        actorId: 'test-agent',
      });
      assert.strictEqual(session.status, 'started');

      // 2. Kilo tool.execute.before hook fires → Core ingests event
      const ingestResult = await core.ipcServer.handler('ingestEvent', {
        sessionId: 'e2e-session',
        eventType: 'tool.start',
        eventId: 'e2e-evt-1',
        actorType: 'agent',
        actorId: 'test-agent',
        payload: {
          operation: 'write',
          path: '/workspace/src/file.ts',
          argCount: 1,
        },
        timestampNs: 1000,
      });
      assert.strictEqual(ingestResult.status, 'inserted');

      // 3. Retrieve event from SQLite
      const events = await core.ipcServer.handler('getEvents', { sessionId: 'e2e-session' });
      assert.strictEqual(events.events.length, 1);
      const storedEvent = events.events[0];
      assert.strictEqual(storedEvent.event_id, ingestResult.eventId);
      assert.strictEqual(storedEvent.client_event_id, 'e2e-evt-1');
      assert.strictEqual(storedEvent.event_type, 'tool.start');

      // 4. Build ActionContext from stored event
      const actionCtx = buildActionContextFromEvent(storedEvent, {
        workspaceRoot: '/workspace',
        policyVersion: 'default',
      });
      assert.strictEqual(actionCtx.actionType, 'tool.start');
      assert.strictEqual(actionCtx.resourceType, 'path');
      assert.strictEqual(actionCtx.resource.value, '/workspace/src/file.ts');
      assert.strictEqual(actionCtx.operation, 'write');
      assert.strictEqual(actionCtx.safeParams.argCount, 1);
      assert.strictEqual(actionCtx.originalDecision, DECISION_NEEDS_REVIEW);

      // 5. Replay under alternative policy
      const replayEngine = new ReplayEngine({
        workspaceRoot: '/workspace',
      });

      // Register original policy (allows npm exec)
      replayEngine.registerPolicy('default', {
        policies: [{
          capabilities: ['cmd.exec'],
          allow: [{ pattern: 'npm' }],
          deny: [],
        }],
        requireApproval: [],
      });

      // Register stricter alternative policy (denies npm)
      replayEngine.registerPolicy('strict', {
        policies: [{
          capabilities: ['cmd.exec'],
          allow: [],
          deny: [{ pattern: 'npm' }],
        }],
        requireApproval: [],
      });

      const replayResult = replayEngine.replayAction(actionCtx, 'strict');

      // 6. Verify replay result
      assert.strictEqual(replayResult.eventId, ingestResult.eventId);
      assert.strictEqual(replayResult.originalDecision, DECISION_NEEDS_REVIEW);
      assert.strictEqual(replayResult.alternativeDecision, DECISION_DENY);
      assert.ok(replayResult.changed);
      assert.strictEqual(replayResult.changeType, 'newly-denied');

      // 7. Verify original event unchanged in SQLite
      const eventsAgain = await core.ipcServer.handler('getEvents', { sessionId: 'e2e-session' });
      assert.strictEqual(eventsAgain.events[0].event_id, ingestResult.eventId);
      assert.strictEqual(eventsAgain.events[0].event_type, 'tool.start');

      // 8. Verify chain integrity
      const chain = await core.ipcServer.handler('verifyChain', { sessionId: 'e2e-session' });
      assert.strictEqual(chain.valid, true);

    } finally {
      core.stop();
      cleanup(dbPath);
      cleanup(socketPath);
    }
  });

  test('End-to-end: ALLOW → DENY counterfactual through full pipeline', async () => {
    const dbPath = makeTestDb();
    const socketPath = makeTestSocket();
    const core = new KavachCore({
      workspaceRoot: '/workspace',
      dbPath,
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: SYNTHETIC_PSK,
    });
    core.ipcServer.socketPath = socketPath;
    core.start();

    try {
      const sessionId = 'e2e-session-2';
      await core.ipcServer.handler('startSession', { sessionId, actorType: 'agent', actorId: 'test-agent' });

      // Ingest an ALLOW decision for writing to src/
      await core.ipcServer.handler('ingestEvent', {
        sessionId,
        eventType: 'tool.start',
        eventId: 'e2e-evt-2',
        actorType: 'agent',
        actorId: 'test-agent',
        payload: {
          tool: 'write',
          operation: 'write',
          path: '/workspace/src/config.ts',
          argCount: 1,
          decision: 'ALLOW',
          reason: 'Path in allowlist',
        },
        timestampNs: 2000,
      });

      // Build ActionContext
      const events = await core.ipcServer.handler('getEvents', { sessionId });
      const actionCtx = buildActionContextFromEvent(events.events[0], {
        workspaceRoot: '/workspace',
        policyVersion: 'default',
      });
      assert.strictEqual(actionCtx.originalDecision, DECISION_ALLOW);

      // Replay under stricter policy
      const replayEngine = new ReplayEngine({ workspaceRoot: '/workspace' });
      replayEngine.registerPolicy('default', {
        policies: [{
          capabilities: ['fs.write'],
          allow: [{ pattern: '/workspace/src/**' }],
          deny: [],
        }],
        requireApproval: [],
      });
      replayEngine.registerPolicy('strict', {
        policies: [{
          capabilities: ['fs.write'],
          allow: [],
          deny: [{ pattern: '/workspace/**' }],
        }],
        requireApproval: [],
      });

      const result = replayEngine.replayAction(actionCtx, 'strict');
      assert.strictEqual(result.originalDecision, DECISION_ALLOW);
      assert.strictEqual(result.alternativeDecision, DECISION_DENY);
      assert.strictEqual(result.changeType, 'newly-denied');

    } finally {
      core.stop();
      cleanup(dbPath);
      cleanup(socketPath);
    }
  });

  describe('ReplayEngine', () => {
    test('replay ALLOW -> DENY under stricter policy', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    // Register original policy (allows fs.write to src)
    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    // Register alternative policy (denies all fs.write)
    engine.registerPolicy('strict', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [],
        deny: [{ pattern: '/workspace/**' }],
      }],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'path',
      resource: { type: 'path', value: '/workspace/src/file.ts' },
      operation: 'write',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const result = engine.replayAction(action, 'strict');

    assert.ok(result.changed);
    assert.strictEqual(result.originalDecision, DECISION_ALLOW);
    assert.strictEqual(result.alternativeDecision, DECISION_DENY);
    assert.strictEqual(result.changeType, 'newly-denied');
    assert.strictEqual(result.uncertainty, 'low');
  });

  test('replay DENY -> ALLOW under permissive policy', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [],
        deny: [{ pattern: '/workspace/**' }],
      }],
      requireApproval: [],
    });

    engine.registerPolicy('permissive', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'path',
      resource: { type: 'path', value: '/workspace/src/file.ts' },
      operation: 'write',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_DENY,
      originalReason: 'Denied',
    });

    const result = engine.replayAction(action, 'permissive');

    assert.ok(result.changed);
    assert.strictEqual(result.originalDecision, DECISION_DENY);
    assert.strictEqual(result.alternativeDecision, DECISION_ALLOW);
    assert.strictEqual(result.changeType, 'newly-allowed');
  });

  test('replay unchanged policy decisions', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    engine.registerPolicy('same', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'path',
      resource: { type: 'path', value: '/workspace/src/file.ts' },
      operation: 'write',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const result = engine.replayAction(action, 'same');

    assert.ok(!result.changed);
    assert.strictEqual(result.changeType, 'unchanged');
    assert.strictEqual(result.alternativeDecision, DECISION_ALLOW);
  });

  test('replay marks incomplete context as NEEDS_REVIEW', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: '',
      resourceType: '',
      resource: null,
      operation: '',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const result = engine.replayAction(action, 'default');

    assert.strictEqual(result.alternativeDecision, DECISION_NEEDS_REVIEW);
    assert.ok(result.missingContext.length > 0);
    assert.strictEqual(result.uncertainty, 'high');
  });

  test('replay session produces summary', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    engine.registerPolicy('strict', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [],
        deny: [{ pattern: '/workspace/**' }],
      }],
      requireApproval: [],
    });

    const events = [
      {
        eventId: 'evt-1',
        sessionId: 'session-1',
        actorType: 'agent',
        actorId: 'agent-1',
        eventType: 'tool.start',
        timestampNs: 1000,
        payload: { tool: 'write', operation: 'write', path: '/workspace/src/file.ts', argCount: 1 },
      },
      {
        eventId: 'evt-2',
        sessionId: 'session-1',
        actorType: 'agent',
        actorId: 'agent-1',
        eventType: 'tool.start',
        timestampNs: 2000,
        payload: { tool: 'delete', operation: 'delete', path: '/workspace/src/old.ts', argCount: 1 },
      },
    ];

    const result = engine.replaySession('session-1', events, 'strict', 'default');

    assert.strictEqual(result.summary.totalActions, 2);
    assert.ok(result.summary.changedCount > 0);
    assert.ok(result.results.length === 2);
    // Both should be newly-denied under strict policy
    assert.ok(result.results.every(r => r.changed));
    assert.ok(result.results.every(r => r.changeType === 'newly-denied'));
  });

  test('replay is deterministic', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    engine.registerPolicy('strict', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [],
        deny: [{ pattern: '/workspace/**' }],
      }],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'path',
      resource: { type: 'path', value: '/workspace/src/file.ts' },
      operation: 'write',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    const verification = engine.verifyDeterminism(action, 'strict', 5);
    assert.ok(verification.deterministic);
    assert.strictEqual(verification.iterations, 5);
  });

  test('replay does not modify original event history', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [{ pattern: '/workspace/src/**' }],
        deny: [],
      }],
      requireApproval: [],
    });

    engine.registerPolicy('strict', {
      policies: [{
        capabilities: ['fs.write'],
        allow: [],
        deny: [{ pattern: '/workspace/**' }],
      }],
      requireApproval: [],
    });

    const originalEvent = {
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      eventType: 'tool.start',
      timestampNs: 1000,
      payload: { tool: 'write', operation: 'write', path: '/workspace/src/file.ts', argCount: 1, decision: 'ALLOW' },
    };

    const originalStr = JSON.stringify(originalEvent);

    const ctx = buildActionContextFromEvent(originalEvent, {
      workspaceRoot: '/workspace',
      policyVersion: 'default',
    });

    engine.replayAction(ctx, 'strict');

    // Original event should be unchanged
    assert.strictEqual(JSON.stringify(originalEvent), originalStr);
    // Original decision should still be ALLOW
    assert.strictEqual(ctx.originalDecision, DECISION_ALLOW);
  });

  test('replay results stored separately from original history', () => {
    const engine = new ReplayEngine({
      workspaceRoot: '/workspace',
    });

    engine.registerPolicy('default', {
      policies: [],
      requireApproval: [],
    });

    engine.registerPolicy('strict', {
      policies: [],
      requireApproval: [],
    });

    const action = new ActionContext({
      eventId: 'evt-1',
      sessionId: 'session-1',
      actorType: 'agent',
      actorId: 'agent-1',
      actionType: 'tool.call',
      resourceType: 'command',
      resource: { type: 'command', name: 'npm' },
      operation: 'exec',
      safeParams: {},
      policyVersion: 'default',
      originalDecision: DECISION_ALLOW,
      originalReason: 'Allowed',
    });

    engine.replayAction(action, 'strict');

    const results = engine.getReplayResults('session-1');
    assert.strictEqual(results.length, 1);
    assert.strictEqual(results[0].eventId, 'evt-1');

    // Clearing replay results for one session doesn't affect others
    engine.clearReplayResults('session-1');
    assert.strictEqual(engine.getReplayResults('session-1').length, 0);
  });
});
});
});
