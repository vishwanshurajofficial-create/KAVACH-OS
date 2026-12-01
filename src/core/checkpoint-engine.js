'use strict';

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { guardKavachDir } from './kavach-home.js';
import path from 'node:path';
import crypto from 'node:crypto';

const CHECKPOINT_ROOT = process.env.KAVACH_CHECKPOINT_ROOT ||
  path.join(os.homedir(), '.kavach', 'git', 'checkpoints.bare');

const DEFAULT_EXCLUSIONS = [
  '**/.env',
  '**/.env.*',
  '**/.env.local',
  '**/.env.*.local',
  '**/id_rsa',
  '**/id_rsa.pub',
  '**/id_ecdsa',
  '**/id_ecdsa.pub',
  '**/id_ed25519',
  '**/id_ed25519.pub',
  '**/*.pem',
  '**/*.key',
  '**/credentials.json',
  '**/credentials.yaml',
  '**/credentials.yml',
  '**/secrets.json',
  '**/secrets.yaml',
  '**/secrets.yml',
  '**/.aws/credentials',
  '**/.aws/config',
  '**/.netrc',
  '**/.git-credentials',
  '**/service-account.json',
  '**/service_account.json',
];

// High-confidence secret patterns (best-effort, not perfect)
const SECRET_PATTERNS = [
  { name: 'AWS access key', pattern: /AKIA[0-9A-Z]{16}/ },
  { name: 'GitHub token', pattern: /gh[ps]_[A-Za-z0-9]{36}/ },
  { name: 'Private key header', pattern: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'JWT token', pattern: /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/ },
  { name: 'Generic API key (high entropy)', pattern: /[a-zA-Z0-9_-]{40,}/ },
];

function computeFileHash(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function globToRegExp(pattern) {
  const normalized = String(pattern).replace(/\\/g, '/');
  let source = '^';

  for (let i = 0; i < normalized.length; i++) {
    const char = normalized[i];

    if (char === '*') {
      if (normalized[i + 1] === '*') {
        i++;

        if (normalized[i + 1] === '/') {
          source += '(?:.*/)*';
          i++;
        } else {
          source += '.*';
        }
      } else {
        source += '[^/]*';
      }

      continue;
    }

    if (char === '?') {
      source += '[^/]';
      continue;
    }

    source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }

  return new RegExp(source + '$');
}

function matchesExclusion(filePath, exclusions, basePath) {
  const absoluteBase = path.resolve(basePath);
  const absoluteFile = path.resolve(filePath);

  const relPath = path.relative(absoluteBase, absoluteFile)
    .split(path.sep)
    .join('/');

  // Never match paths outside the workspace.
  if (
    relPath === '..' ||
    relPath.startsWith('../') ||
    path.isAbsolute(relPath)
  ) {
    return false;
  }

  return exclusions.some(pattern => globToRegExp(pattern).test(relPath));
}

function scanForSecrets(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    for (const { name, pattern } of SECRET_PATTERNS) {
      if (pattern.test(content)) {
        findings.push(name);
      }
    }
    return findings;
  } catch (_) {
    return [];
  }
}

// Every git invocation goes through argv, never a shell string.
//
// The checkpoint label and the checkpoint id are operator input today, but they
// are also the first thing an adapter would ever pass through, and this process
// runs outside the agent's sandbox - a shell metacharacter here would be code
// execution with the Core's own file access. execFileSync has no shell, so a
// quote in a label is a character in a label.
function execSyncFn(command, args, options) {
  return execFileSync(command, args, options);
}

export class CheckpointEngine {
  constructor(options = {}) {
    this.checkpointRoot = options.checkpointRoot || CHECKPOINT_ROOT;
    this.projectId = options.projectId || path.basename(process.cwd());
    this.exclusions = options.exclusions || [...DEFAULT_EXCLUSIONS];
    this.bareRepoInitialized = false;
    // Injectable functions for testing
    this.copyFileFn = options.copyFileFn;
    this.execFileSyncFn = options.execFileSyncFn;
  }

  init() {
    if (!fs.existsSync(this.checkpointRoot)) {
      guardKavachDir(this.checkpointRoot, 'checkpoint root');
      fs.mkdirSync(path.dirname(this.checkpointRoot), { recursive: true, mode: 0o700 });
      execSyncFn('git', ['init', '--bare', this.checkpointRoot], {
        stdio: 'pipe',
        env: { ...process.env, GIT_CONFIG_COUNT: '0' },
      });
    }
    this.bareRepoInitialized = true;
  }

  isInitialized() {
    return this.bareRepoInitialized;
  }

copyWorkspace(workspacePath, worktreeRoot, exclusions) {
    const includedFiles = [];
    const excludedFiles = [];
    const failedFiles = [];
    const secretFindings = [];

    // Canonicalize the workspace root so macOS aliases such as
    // /var/... and /private/var/... cannot misclassify internal links.
    const realWorkspacePath = fs.realpathSync(workspacePath);

    const isWithinWorkspace = (targetPath) => {
      const relative = path.relative(realWorkspacePath, targetPath);
      return relative === '' ||
        (relative !== '..' &&
          !relative.startsWith('..' + path.sep) &&
          !path.isAbsolute(relative));
    };

    // Allow injecting a custom copy function for deterministic testing
    const copyFileFn = this.copyFileFn || fs.copyFileSync;

    const copyRecursive = (dir, relDir = '') => {
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (_) {
        // Cannot read directory (e.g., permission denied) - skip it
        if (!relDir) {
          throw new Error(`Cannot read directory: ${dir}`);
        }
        excludedFiles.push({ path: relDir, reason: 'read failed', error: 'EACCES' });
        return;
      }
      for (const entry of entries) {
        const srcPath = path.join(dir, entry.name);
        let relPath = path.join(relDir, entry.name);

        // Skip .git directory
        if (entry.name === '.git') continue;

        // Check exclusions
        if (matchesExclusion(srcPath, exclusions, workspacePath)) {
          excludedFiles.push(relPath);
          if (entry.isFile()) {
            const findings = scanForSecrets(srcPath);
            if (findings.length > 0) {
              secretFindings.push({ path: relPath, patterns: findings });
            }
          }
          continue;
        }

        if (entry.isDirectory()) {
          copyRecursive(srcPath, relPath);
        } else if (entry.isFile()) {
          const targetPath = path.join(worktreeRoot, relPath);
          fs.mkdirSync(path.dirname(targetPath), { recursive: true });
          try {
            // Use injected copy function for testability
            const copyFileFn = this.copyFileFn || fs.copyFileSync;
            copyFileFn(srcPath, targetPath);
            const mode = fs.statSync(srcPath).mode;
            fs.chmodSync(targetPath, mode & 0o777);
            includedFiles.push(relPath);
          } catch (err) {
            // Skip files that cannot be copied (e.g., broken symlinks, permission errors)
            failedFiles.push({ path: relPath, reason: 'copy failed', error: err?.code });
            excludedFiles.push(relPath);
          }
        } else if (entry.isSymbolicLink()) {
          // Handle symlinks - preserve the link without following external targets
          try {
            const realPath = fs.realpathSync(srcPath);
            // Check canonical symlink target containment.
            if (!isWithinWorkspace(realPath)) {
              excludedFiles.push(relPath + ' (symlink to external)');
              continue;
            }

            // Check the resolved target against workspace-relative exclusions.
            if (matchesExclusion(realPath, exclusions, realWorkspacePath)) {
              excludedFiles.push(relPath + ' (symlink to excluded)');
              continue;
            }
            // Symlink points within workspace - recreate the link
            const linkTarget = fs.readlinkSync(srcPath);
            const targetPath = path.join(worktreeRoot, relPath);
            fs.mkdirSync(path.dirname(targetPath), { recursive: true });
            fs.symlinkSync(linkTarget, targetPath);
            includedFiles.push(relPath);
          } catch (_) {
            // Broken symlink (target doesn't exist) - preserve the link itself
            const linkTarget = fs.readlinkSync(srcPath);
            const targetPath = path.join(worktreeRoot, relPath);
            fs.mkdirSync(path.dirname(targetPath), { recursive: true });
            try {
              fs.symlinkSync(linkTarget, targetPath);
            } catch (_) {
              // If we can't recreate the symlink, exclude it
              excludedFiles.push(relPath + ' (broken symlink)');
            }
            includedFiles.push(relPath);
          }
        }
      }
    };

    copyRecursive(workspacePath);

    return { includedFiles, excludedFiles, failedFiles, secretFindings };
  }

  createCheckpoint(options = {}) {
    if (!this.bareRepoInitialized) {
      this.init();
    }

    const label = options.label || `checkpoint-${Date.now()}`;
    const workspacePath = options.workspacePath || process.cwd();
    const exclusions = options.exclusions || this.exclusions;
    const includeUntracked = options.includeUntracked !== false;

    const checkpointId = crypto.randomBytes(16).toString('hex');
    const timestamp = new Date().toISOString();

    // Create a temporary worktree for staging
    const worktreeRoot = path.join(os.tmpdir(), `kavach-checkpoint-${checkpointId}`);
    if (fs.existsSync(worktreeRoot)) {
      fs.rmSync(worktreeRoot, { recursive: true, force: true });
    }
    fs.mkdirSync(worktreeRoot, { recursive: true, mode: 0o700 });

    // Initialize worktree git repo
    execSyncFn('git', ['init'], {
      cwd: worktreeRoot,
      stdio: 'pipe',
      env: { ...process.env, GIT_CONFIG_COUNT: '0' },
    });

    // Copy workspace files to worktree, applying exclusions
    const { includedFiles, excludedFiles, failedFiles, secretFindings } = this.copyWorkspace(
      workspacePath,
      worktreeRoot,
      exclusions
    );

    // If there are failed files, abort the checkpoint creation
    if (failedFiles.length > 0) {
      // Cleanup worktree
      fs.rmSync(worktreeRoot, { recursive: true, force: true });
      return {
        id: checkpointId,
        label,
        commitHash: '',
        treeHash: '',
        timestamp,
        includedFiles,
        excludedFiles,
        failedFiles,
        secretFindings,
        status: 'incomplete',
        metadata: null,
      };
    }

    // Stage files using GIT_INDEX_FILE (separate index)
    const gitIndexFile = path.join(worktreeRoot, '.git', 'index-temp');
    const gitEnv = {
      ...process.env,
      GIT_INDEX_FILE: gitIndexFile,
      GIT_CONFIG_COUNT: '0',
    };

    // Remove everything from index first, then add only included files
    try {
      execFileSync('git', ['rm', '--cached', '-r', '--ignore-unmatch', '.'], {
        cwd: worktreeRoot,
        stdio: 'pipe',
        env: gitEnv,
      });
    } catch (_) {
      // Ignore errors on first commit
    }

    if (includedFiles.length > 0) {
      // Stage all included files (force add to override ignore rules)
      for (const relPath of includedFiles) {
        execFileSync('git', ['add', '-f', relPath], {
          cwd: worktreeRoot,
          stdio: 'pipe',
          env: gitEnv,
        });
      }
    }

    // Get tree hash before commit
    let treeHash = '';
    try {
      treeHash = execFileSync('git', ['write-tree'], {
        cwd: worktreeRoot,
        stdio: 'pipe',
        env: gitEnv,
      }).toString().trim();
    } catch (_) {
      treeHash = '';
    }

    // Commit in worktree (creates local main branch)
    const commitMessage = `kavach checkpoint: ${label}\n\nProject: ${this.projectId}\nTimestamp: ${timestamp}\nIncluded: ${includedFiles.length} files\nExcluded: ${excludedFiles.length} files`;
    let commitHash = '';
    try {
      const execFileSyncFn = this.execFileSyncFn || execFileSync;
      execFileSyncFn('git', ['commit', '-m', commitMessage, '--allow-empty'], {
        cwd: worktreeRoot,
        stdio: 'pipe',
        env: {
          ...gitEnv,
          GIT_AUTHOR_NAME: 'KAVACH',
          GIT_AUTHOR_EMAIL: 'kavach@local',
          GIT_COMMITTER_NAME: 'KAVACH',
          GIT_COMMITTER_EMAIL: 'kavach@local',
        },
      });
      commitHash = execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: worktreeRoot,
        stdio: 'pipe',
        env: gitEnv,
      }).toString().trim();
    } catch (err) {
      // Cleanup
      fs.rmSync(worktreeRoot, { recursive: true, force: true });
      throw new Error(`Checkpoint commit failed: ${err.message}`);
    }

    // Add bare repo as remote and push (force push to handle re-checkpointing)
    execSyncFn('git', ['remote', 'add', 'origin', this.checkpointRoot], {
      cwd: worktreeRoot,
      stdio: 'pipe',
      env: gitEnv,
    });
    execSyncFn('git', ['push', 'origin', 'HEAD:main', '--force'], {
      cwd: worktreeRoot,
      stdio: 'pipe',
      env: gitEnv,
    });

    // Tag the commit
    const tagName = `kavach/${label}`;
    execSyncFn('git', ['tag', tagName, commitHash], {
      cwd: worktreeRoot,
      stdio: 'pipe',
      env: gitEnv,
    });
    execSyncFn('git', ['push', 'origin', tagName, '--force'], {
      cwd: worktreeRoot,
      stdio: 'pipe',
      env: gitEnv,
    });

    // Cleanup worktree
    fs.rmSync(worktreeRoot, { recursive: true, force: true });

    // Store metadata
    const metadata = {
      id: checkpointId,
      label,
      projectId: this.projectId,
      timestamp,
      commitHash,
      treeHash,
      workspacePath,
      includedFiles,
      excludedFiles,
      secretFindings,
      exclusionPatterns: exclusions,
    };

    const metadataPath = path.join(this.checkpointRoot, 'metadata', `${checkpointId}.json`);
    fs.mkdirSync(path.dirname(metadataPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(metadataPath, JSON.stringify(metadata, null, 2), { mode: 0o600 });

    return {
      id: checkpointId,
      label,
      commitHash,
      treeHash,
      timestamp,
      includedFiles,
      excludedFiles,
      failedFiles,
      secretFindings,
      status: failedFiles.length > 0 ? 'incomplete' : 'success',
      metadata,
      includedCount: includedFiles.length,
      excludedCount: excludedFiles.length,
    };
  }

  listCheckpoints() {
    if (!this.bareRepoInitialized) {
      return [];
    }

    const metadataDir = path.join(this.checkpointRoot, 'metadata');
    if (!fs.existsSync(metadataDir)) {
      return [];
    }

    const files = fs.readdirSync(metadataDir).filter(f => f.endsWith('.json'));
    const checkpoints = [];

    for (const file of files) {
      try {
        const metadata = JSON.parse(fs.readFileSync(path.join(metadataDir, file), 'utf8'));
        checkpoints.push({
          id: metadata.id,
          label: metadata.label,
          timestamp: metadata.timestamp,
          commitHash: metadata.commitHash,
          projectId: metadata.projectId,
          includedCount: metadata.includedFiles?.length || 0,
          excludedCount: metadata.excludedFiles?.length || 0,
        });
      } catch (_) {
        // Skip invalid metadata files
      }
    }

    // Sort by timestamp descending
    checkpoints.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    return checkpoints;
  }

  inspectCheckpoint(checkpointId) {
    const metadataPath = path.join(this.checkpointRoot, 'metadata', `${checkpointId}.json`);
    if (!fs.existsSync(metadataPath)) {
      throw new Error(`Checkpoint not found: ${checkpointId}`);
    }

    const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));

    // Get commit details from bare repo
    let commitDetails = {};
    try {
      const logOutput = execSyncFn('git', ['log', '-1', '--format=%H%n%s%n%an%n%ae%n%ad', metadata.commitHash], {
        cwd: this.checkpointRoot,
        stdio: 'pipe',
      }).toString().trim();
      const lines = logOutput.split('\n');
      commitDetails = {
        hash: lines[0],
        subject: lines[1],
        authorName: lines[2],
        authorEmail: lines[3],
        authorDate: lines[4],
      };
    } catch (_) {}

    return {
      ...metadata,
      commitDetails,
    };
  }

  diffCheckpoints(checkpointId1, checkpointId2) {
    const meta1 = this.inspectCheckpoint(checkpointId1);
    const meta2 = this.inspectCheckpoint(checkpointId2);

    let diffOutput = '';
    try {
      diffOutput = execSyncFn('git', ['diff', meta1.commitHash, meta2.commitHash, '--stat'], {
        cwd: this.checkpointRoot,
        stdio: 'pipe',
      }).toString().trim();
    } catch (_) {
      diffOutput = 'Unable to compute diff';
    }

    return {
      checkpoint1: { id: checkpointId1, commitHash: meta1.commitHash },
      checkpoint2: { id: checkpointId2, commitHash: meta2.commitHash },
      diff: diffOutput,
    };
  }

  restoreCheckpoint(checkpointId, destination) {
    const metadata = this.inspectCheckpoint(checkpointId);

    // Refuse dangerous destination paths
    const absDest = path.resolve(destination);
    const homeDir = os.homedir();
    const dangerousPaths = [homeDir, path.join(homeDir, '.ssh'), path.join(homeDir, '.kavach')];
    if (dangerousPaths.some(dp => absDest === dp || absDest.startsWith(dp + path.sep))) {
      throw new Error(`Refusing to restore to dangerous path: ${absDest}`);
    }

    // Refuse to overwrite existing non-empty destination
    if (fs.existsSync(absDest)) {
      const entries = fs.readdirSync(absDest);
      if (entries.length > 0) {
        throw new Error(`Destination ${absDest} is not empty. Refusing to overwrite.`);
      }
    }

    // Create worktree from bare repo at the commit
    fs.mkdirSync(absDest, { recursive: true, mode: 0o700 });

    const worktreePath = path.join(os.tmpdir(), `kavach-restore-${checkpointId}`);
    if (fs.existsSync(worktreePath)) {
      fs.rmSync(worktreePath, { recursive: true, force: true });
    }

    execSyncFn('git', ['init'], {
      cwd: absDest,
      stdio: 'pipe',
      env: { ...process.env, GIT_CONFIG_COUNT: '0' },
    });

    // Add bare repo as remote, fetch, and checkout
    execSyncFn('git', ['remote', 'add', 'origin', this.checkpointRoot], {
      cwd: absDest,
      stdio: 'pipe',
    });
    execSyncFn('git', ['fetch', 'origin'], {
      cwd: absDest,
      stdio: 'pipe',
    });
    execSyncFn('git', ['checkout', '-b', `restore-${checkpointId}`, metadata.commitHash], {
      cwd: absDest,
      stdio: 'pipe',
    });

    // Verify restored tree
    const restoredTreeHash = execFileSync('git', ['write-tree'], {
      cwd: absDest,
      stdio: 'pipe',
      env: { ...process.env, GIT_CONFIG_COUNT: '0' },
    }).toString().trim();

    const treeMatch = restoredTreeHash === metadata.treeHash;

    // Cleanup temp worktree
    if (fs.existsSync(worktreePath)) {
      fs.rmSync(worktreePath, { recursive: true, force: true });
    }

    return {
      checkpointId,
      destination: absDest,
      commitHash: metadata.commitHash,
      treeHash: metadata.treeHash,
      restoredTreeHash,
      treeMatch,
includedFiles: metadata.includedFiles,
      excludedFiles: metadata.excludedFiles,
      secretFindings: metadata.secretFindings,
    };
  }
}
export { DEFAULT_EXCLUSIONS, SECRET_PATTERNS };
