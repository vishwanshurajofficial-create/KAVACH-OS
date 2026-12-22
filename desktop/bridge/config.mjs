// Fixed path resolution for the desktop bridge.
//
// The renderer never supplies a path, an executable or an argument shape. Every
// location below is derived here, once, from the repository the bridge lives in
// plus a small allowlist of environment variables used by tests and the
// disposable audit instance.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(here, '..', '..');
export const DESKTOP_ROOT = path.resolve(here, '..');

function envPath(name) {
  const value = process.env[name];
  if (typeof value !== 'string' || value.length === 0) return null;
  if (value.includes('\0')) throw new Error(`${name} contains a NUL byte`);
  return path.resolve(value);
}

const CHECKOUT_CLI = path.join(REPO_ROOT, 'src', 'cli.js');

export const config = {
  host: '127.0.0.1',
  port: Number(process.env.KAVACH_UI_PORT || 8791),
  // Feature detection / tests may point at another copy of the CLI. The UI has
  // no control that writes this value.
  cliPath: envPath('KAVACH_UI_CLI') || CHECKOUT_CLI,
  nodePath: process.execPath,
  workspaceRoot: envPath('KAVACH_UI_WORKSPACE') || REPO_ROOT,
  // The CLI resolves ~/.kavach from HOME, so HOME stays untouched; the two
  // state paths that the CLI also honours by variable are mirrored here so the
  // bridge and the child can never disagree about which store is being read.
  home: envPath('KAVACH_HOME') || path.join(os.homedir(), '.kavach'),
  socketPath: envPath('KAVACH_IPC_SOCKET') || path.join(os.homedir(), '.kavach', 'kavach-core.sock'),
  dbPath: envPath('KAVACH_DB_PATH') || path.join(os.homedir(), '.kavach', 'events.db'),
  pskPath: envPath('KAVACH_PSK_PATH') || path.join(os.homedir(), '.kavach', 'ipc-psk'),
  evidenceRoot: envPath('KAVACH_EVIDENCE_ROOT') || path.join(os.homedir(), '.kavach', 'evidence'),
  checkpointRoot:
    envPath('KAVACH_CHECKPOINT_ROOT') || path.join(os.homedir(), '.kavach', 'git', 'checkpoints.bare'),
  // Named in the UI so a demo instance can never be mistaken for production.
  instanceLabel: process.env.KAVACH_UI_INSTANCE || 'local',
  allowedOrigins: new Set(
    (process.env.KAVACH_UI_ORIGINS || 'http://127.0.0.1:5273,http://localhost:5273')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean),
  ),
};

export function readPackageVersion() {
  try {
    const raw = fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8');
    return JSON.parse(raw).version || null;
  } catch {
    return null;
  }
}

export function readDesktopVersion() {
  try {
    const raw = fs.readFileSync(path.join(DESKTOP_ROOT, 'package.json'), 'utf8');
    return JSON.parse(raw).version || null;
  } catch {
    return null;
  }
}

function sameFile(a, b) {
  try {
    return fs.realpathSync(a) === fs.realpathSync(b);
  } catch {
    return path.resolve(a) === path.resolve(b);
  }
}

// Which CLI the bridge is actually running. `checkout` is the default
// repository executable; anything else was selected explicitly through
// KAVACH_UI_CLI (tests, feature detection, or a local snapshot).
export function cliSource(cliPath = config.cliPath) {
  return sameFile(cliPath, CHECKOUT_CLI) ? 'checkout' : 'override';
}

// The CLI has no `version` command, so the only truthful version is the one
// declared by the package manifest whose `bin` entry resolves to the selected
// executable. If no such manifest exists the version is unknown; borrowing this
// checkout's version for some other binary would be a false claim.
export function readCliPackage(cliPath = config.cliPath) {
  let directory = path.dirname(path.resolve(cliPath));
  for (let depth = 0; depth < 8; depth += 1) {
    const manifestPath = path.join(directory, 'package.json');
    try {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      const bins =
        typeof manifest.bin === 'string'
          ? [manifest.bin]
          : manifest.bin && typeof manifest.bin === 'object'
            ? Object.values(manifest.bin)
            : [];
      const ownsCli = bins.some(
        (entry) => typeof entry === 'string' && sameFile(path.resolve(directory, entry), cliPath),
      );
      if (ownsCli) {
        return {
          version:
            typeof manifest.version === 'string' && manifest.version.length > 0
              ? manifest.version
              : null,
          manifestPath,
        };
      }
    } catch {
      /* no readable manifest at this level; keep walking up */
    }
    const parent = path.dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  return { version: null, manifestPath: null };
}
