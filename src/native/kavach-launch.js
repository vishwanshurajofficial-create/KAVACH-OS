'use strict';

// Managed launch: put the real agent binary inside the Seatbelt profile.
//
// The sandbox is applied by the kernel to the process we spawn, and every
// descendant inherits it, so `kilo run`, `kilo serve` and anything they fork are
// covered by construction rather than by cooperation.
//
// Verification is behavioural. A canary runs in the direct parent of Kilo,
// after the profile is applied and before exec: if a protected root is still
// stat-able, the profile is not in force and the launch aborts. No environment
// variable is consulted for that decision - env is passed through to Kilo and
// anything in it can be forged by the agent.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { buildProfile, isAvailable, unstableAncestors } from './kavach-sandbox.js';

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

// Exit codes the wrapper uses before Kilo is ever exec'd.
const EXIT_NOT_ENFORCED = 97;
const EXIT_AGENT_UNREADABLE = 98;

const KILO_CANDIDATES = [
  '/Applications/Kilo.app/Contents/Resources/kilo/darwin-arm64/bin/kilo',
  path.join(os.homedir(), '.kilo', 'bin', 'kilo'),
  '/opt/homebrew/bin/kilo',
  '/usr/local/bin/kilo',
];

// `kilo attach <url>` runs tools on a server this launcher did not start, which
// is precisely the unprotected case. We cannot prove a foreign process is
// sandboxed, so we refuse instead of guessing.
const ATTACH_ARGS = new Set(['attach', '--attach', '--url', '--server', '--server-url']);

function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function resolveKiloPath(explicit) {
  const candidates = explicit ? [explicit] : KILO_CANDIDATES;
  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch (_) { /* try the next one */ }
  }
  throw new Error(`Kilo executable not found. Tried: ${candidates.join(', ')}`);
}

// What can be required of a launch binary before it runs with the Core's own
// privileges: that it is a real executable no other account could have written.
//
// This does not decide *what* may run - the adapter declares the runtime, and an
// operator may point --kilo at their own build. It refuses the one case where no
// integrity claim exists at all: a group/world-writable file, or one owned by a
// different uid. A launch credential that can name `/tmp/evil` is a launch
// credential that can be turned into someone else's code.
export function assertAgentBinaryIntegrity(resolvedPath, { uid } = {}) {
  const real = fs.realpathSync(resolvedPath);
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw new Error(`agent binary is not a regular file: ${real}`);
  if ((stat.mode & 0o111) === 0) throw new Error(`agent binary is not executable: ${real}`);
  if ((stat.mode & 0o022) !== 0) {
    throw new Error(`agent binary is group/world writable (mode ${(stat.mode & 0o777).toString(8)}): ${real}`);
  }
  const ownUid = typeof uid === 'number' ? uid
    : (typeof process.getuid === 'function' ? process.getuid() : stat.uid);
  if (stat.uid !== ownUid && stat.uid !== 0) {
    throw new Error(`agent binary is owned by uid ${stat.uid}, not ${ownUid} or root: ${real}`);
  }
  // The file can be perfect and still be replaced through any writable
  // directory on the path it is resolved by, so every ancestor holds the same
  // line (F4). A writable parent lets someone swap the file; a writable
  // grandparent lets them swap the parent. World-writable is always refused.
  // Group-writable is refused when the user owns the directory (a build tree
  // they made); /Applications is root-owned and group-writable by admin, which
  // is the platform's install boundary, not this check's to overturn.
  for (let dir = path.dirname(real); ; dir = path.dirname(dir)) {
    const dirStat = fs.statSync(dir);
    const groupWriteMatters = (dirStat.mode & 0o020) !== 0 && dirStat.uid === ownUid;
    if ((dirStat.mode & 0o002) !== 0 || groupWriteMatters) {
      throw new Error(`agent binary directory is group/world writable (mode ${(dirStat.mode & 0o777).toString(8)}): ${dir}`);
    }
    if (dirStat.uid !== ownUid && dirStat.uid !== 0) {
      throw new Error(`agent binary directory is owned by uid ${dirStat.uid}, not ${ownUid} or root: ${dir}`);
    }
    if (path.dirname(dir) === dir) break;
  }
  return real;
}

// The flag name, whether it arrives as `--server` or `--server=https://...`.
// Matching whole tokens only let the equals form through, which is the same
// operation the guard exists to refuse.
function flagName(arg) {
  const raw = String(arg);
  // Split the value off first: a URL value contains '/' and would otherwise be
  // reduced to its last segment before the '=' is even looked at.
  const eq = raw.indexOf('=');
  const flag = eq === -1 ? raw : raw.slice(0, eq);
  return path.basename(flag);
}

export function assertLaunchableArgs(args = []) {
  const offending = args.find((arg) => ATTACH_ARGS.has(String(arg))
    || ATTACH_ARGS.has(path.basename(String(arg)))
    || ATTACH_ARGS.has(flagName(arg)));
  if (offending) {
    throw new Error(
      `refusing to launch: "${offending}" would attach to a Kilo process this launcher did not sandbox. `
      + 'Start a managed session instead.'
    );
  }
  return args;
}

export function assertProtectedRoots(roots) {
  if (!Array.isArray(roots) || roots.length === 0) {
    throw new Error('at least one --protect directory is required');
  }
  return roots.map((root) => {
    const real = fs.realpathSync(root);
    if (!fs.statSync(real).isDirectory()) {
      throw new Error(`protected root is not a directory: ${real}`);
    }
    const unstable = unstableAncestors(real);
    if (unstable.length > 0) {
      process.emitWarning(
        `protected root ${real} is renameable through writable ancestor ${unstable[0]}; `
        + 'the profile denies the root, not that ancestor',
        { code: 'KAVACH_ANCESTOR_INSTABILITY' },
      );
    }
    return real;
  });
}

export function buildLaunchCommand({ kiloPath, args = [], protectedRoots, execDenyRoots = [], readOnlyRoots = [], sandboxExec = SANDBOX_EXEC }) {
  const resolvedKilo = assertAgentBinaryIntegrity(resolveKiloPath(kiloPath));
  const roots = assertProtectedRoots(protectedRoots);
  assertLaunchableArgs(args);
  if (!Array.isArray(readOnlyRoots)) throw new Error('readOnlyRoots must be an array');
  const readOnly = readOnlyRoots.map((root) => {
    const real = fs.realpathSync(root);
    if (!fs.statSync(real).isDirectory()) throw new Error(`read-only root is not a directory: ${real}`);
    return real;
  });

  const profile = buildProfile(roots, execDenyRoots, readOnly);

  // Runs inside the profile, as the parent of the agent. `exec` keeps the PID,
  // so `ps` shows the agent binary and the tree never exists unsandboxed.
  const canaries = roots
    .map((root) => `[ -e ${shQuote(root)} ] && not_enforced ${shQuote(root)}`)
    .join('\n');
  const script = [
    'not_enforced() { printf "KAVACH: sandbox not enforced for %s\\n" "$1" >&2; exit 97; }',
    `[ -x ${shQuote(resolvedKilo)} ] || { printf "KAVACH: agent binary not readable inside the profile\\n" >&2; exit 98; }`,
    canaries,
    'exec "$@"',
  ].join('\n');

  return {
    command: sandboxExec,
    // After the script comes $0, then the real argv. `exec "$@"` runs exactly
    // what the caller asked for, so Kilo keeps its workspace, session and
    // provider flags untouched.
    args: ['-p', profile, '/bin/sh', '-c', script, 'kavach-launch', resolvedKilo, ...args],
    profile,
    roots,
    readOnlyRoots: readOnly,
    kiloPath: resolvedKilo,
    kiloArgs: args,
  };
}

export function describeLaunchExit(code) {
  if (code === EXIT_NOT_ENFORCED) {
    return 'sandbox not enforced: a protected root was still reachable inside the profile, so the agent was not started';
  }
  if (code === EXIT_AGENT_UNREADABLE) {
    return 'agent binary is not readable inside the profile, so the agent was not started';
  }
  return null;
}

export function launchKilo({
  kiloPath,
  args = [],
  cwd = process.cwd(),
  env = process.env,
  protectedRoots,
  readOnlyRoots,
  sandboxExec,
  stdio = ['ignore', 'pipe', 'pipe'],
} = {}) {
  if (!sandboxExec && !isAvailable()) {
    throw new Error('sandbox-exec is unavailable: refusing to start an unprotected session');
  }

  const plan = buildLaunchCommand({ kiloPath, args, protectedRoots, readOnlyRoots, sandboxExec });
  const child = spawn(plan.command, plan.args, { cwd, env, stdio });
  return { child, plan };
}

export function runKilo(options = {}) {
  const { child, plan } = launchKilo(options);
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (d) => { stdout += d; });
    child.stderr?.on('data', (d) => { stderr += d; });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({
      code,
      signal,
      stdout,
      stderr,
      pid: child.pid,
      plan,
      failure: describeLaunchExit(code),
    }));
  });
}

export { EXIT_NOT_ENFORCED, EXIT_AGENT_UNREADABLE, SANDBOX_EXEC };
