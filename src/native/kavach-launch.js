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
import { buildProfile, isAvailable } from './kavach-sandbox.js';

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

export function assertLaunchableArgs(args = []) {
  const offending = args.find((arg) => ATTACH_ARGS.has(arg) || ATTACH_ARGS.has(path.basename(String(arg))));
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
    return real;
  });
}

export function buildLaunchCommand({ kiloPath, args = [], protectedRoots, sandboxExec = SANDBOX_EXEC }) {
  const resolvedKilo = resolveKiloPath(kiloPath);
  const roots = assertProtectedRoots(protectedRoots);
  assertLaunchableArgs(args);

  const profile = buildProfile(roots);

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
  sandboxExec,
  stdio = ['ignore', 'pipe', 'pipe'],
} = {}) {
  if (!sandboxExec && !isAvailable()) {
    throw new Error('sandbox-exec is unavailable: refusing to start an unprotected session');
  }

  const plan = buildLaunchCommand({ kiloPath, args, protectedRoots, sandboxExec });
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
