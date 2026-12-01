'use strict';

// Operating-system boundary for the agent process.
//
// This is not a KAVACH decision and does not run in the agent's address space:
// the kernel refuses reads of the protected roots, so no tool, child process,
// symlink or native API can reach them no matter what the agent chooses to run.
// The Core process, which is started outside this profile, remains the only
// reader, and it only reads after an authoritative ALLOW.
//
// Scope is one-way by design: everything except the protected roots stays
// available, so Kilo still works. It is not a general jail.
//
// Seatbelt applies per process, so a LaunchServices launch could ask a helper
// outside this profile to read a protected root. The demonstrated pivot
// (`open -a`) went through /usr/bin/open, which talks to launchd and is not
// constrained by any rule that applies to this profile.
//
// Denying the launch clients (open, osascript, launchctl) closes the *tool*,
// not the *mechanism*. Measured in proofs/phase-sr2/seatbelt-pivot-proof.mjs:
//
//   - `open -a`, a case-varied path and a copied copy of `open` are all refused;
//   - a program that asks LaunchServices directly, without executing any denied
//     path, still starts the app and the app still reads the protected root.
//
// So against an adversary that can compile, this profile does not keep the root
// unreadable. It is a boundary against a compromised-but-not-adversarial agent,
// and saying otherwise would be a claim the profile cannot carry. Stage 2E shows
// that denying selected LaunchServices service names does not close the native
// pivot; only a blanket (deny mach-lookup) blocks the launch, and that needs an
// allowlist validated against a real agent workload before it can ship - see
// PHASE-SR2-CONTAINMENT-ADR.md. Nothing here was weakened to gain compatibility.
//
// shortcut: the durable answer remains a separate execution identity that cannot
// read the roots at all (or App Sandbox per agent), which needs an administrator
// to create the account. A default-deny profile is not applied here.
//
// Evaluated for the same job and not used here:
//   - App Sandbox: a sandboxed app is confined by its own entitlements, but the
//     helper `open` starts is not one of ours and would not be sandboxed; it
//     also cannot be applied to Kilo without re-signing it.
//   - XPC helper: the proven transport (see the APP-SANDBOX-XPC proof) gives a
//     mediated read to a client that does not hold the bytes, which is exactly
//     what the Core already does over a unix socket. It does not stop a process
//     that can read the file directly, so it is not an escape fix.
//   - Separate execution identity: the only complete answer (a uid that cannot
//     read the roots), and the only one that needs an administrator to create
//     the account and the group. Not applied.
//
// Seatbelt itself is deprecated and unmaintained; it is still present and
// enforced on macOS 27.0.x (verified in scripts/kilo-managed-session-proof.js).
// The durable replacement is an App Sandbox + XPC helper (not built here).

import fs from 'node:fs';
import path from 'node:path';

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

export function isAvailable() {
  return process.platform === 'darwin' && fs.existsSync(SANDBOX_EXEC);
}

export function buildProfile(protectedRoots, execDenyRoots = [], readOnlyRoots = []) {
  if (!Array.isArray(protectedRoots) || protectedRoots.length === 0) {
    throw new Error('buildProfile requires at least one protected root');
  }
  if (!Array.isArray(execDenyRoots)) {
    throw new Error('execDenyRoots must be an array');
  }
  if (!Array.isArray(readOnlyRoots)) {
    throw new Error('readOnlyRoots must be an array');
  }

  const realRoot = (root) => {
    // Seatbelt matches resolved paths: /tmp/x never matches a rule written for
    // /private/tmp/x, so the rule has to name the real path or it silently
    // protects nothing.
    const real = fs.realpathSync(root);
    if (/["\\]/.test(real)) {
      throw new Error(`unsupported character in protected root: ${real}`);
    }
    return real;
  };

  const rules = protectedRoots.map((root) => {
    const real = realRoot(root);
    // Writes matter as much as reads: a protected root that the agent can
    // replace, rename or unlink is not protected, and the helper it authenticates
    // the Core with lives in one of these roots.
    return `(deny file-read-data file-read-metadata file-write* (subpath "${real}"))`;
  });

  // Executing a binary from protected state would let the agent run the Core's
  // admitted helper under the agent's own credentials. The helper is not a
  // content read: the execute permission is the boundary.
  const noExec = execDenyRoots.map((root) => `(deny process-exec (subpath "${realRoot(root)}"))`);

  // A staged client is readable and executable, but never writable. The rule is
  // separate from the protected-root rule on purpose: the agent must still be
  // able to run the hook and MCP bridge from the stage.
  const noWrite = readOnlyRoots.map((root) => `(deny file-write* (subpath "${realRoot(root)}"))`);

  // LaunchServices and job-submission clients: each of these can hand work to a
  // process that never inherits this profile.
  const launchClients = ['/usr/bin/open', '/usr/bin/osascript', '/bin/launchctl']
    .map((binary) => `(deny process-exec (literal "${binary}"))`);

  return ['(version 1)', '(allow default)', ...rules, ...noWrite, ...noExec, ...launchClients].join('\n');
}

// A subpath deny does not protect an ancestor directory. Renaming a writable
// ancestor moves the protected root to a new pathname, which the literal rule
// no longer matches. Report that instead of claiming the root is stable.
export function unstableAncestors(protectedRoot) {
  const real = fs.realpathSync(protectedRoot);
  const unstable = [];
  let ancestor = path.dirname(real);
  while (ancestor !== path.dirname(ancestor)) {
    try {
      fs.accessSync(path.dirname(ancestor), fs.constants.W_OK);
      unstable.push(ancestor);
    } catch (_) { /* not writable by this identity */ }
    ancestor = path.dirname(ancestor);
  }
  return unstable;
}

export function sandboxedArgv({ command, args = [], protectedRoots }) {
  return {
    command: SANDBOX_EXEC,
    args: ['-p', buildProfile(protectedRoots), command, ...args],
  };
}
