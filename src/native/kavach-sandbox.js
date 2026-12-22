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
// That is closed by denying the launch clients themselves (open, osascript,
// launchctl): the pivot needs one of them to leave the profile, and the agent
// cannot execute them. Measured in test/launchservices-escape.test.js
// and on every managed-proof run.
//
// shortcut: this is a closed set of entry points, not a proof that no other
// out-of-profile execution primitive exists. The durable answer is a separate
// execution identity that cannot read the roots at all, which needs an admin
// account; a default-deny profile breaks Kilo and is not applied here.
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

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

export function isAvailable() {
  return process.platform === 'darwin' && fs.existsSync(SANDBOX_EXEC);
}

export function buildProfile(protectedRoots) {
  if (!Array.isArray(protectedRoots) || protectedRoots.length === 0) {
    throw new Error('buildProfile requires at least one protected root');
  }

  const rules = protectedRoots.map((root) => {
    // Seatbelt matches resolved paths: /tmp/x never matches a rule written for
    // /private/tmp/x, so the rule has to name the real path or it silently
    // protects nothing.
    const real = fs.realpathSync(root);
    if (/["\\]/.test(real)) {
      throw new Error(`unsupported character in protected root: ${real}`);
    }
    // Writes matter as much as reads: a protected root that the agent can
    // replace, rename or unlink is not protected, and the helper it authenticates
    // the Core with lives in one of these roots.
    return `(deny file-read-data file-read-metadata file-write* (subpath "${real}"))`;
  });

  // LaunchServices and job-submission clients: each of these can hand work to a
  // process that never inherits this profile.
  const launchClients = ['/usr/bin/open', '/usr/bin/osascript', '/bin/launchctl']
    .map((binary) => `(deny process-exec (literal "${binary}"))`);

  return ['(version 1)', '(allow default)', ...rules, ...launchClients].join('\n');
}

export function sandboxedArgv({ command, args = [], protectedRoots }) {
  return {
    command: SANDBOX_EXEC,
    args: ['-p', buildProfile(protectedRoots), command, ...args],
  };
}
