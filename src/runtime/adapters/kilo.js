'use strict';

// Kilo, admitted as the first adapter rather than as the architecture.
//
// Nothing here re-implements Kilo integration: executable resolution, the attach
// refusal and the sandbox launcher are the existing shipped functions, and the
// managed plugin is untouched. The adapter tells the contract what Kilo is, what
// it can be asked to do, and what it cannot.
//
// What this file may do: discover the executable, validate its version, declare
// argv, translate a Kilo tool request into a capability request, report which
// integration features are proven, and answer diagnostics.
//
// What it may never do: decide anything. There is no policy, no ALLOW, no
// session, no secret and no environment trust here - the adapter cannot grant a
// byte, and `defineAdapter` refuses the members that would look like it could.
//
// Desktop is declared NO-GO rather than unsupported-by-omission, because Phase H3
// measured why: Chromium's sandbox cannot nest inside the Seatbelt profile, and
// the vendor app exposes no attach mode for a Core-managed backend.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { defineAdapter } from './base.js';
import { CAPABILITY_OPERATIONS, COMPAT_LEVELS } from '../contract.js';
import { resolveKiloPath, assertLaunchableArgs } from '../../native/kavach-launch.js';

export const KILO_ADAPTER_ID = 'kilo';

// The measured baseline. Kilo 7.8.27 is what Phase F/G/H3 and the managed-session
// proof run against; an older major is refused rather than launched and hoped for.
export const KILO_MIN_MAJOR = 7;

// Kilo's own vocabulary, mapped onto the contract. A tool that is not here is not
// translated: an unmapped tool is reported as unsupported instead of being
// guessed at, because a guess is how a mediation gap becomes an escape.
const TOOL_CAPABILITIES = Object.freeze({
  kavach_fs_read: CAPABILITY_OPERATIONS.FS_READ,
  read: CAPABILITY_OPERATIONS.FS_READ,
});

// The integration features this adapter claims, each with the evidence that
// backs it. Nothing in this list is a guess: an unproven feature is absent.
const INTEGRATION_FEATURES = Object.freeze([
  {
    id: 'managed-ipc-v2',
    proven: true,
    evidence: 'test/ipc-trust.test.js, scripts/kilo-managed-session-proof.js',
  },
  {
    id: 'seatbelt-profile',
    proven: true,
    evidence: 'scripts/kavach-boundary-proof.js, scripts/kilo-managed-session-proof.js',
  },
  {
    id: 'capability-mediation',
    proven: true,
    evidence: 'kavach_fs_read through ReadBroker contract mode; scripts/kilo-managed-session-proof.js',
  },
  {
    id: 'tool-allowlist',
    proven: true,
    evidence: 'scripts/kilo-capability-probe.js (measured on 7.8.27)',
  },
  {
    id: 'desktop-embedding',
    proven: false,
    reason: 'Phase H3 NO-GO: nested sandbox_init refused; no vendor attach mode',
  },
  {
    id: 'attach-to-existing-server',
    proven: false,
    reason: 'no vendor attach mode exists (measured in H3: zero KILO_SERVER_URL-style hits)',
  },
  {
    id: 'independent-process-isolation',
    proven: false,
    reason: 'Stage 2E: a native LaunchServices call starts an out-of-profile reader, and same-UID access to state remains',
  },
]);

function parseVersion(text) {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(String(text || ''));
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]), raw: match[0] };
}

export function createKiloAdapter({ kiloPath, minMajor = KILO_MIN_MAJOR, versionRunner } = {}) {
  // Injected only so a test can drive version handling without a real binary.
  const runVersion = versionRunner || ((executable) => execFileSync(
    executable, ['--version'], { encoding: 'utf8', timeout: 5000 },
  ));

  return defineAdapter({
    id: KILO_ADAPTER_ID,
    version: '1.0.0',
    kind: 'coding-agent',
    capabilities: [CAPABILITY_OPERATIONS.FS_READ],
    declared: COMPAT_LEVELS.L1,
    resolveExecutable: () => resolveKiloPath(kiloPath),
    launchArgs: (args = []) => assertLaunchableArgs(args),

    // Runs between DISCOVERED and POLICY_BOUND, before anything is prepared or
    // spawned. A failure closes the run with the code, so an incompatible Kilo is
    // refused out loud instead of launched and discovered later.
    validateRuntime: () => {
      let executable;
      try {
        executable = resolveKiloPath(kiloPath);
      } catch (err) {
        return { ok: false, code: 'KILO_EXECUTABLE_NOT_FOUND', reason: err.message };
      }
      let output;
      try {
        output = runVersion(executable);
      } catch (err) {
        return { ok: false, code: 'KILO_VERSION_UNREADABLE', reason: `could not run ${executable} --version: ${err.message}` };
      }
      const version = parseVersion(output);
      if (!version) {
        return { ok: false, code: 'KILO_VERSION_UNREADABLE', reason: `unrecognised version output: ${String(output).trim().slice(0, 80)}` };
      }
      if (version.major < minMajor) {
        return {
          ok: false,
          code: 'KILO_VERSION_UNSUPPORTED',
          reason: `Kilo ${version.raw} is older than the supported major ${minMajor}`,
        };
      }
      return { ok: true, version: version.raw, executable };
    },

    // Translation, not authorization: the request still has to survive the
    // contract validator and the Core's policy, containment and openat checks.
    translateToolRequest: ({ tool, args = {} } = {}) => {
      const operation = TOOL_CAPABILITIES[tool];
      if (!operation) {
        return { ok: false, code: 'UNSUPPORTED_CAPABILITY', reason: `tool "${String(tool)}" has no capability translation` };
      }
      if (typeof args.path !== 'string' || args.path.length === 0) {
        return { ok: false, code: 'MALFORMED_RESOURCE', reason: 'tool call carries no path' };
      }
      return { ok: true, operation, resource: { type: 'path', value: args.path } };
    },

    supportedCapabilities: () => [...Object.values(TOOL_CAPABILITIES)].filter((v, i, a) => a.indexOf(v) === i),
    integrationFeatures: () => INTEGRATION_FEATURES.map((f) => ({ ...f })),

    desktop: {
      declared: COMPAT_LEVELS.L2,
      status: 'NO_GO',
      reason: 'Phase H3: nested sandbox_init is refused by the kernel, so the app only runs with Chromium\'s sandbox disabled; no attach mode exists for a Core-managed backend',
      evidence: 'proofs/phase-h3/H3-DESKTOP-INTEGRATION-REPORT.md',
    },

    diagnostics: () => {
      try {
        const executable = resolveKiloPath(kiloPath);
        const version = parseVersion(runVersion(executable));
        return {
          executable,
          version: version ? version.raw : null,
          minMajor,
          capabilities: [...Object.values(TOOL_CAPABILITIES)],
          features: INTEGRATION_FEATURES.map((f) => ({ id: f.id, proven: f.proven })),
        };
      } catch (err) {
        return { error: err.message };
      }
    },
  });
}

// Whether the declared executable is a real, executable file. Kept here as a
// plain query so discovery can be reported without preparing anything.
export function describeInstalledKilo({ kiloPath } = {}) {
  try {
    const executable = resolveKiloPath(kiloPath);
    const stat = fs.statSync(executable);
    return { found: true, executable, size: stat.size, dir: path.dirname(executable) };
  } catch (err) {
    return { found: false, error: err.message };
  }
}
