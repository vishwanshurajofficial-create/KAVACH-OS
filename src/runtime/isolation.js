'use strict';

// Isolation backend interface.
//
// One implementation exists in this phase: macOS Seatbelt. The interface is
// written so a second platform can be added without touching the supervisor, and
// so a backend has to state what it actually guarantees rather than imply it.
//
// A backend prepares and describes isolation. It does not spawn: process
// creation stays with the Core (Phase G3), and the supervisor drives it.

import { buildLaunchCommand, EXIT_NOT_ENFORCED, EXIT_AGENT_UNREADABLE } from '../native/kavach-launch.js';
import { buildProfile, isAvailable } from '../native/kavach-sandbox.js';

export const ISOLATION_INTERFACE_VERSION = 'kavach.isolation/v1';

export function createSeatbeltBackend({ sandboxExec } = {}) {
  return Object.freeze({
    id: 'macos-seatbelt',
    version: '1.0.0',
    interfaceVersion: ISOLATION_INTERFACE_VERSION,
    platform: 'darwin',

    available() {
      return isAvailable();
    },

    // Validates the protected-root set and produces the enforced plan for one
    // executable. Throws rather than returning a degraded plan: there is no
    // "unsandboxed" result from this function.
    prepare({ executable, args = [], protectedRoots, readOnlyRoots } = {}) {
      const plan = buildLaunchCommand({ kiloPath: executable, args, protectedRoots, readOnlyRoots, sandboxExec });
      return {
        backendId: 'macos-seatbelt',
        profile: plan.profile,
        protectedRoots: plan.roots,
        readOnlyRoots: plan.readOnlyRoots,
        command: plan.command,
        args: plan.args,
        executable: plan.kiloPath,
        runtimeArgs: plan.kiloArgs,
      };
    },

    // Behavioural check used by the launcher: the plan carries a canary that the
    // kernel must refuse. Reported here so a caller can assert the capability
    // existed rather than assume it.
    guarantees() {
      return {
        processInheritance: true,        // Seatbelt applies at fork/exec, measured in H0/H3
        protectedReadDenied: true,       // file-read-data on protected roots
        protectedMetadataDenied: true,   // file-read-metadata
        protectedWriteDenied: true,      // file-write-* (create/modify/rename/unlink)
        launchClientDenied: true,        // /usr/bin/open, osascript, launchctl
        defaultDeny: false,              // allow-default plus targeted denies
        childEscapeProof: false,         // closed client set, not a proof of no other primitive
        externalProcessContained: false, // Stage 2E/F1: LaunchServices can start a reader outside the profile
        sameUidIsolation: false,         // Stage 2E/A3: one uid owns the state, so mode/ownership is not a boundary
        deprecated: true,                // Seatbelt is unmaintained on current macOS
      };
    },

    exitCodeMeaning(code) {
      if (code === EXIT_NOT_ENFORCED) return 'isolation-not-enforced';
      if (code === EXIT_AGENT_UNREADABLE) return 'agent-unreadable-inside-profile';
      return null;
    },

    // A profile can be built for these roots, or it cannot. Used by the
    // supervisor before it will call it "prepared".
    profileFor(protectedRoots) {
      return buildProfile(protectedRoots);
    },
  });
}
