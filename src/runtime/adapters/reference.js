'use strict';

// The reference runtime: a synthetic agent that shares nothing with Kilo.
//
// It exists to prove the contract is not a Kilo-shaped wrapper. It is an
// ordinary Node script that speaks the capability protocol over managed IPC v2;
// it imports no Kilo package, no Kilo plugin and no Kilo-specific protocol.
//
// The adapter is still only a declaration. It says where the executable is and
// what it claims; it cannot grant, decide, or name a session.

import { defineAdapter } from './base.js';
import { COMPAT_LEVELS } from '../contract.js';

export const REFERENCE_ADAPTER_ID = 'kavach.reference';

export function createReferenceAdapter({ agentPath, nodePath = process.execPath } = {}) {
  if (typeof agentPath !== 'string' || agentPath.length === 0) {
    throw new Error('createReferenceAdapter requires the reference agent path');
  }
  return defineAdapter({
    id: REFERENCE_ADAPTER_ID,
    version: '1.0.0',
    kind: 'synthetic-agent',
    capabilities: ['fs.read'],
    declared: COMPAT_LEVELS.L1,
    // Resolved lazily so an adapter can be defined on a machine where the
    // runtime is absent; the supervisor is what turns that into a CLOSED state.
    resolveExecutable: () => nodePath,
    launchArgs: () => [agentPath],
    requires: ['managed-ipc-v2', 'seatbelt'],
    diagnostics: () => ({ node: process.version, agentPath }),
  });
}
