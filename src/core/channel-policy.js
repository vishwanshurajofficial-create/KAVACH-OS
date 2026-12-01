'use strict';

// What a legacy (psK bearer) connection is allowed to ask for.
//
// The managed channel authenticates a process; the psK authenticates anyone who
// read a file. That is enough to run compatibility queries and to record
// telemetry into a session the caller named itself. It is not enough to read
// protected content, to write into a managed session's evidence, or to create a
// privileged session - those require the managed channel, where the Core knows
// which process is asking.
//
// Reachable over legacy only when the classification says so. Anything not in
// this table is refused, so a method added later is closed until it is
// classified on purpose.

export const CLASS_PROTECTED_READ = 'protected-read';
export const CLASS_PRIVILEGED = 'privileged';
export const CLASS_EVIDENCE = 'evidence';
export const CLASS_EVIDENCE_READ = 'evidence-read';
export const CLASS_COMPATIBILITY = 'compatibility';
export const CLASS_LAUNCH = 'launch';

export const METHOD_CLASS = {
  health: CLASS_COMPATIBILITY,
  evaluatePolicy: CLASS_COMPATIBILITY,
  startSession: CLASS_EVIDENCE,
  ingestEvent: CLASS_EVIDENCE,
  verifyChain: CLASS_EVIDENCE_READ,
  getEvents: CLASS_EVIDENCE_READ,
  countEvents: CLASS_EVIDENCE_READ,
  getHead: CLASS_EVIDENCE_READ,
  readProtected: CLASS_PROTECTED_READ,
  // The runtime-independent shape of the same gate. Classified explicitly so it
  // is refused on the legacy channel for the same reason readProtected is.
  capability: CLASS_PROTECTED_READ,
  // Registration by pid is gone: the Core creates the process itself, so the
  // launcher cannot name a pid. This method stays refused on every channel and
  // exists only for an embedding process to bind a session it already owns.
  registerManagedSession: CLASS_PRIVILEGED,
  // Starting an agent is what the launcher credential is for. The client sends
  // a command, never a pid; the Core spawns it inside the profile and binds the
  // session to the child it created.
  launchAgent: CLASS_LAUNCH,
};

// Returns null when the legacy connection may proceed, or {code, reason} when
// it may not. `sessionIds` is the set of Core-assigned managed sessions.
export function legacyDecision(method, params = {}, sessionIds = new Set()) {
  const kind = METHOD_CLASS[method];
  if (!kind) {
    return { code: 'KAVACH_LEGACY_DENIED', reason: `method ${method} is not available over the legacy channel` };
  }

  if (kind === CLASS_PROTECTED_READ) {
    return {
      code: 'KAVACH_LEGACY_DENIED',
      reason: 'protected reads require a managed session: the psK identifies a key, not a process',
    };
  }

  if (kind === CLASS_PRIVILEGED) {
    return {
      code: 'KAVACH_LEGACY_DENIED',
      reason: `${method} is a launch operation and is not available over the legacy channel`,
    };
  }

  if (kind === CLASS_LAUNCH) return null;

  if (kind === CLASS_EVIDENCE || kind === CLASS_EVIDENCE_READ) {
    const sessionId = params.sessionId;
    if (typeof sessionId === 'string' && sessionIds.has(sessionId)) {
      return {
        code: 'KAVACH_LEGACY_DENIED',
        reason: `${method} on a managed session requires that session's own connection`,
      };
    }
  }

  return null;
}
