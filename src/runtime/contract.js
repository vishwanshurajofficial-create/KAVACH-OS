'use strict';

// The versioned runtime contract. Deliberately data and validation only: this
// module cannot grant anything, and nothing here knows what Kilo is.
//
// The contract exists so a new agent runtime can be integrated by describing it,
// not by adding another security system. It carries three fixed laws:
//   1. identity is derived by the Core from the connection; a request that tries
//      to supply it is rejected, not ignored;
//   2. an unclassified operation is refused rather than defaulted;
//   3. a compatibility level is never claimed higher than the evidence proves.

export const CONTRACT_VERSION = 'kavach.runtime/v1';
export const CONTRACT_MAJOR = 1;

// Supervisor lifecycle. Order matters: READY is unreachable without every
// security transition before it, and CLOSED is reachable from any of them.
export const SUPERVISOR_STATES = Object.freeze([
  'DISCOVERED',
  'VALIDATED',
  'POLICY_BOUND',
  'ISOLATION_PREPARED',
  'LAUNCHED',
  'PEER_VERIFIED',
  'READY',
  'STOPPING',
  'CLOSED',
]);

export const STATE_TRANSITIONS = Object.freeze({
  DISCOVERED: ['VALIDATED', 'CLOSED'],
  VALIDATED: ['POLICY_BOUND', 'CLOSED'],
  POLICY_BOUND: ['ISOLATION_PREPARED', 'CLOSED'],
  ISOLATION_PREPARED: ['LAUNCHED', 'CLOSED'],
  LAUNCHED: ['PEER_VERIFIED', 'CLOSED'],
  PEER_VERIFIED: ['READY', 'CLOSED'],
  READY: ['STOPPING', 'CLOSED'],
  STOPPING: ['CLOSED'],
  CLOSED: [],
});

export const COMPAT_LEVELS = Object.freeze({
  UNSUPPORTED: 'L0-none',
  L0: 'L0',
  L1: 'L1',
  L2: 'L2',
});

export const COMPAT_MEANING = Object.freeze({
  L0: 'managed process: launched by the Core inside the isolation backend and verified',
  L1: 'managed agent with demonstrated capability mediation',
  L2: 'managed desktop with a demonstrated managed backend',
});

// The runtime-independent operation set. An operation not listed here is
// refused: this table is the whole surface, not a sample of it.
export const CAPABILITY_OPERATIONS = Object.freeze({
  FS_READ: 'fs.read',
  // Tool permission, not a read. A runtime asks "may I run this tool at all?"
  // and the Core answers from policy. There is no content and no resource to
  // read: a PermissionDecision is the entire result.
  TOOL_EXEC: 'tool.exec',
});

// Which resource each operation takes. Keeping this explicit is what stops a new
// operation from inheriting a path-shaped resource it has no business taking.
export const OPERATION_RESOURCES = Object.freeze({
  'fs.read': ['path'],
  'tool.exec': ['command'],
});

// A tool name, not a command line: no shell metacharacters, no spaces, bounded.
const TOOL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

// Transport-level and policy-level result codes. These are what a runtime sees;
// they are stable across adapters so a new agent does not invent its own words.
export const RESULT_STATUS = Object.freeze({
  ALLOW: 'ALLOW',
  DENY: 'DENY',
  FAILED: 'FAILED',
});

export const RESULT_CODES = Object.freeze({
  OK: 'OK',
  POLICY_DENIED: 'POLICY_DENIED',
  OUTSIDE_ROOT: 'OUTSIDE_ROOT',
  ENOENT: 'ENOENT',
  MALFORMED_RESOURCE: 'MALFORMED_RESOURCE',
  IDENTITY_NOT_ACCEPTED: 'IDENTITY_NOT_ACCEPTED',
  UNKNOWN_OPERATION: 'UNKNOWN_OPERATION',
  MALFORMED_REQUEST: 'MALFORMED_REQUEST',
  CONTRACT_MISMATCH: 'CONTRACT_MISMATCH',
  CONTRACT_VERSION_UNSUPPORTED: 'CONTRACT_VERSION_UNSUPPORTED',
  EVIDENCE_UNAVAILABLE: 'EVIDENCE_UNAVAILABLE',
});

// Fields a runtime must never be able to supply. Identity comes from the
// Core-managed connection; accepting these would let a process name itself.
export const IDENTITY_FIELDS = Object.freeze([
  'sessionId', 'session', 'actorId', 'actorType', 'actor',
  'pid', 'ppid', 'peerPid', 'peerStart', 'start', 'uid', 'peerUid',
  'identity', 'peerIdentity',
]);

const REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function holdsIdentity(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 4) return null;
  for (const field of IDENTITY_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(value, field)) return field;
  }
  for (const nested of Object.values(value)) {
    const found = holdsIdentity(nested, depth + 1);
    if (found) return found;
  }
  return null;
}

// Validates a capability request and returns a normalised copy. Returns
// {ok:false, code, reason} instead of throwing so the caller can answer with a
// protocol-level denial rather than an internal error.
export function parseCapabilityRequest(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: RESULT_CODES.MALFORMED_REQUEST, reason: 'request must be an object' };
  }
  const supplied = holdsIdentity(input);
  if (supplied) {
    return {
      ok: false,
      code: RESULT_CODES.IDENTITY_NOT_ACCEPTED,
      reason: `identity field "${supplied}" is derived by the Core and may not be supplied`,
    };
  }

  // A versioned contract: a request that names a version this Core does not
  // implement is refused rather than read with v1 assumptions. An absent version
  // means v1, which is what the authenticated transport already implies.
  if (input.contractVersion !== undefined && input.contractVersion !== CONTRACT_VERSION) {
    return {
      ok: false,
      code: RESULT_CODES.CONTRACT_VERSION_UNSUPPORTED,
      reason: `contract version ${String(input.contractVersion)} is not ${CONTRACT_VERSION}`,
    };
  }

  const { requestId, operation, resource, params } = input;
  if (typeof requestId !== 'string' || !REQUEST_ID.test(requestId)) {
    return { ok: false, code: RESULT_CODES.MALFORMED_REQUEST, reason: 'requestId must be 1-128 chars of [A-Za-z0-9._:-]' };
  }
  if (typeof operation !== 'string' || !Object.values(CAPABILITY_OPERATIONS).includes(operation)) {
    return { ok: false, code: RESULT_CODES.UNKNOWN_OPERATION, reason: `operation is not in the contract: ${String(operation)}` };
  }
  if (!resource || typeof resource !== 'object' || Array.isArray(resource)) {
    return { ok: false, code: RESULT_CODES.MALFORMED_RESOURCE, reason: 'resource must be an object' };
  }
  const accepted = OPERATION_RESOURCES[operation] || [];
  if (!accepted.includes(resource.type)) {
    return {
      ok: false,
      code: RESULT_CODES.MALFORMED_RESOURCE,
      reason: `${operation} takes a resource of type ${accepted.join('|')}, not ${String(resource.type)}`,
    };
  }
  if (typeof resource.value !== 'string' || resource.value.length === 0 || resource.value.includes('\0')) {
    return { ok: false, code: RESULT_CODES.MALFORMED_RESOURCE, reason: 'resource.value must be a non-empty string' };
  }
  if (operation === CAPABILITY_OPERATIONS.TOOL_EXEC && !TOOL_NAME.test(resource.value)) {
    return {
      ok: false,
      code: RESULT_CODES.MALFORMED_RESOURCE,
      reason: 'a tool resource names one tool, not a command line',
    };
  }
  if (params !== undefined && (params === null || typeof params !== 'object' || Array.isArray(params))) {
    return { ok: false, code: RESULT_CODES.MALFORMED_REQUEST, reason: 'params must be an object when present' };
  }

  return {
    ok: true,
    request: {
      requestId,
      operation,
      resource: { type: resource.type, value: resource.value },
      params: params ? { ...params } : {},
    },
  };
}

export function isKnownState(state) {
  return SUPERVISOR_STATES.includes(state);
}

export function canTransition(from, to) {
  return Array.isArray(STATE_TRANSITIONS[from]) && STATE_TRANSITIONS[from].includes(to);
}
