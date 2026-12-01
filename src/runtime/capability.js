'use strict';

// Client and server shapes for the capability protocol. The wire method is
// `capability` on the existing managed IPC v2 channel, so authentication, the
// per-connection MAC, the strictly increasing sequence and replay resistance are
// the transport's job and are not re-implemented here.
//
// Nothing in this file decides anything: buildCapabilityRequest is what a runtime
// sends, capabilityResult is what the Core returns.

import { CONTRACT_VERSION, RESULT_STATUS, parseCapabilityRequest } from './contract.js';

export function buildCapabilityRequest({ requestId, operation, resource, params } = {}) {
  // Validate before sending so a malformed request is a local error rather than
  // a rejected frame, and so a caller cannot smuggle identity fields by accident.
  const parsed = parseCapabilityRequest({ requestId, operation, resource, params });
  if (!parsed.ok) {
    const err = new Error(`${parsed.code}: ${parsed.reason}`);
    err.code = parsed.code;
    throw err;
  }
  return { contractVersion: CONTRACT_VERSION, ...parsed.request };
}

export function isCapabilityRequest(value) {
  return Boolean(value) && typeof value === 'object' && typeof value.operation === 'string';
}

export function capabilityResult({
  requestId = null, status, code = 'OK', reason = null,
  operation = null, resource = null, bytes = null, content = null, evidence = null,
} = {}) {
  const result = {
    contractVersion: CONTRACT_VERSION,
    requestId,
    status,
    code,
    reason,
    operation,
    resource,
    bytes,
    evidence,
  };
  // Content is attached only to an allowed read. A denial that carried bytes
  // would be a leak with a denial label on it.
  if (status === RESULT_STATUS.ALLOW && content !== null) result.content = content;
  return result;
}
