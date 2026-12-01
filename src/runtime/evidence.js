'use strict';

// Runtime-independent evidence metadata.
//
// This is a projection, not a schema change: it produces the payload keys for the
// existing Flight Recorder, whose hash chain and serialisation are untouched. All
// keys are flat because the recorder's canonicalizer keeps only top-level fields;
// nesting would silently drop attribution.

import { CONTRACT_VERSION } from './contract.js';

export function runtimeEvidenceMetadata({
  adapter, session, identity, operation, resource, decision, code, result,
  requestId, eventSeq,
} = {}) {
  return {
    contractVersion: CONTRACT_VERSION,
    // Core-assigned values only. `adapter` comes from the launch record the Core
    // wrote, not from anything the agent sent.
    sessionId: session?.sessionId ?? null,
    actorId: session?.actorId ?? null,
    adapterId: adapter?.id ?? session?.runtime?.id ?? null,
    adapterVersion: adapter?.version ?? session?.runtime?.version ?? null,
    // Kernel-reported process identity, resolved by the Core.
    peerPid: identity?.pid ?? null,
    peerUid: identity?.uid ?? null,
    peerStart: identity?.start ?? null,
    // What was asked for, and what the Core decided.
    operation: operation ?? null,
    resourceType: resource?.type ?? null,
    resourceValue: resource?.value ?? null,
    decision: decision ?? null,
    code: code ?? null,
    result: result ?? null,
    requestId: requestId ?? null,
    evidenceEventSeq: eventSeq ?? null,
  };
}

export function isAttributable(metadata) {
  return Boolean(metadata)
    && typeof metadata.sessionId === 'string' && metadata.sessionId.length > 0
    && typeof metadata.adapterId === 'string' && metadata.adapterId.length > 0
    && typeof metadata.operation === 'string' && metadata.operation.length > 0
    && typeof metadata.peerPid === 'number';
}

// Attribution rules a runtime cannot satisfy by claiming them: these are the
// fields the Core owns, and an event missing one is not attributable evidence.
export const REQUIRED_ATTRIBUTION = Object.freeze([
  'sessionId', 'actorId', 'adapterId', 'adapterVersion', 'operation', 'decision', 'requestId',
]);
