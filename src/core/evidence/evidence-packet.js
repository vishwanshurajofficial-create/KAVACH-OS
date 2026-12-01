'use strict';

import crypto from 'node:crypto';

export const EVIDENCE_SCHEMA = 'kavach.evidence.v1';

export function canonicalize(obj) {
  const topLevelKeys = Object.keys(obj).sort();
  const filtered = {};
  for (const key of topLevelKeys) {
    filtered[key] = obj[key];
  }
  return JSON.stringify(filtered);
}

export function computePacketDigest(packet) {
  const { packetDigest, createdAt, ...packetWithoutDigest } = packet;
  const canonical = canonicalize(packetWithoutDigest);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function createEvidencePacket({
  projectId,
  sourceId,
  sequenceStart,
  sequenceEnd,
  timestampStart,
  timestampEnd,
  eventCounts,
  chainHeadHash = null,
  simulatedDecision = null,
  metadata = {},
  createdAt = new Date().toISOString()
}) {
  const packet = {
    schema: EVIDENCE_SCHEMA,
    projectId,
    sourceId,
    sequenceRange: {
      start: sequenceStart,
      end: sequenceEnd
    },
    timestampRange: {
      start: timestampStart,
      end: timestampEnd
    },
    eventCounts,
    chainHeadHash,
    simulatedDecision,
    metadata,
    createdAt
  };

  packet.packetDigest = computePacketDigest(packet);

  return packet;
}

export function validateEvidencePacket(packet) {
  if (!packet || typeof packet !== 'object') {
    return { valid: false, error: 'Packet must be an object' };
  }
  if (packet.schema !== EVIDENCE_SCHEMA) {
    return { valid: false, error: `Invalid schema: expected ${EVIDENCE_SCHEMA}` };
  }
  if (!packet.projectId || typeof packet.projectId !== 'string') {
    return { valid: false, error: 'projectId is required' };
  }
  if (!packet.sourceId || typeof packet.sourceId !== 'string') {
    return { valid: false, error: 'sourceId is required' };
  }
  if (!packet.sequenceRange || typeof packet.sequenceRange.start !== 'number' || typeof packet.sequenceRange.end !== 'number') {
    return { valid: false, error: 'sequenceRange with numeric start/end required' };
  }
  if (!packet.timestampRange || typeof packet.timestampRange.start !== 'string' || typeof packet.timestampRange.end !== 'string') {
    return { valid: false, error: 'timestampRange with ISO string start/end required' };
  }
  if (!packet.eventCounts || typeof packet.eventCounts !== 'object') {
    return { valid: false, error: 'eventCounts object required' };
  }
  if (packet.simulatedDecision !== null && typeof packet.simulatedDecision !== 'object') {
    return { valid: false, error: 'simulatedDecision must be null or object' };
  }
  if (packet.chainHeadHash !== null && typeof packet.chainHeadHash !== 'string') {
    return { valid: false, error: 'chainHeadHash must be null or string' };
  }
  if (!packet.packetDigest || typeof packet.packetDigest !== 'string') {
    return { valid: false, error: 'packetDigest required' };
  }

  const expectedDigest = computePacketDigest(packet);
  if (packet.packetDigest !== expectedDigest) {
    return { valid: false, error: 'packetDigest mismatch' };
  }

  return { valid: true };
}

export function sanitizeForEvidence(payload) {
  if (!payload || typeof payload !== 'object') return {};

  const sanitized = {};
  const allowedKeys = [
    'tool',
    'operation',
    'path',
    'command',
    'argCount',
    'outputSize',
    'outputType',
    'filePathsWritten',
    'hasFilePaths',
    'hasNetworkRefs',
    'argKeys',
    'host',
    'port',
    'decision',
    'reason'
  ];

  for (const key of allowedKeys) {
    if (payload[key] !== undefined) {
      sanitized[key] = payload[key];
    }
  }

  return sanitized;
}

export function filterSensitiveFields(obj) {
  if (!obj || typeof obj !== 'object') return obj;

  const sensitivePatterns = [
    /password/i,
    /secret/i,
    /token/i,
    /key/i,
    /credential/i,
    /auth/i,
    /private/i,
    /prompt/i,
    /source/i,
    /content/i,
    /argument/i,
    /argv/i,
    /env/i,
    /environment/i
  ];

  const filtered = {};
  for (const [key, value] of Object.entries(obj)) {
    const isSensitive = sensitivePatterns.some(p => p.test(key));
    if (!isSensitive) {
      filtered[key] = value;
    }
  }
  return filtered;
}