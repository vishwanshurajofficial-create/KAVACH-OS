import { createEvidencePacket, validateEvidencePacket, computePacketDigest, canonicalize } from '../../src/core/evidence/evidence-packet.js';
import crypto from 'node:crypto';

const packet = createEvidencePacket({
  projectId: 'kavach-e2e-test',
  sourceId: 'kilo-observer',
  sequenceStart: 1,
  sequenceEnd: 10,
  timestampStart: '2026-01-01T00:00:00.000Z',
  timestampEnd: '2026-01-01T01:00:00.000Z',
  eventCounts: { 'tool.start': 5, 'tool.end': 5, 'permission.asked': 2, 'permission.replied': 2 },
  chainHeadHash: 'a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456',
  simulatedDecision: { decision: 'DENY', reason: 'Counterfactual replay under strict policy', simulated: true }
});

console.log('Packet createdAt:', packet.createdAt);
console.log('Packet packetDigest:', packet.packetDigest);
console.log('Validation:', validateEvidencePacket(packet));

function bridgeCanonicalize(obj) {
  return JSON.stringify(obj, Object.keys(obj).sort());
}

function bridgeComputePacketDigest(packet) {
  const { packetDigest, createdAt, ...packetWithoutDigest } = packet;
  const canonical = bridgeCanonicalize(packetWithoutDigest);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

console.log('Bridge computed digest:', bridgeComputePacketDigest(packet));
console.log('Match:', bridgeComputePacketDigest(packet) === packet.packetDigest);