'use strict';

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { EvidenceAnchorAdapter } from '../../core/evidence/evidence-anchor.js';
import { validateEvidencePacket, canonicalize } from '../../core/evidence/evidence-packet.js';
import { guardKavachDir } from '../../core/kavach-home.js';

const DEFAULT_EVIDENCE_ROOT = process.env.KAVACH_EVIDENCE_ROOT ||
  path.join(os.homedir(), '.kavach', 'evidence');

function ensureDir(dir) {
  guardKavachDir(dir, 'evidence root');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
}

function atomicWrite(filePath, content) {
  const dir = path.dirname(filePath);
  ensureDir(dir);
  const tempPath = `${filePath}.tmp.${crypto.randomBytes(8).toString('hex')}`;
  fs.writeFileSync(tempPath, content, { mode: 0o600 });
  fs.renameSync(tempPath, filePath);
}

function computeFileHash(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export class LocalFileAnchorAdapter extends EvidenceAnchorAdapter {
  constructor(config = {}) {
    super({ ...config, enabled: config.enabled !== false });
    this.evidenceRoot = config.evidenceRoot || DEFAULT_EVIDENCE_ROOT;
    this.pendingDir = path.join(this.evidenceRoot, 'pending');
    this.verifiedDir = path.join(this.evidenceRoot, 'verified');
    this.indexPath = path.join(this.evidenceRoot, 'index.jsonl');
  }

  async initialize() {
    ensureDir(this.pendingDir);
    ensureDir(this.verifiedDir);
    ensureDir(path.dirname(this.indexPath));
    this.initialized = true;
    return { success: true };
  }

  _generateRecordId(packet) {
    const seqPart = `${packet.sequenceRange.start}-${packet.sequenceRange.end}`;
    return `${packet.projectId}_${seqPart}_${packet.packetDigest.slice(0, 16)}`;
  }

  _getPendingPath(recordId) {
    return path.join(this.pendingDir, `${recordId}.json`);
  }

  _getVerifiedPath(recordId) {
    return path.join(this.verifiedDir, `${recordId}.json`);
  }

  _appendIndex(record) {
    const indexEntry = {
      recordId: record.recordId,
      projectId: record.packet.projectId,
      sequenceRange: record.packet.sequenceRange,
      timestampRange: record.packet.timestampRange,
      packetDigest: record.packet.packetDigest,
      state: record.state,
      createdAt: record.createdAt,
      verifiedAt: record.verifiedAt || null
    };
    fs.appendFileSync(this.indexPath, canonicalize(indexEntry) + '\n', { mode: 0o600 });
  }

  async anchorSessionEvidence(packet) {
    if (!this.initialized) await this.initialize();

    const validation = validateEvidencePacket(packet);
    if (!validation.valid) {
      return { success: false, error: `Invalid evidence packet: ${validation.error}` };
    }

    const recordId = this._generateRecordId(packet);
    const pendingPath = this._getPendingPath(recordId);
    const verifiedPath = this._getVerifiedPath(recordId);

    if (fs.existsSync(verifiedPath)) {
      const existing = JSON.parse(fs.readFileSync(verifiedPath, 'utf8'));
      if (existing.packet.packetDigest === packet.packetDigest) {
        return {
          success: true,
          recordId,
          state: 'verified',
          duplicate: true,
          message: 'Evidence already anchored and verified'
        };
      }
      return { success: false, error: `Record ID collision: ${recordId} exists with different digest` };
    }

    if (fs.existsSync(pendingPath)) {
      const existing = JSON.parse(fs.readFileSync(pendingPath, 'utf8'));
      if (existing.packet.packetDigest === packet.packetDigest) {
        return {
          success: true,
          recordId,
          state: 'pending',
          duplicate: true,
          message: 'Evidence already pending verification'
        };
      }
      return { success: false, error: `Record ID collision: ${recordId} exists with different digest` };
    }

    const record = {
      recordId,
      packet,
      state: 'pending',
      createdAt: new Date().toISOString(),
      verifiedAt: null
    };

    atomicWrite(pendingPath, JSON.stringify(record, null, 2));
    this._appendIndex(record);

    return {
      success: true,
      recordId,
      state: 'pending',
      duplicate: false,
      message: 'Evidence written to pending, awaiting verification'
    };
  }

  async verifyAnchoredEvidence(reference) {
    if (!this.initialized) await this.initialize();

    const pendingPath = this._getPendingPath(reference);
    const verifiedPath = this._getVerifiedPath(reference);

    if (!fs.existsSync(pendingPath)) {
      if (fs.existsSync(verifiedPath)) {
        return { success: true, state: 'verified', recordId: reference, message: 'Already verified' };
      }
      return { success: false, error: `Evidence not found: ${reference}`, found: false };
    }

    const record = JSON.parse(fs.readFileSync(pendingPath, 'utf8'));

    const currentHash = computeFileHash(pendingPath);
    const storedHash = record.fileHash || null;

    if (storedHash && currentHash !== storedHash) {
      return { success: false, error: `Corruption detected for ${reference}: file hash mismatch` };
    }

    record.state = 'verified';
    record.verifiedAt = new Date().toISOString();
    record.fileHash = currentHash;

    atomicWrite(verifiedPath, JSON.stringify(record, null, 2));
    fs.unlinkSync(pendingPath);

    this._appendIndex(record);

    return {
      success: true,
      state: 'verified',
      recordId: reference,
      message: 'Evidence verified and moved to verified store'
    };
  }

  getReceiptType() {
    return 'local-file';
  }

  listEvidence(projectId = null, state = null) {
    if (!fs.existsSync(this.indexPath)) return [];

    const lines = fs.readFileSync(this.indexPath, 'utf8').trim().split('\n').filter(Boolean);
    const results = [];

    for (const line of lines) {
      try {
        const entry = JSON.parse(line);
        if (projectId && entry.projectId !== projectId) continue;
        if (state && entry.state !== state) continue;
        results.push(entry);
      } catch (_) {}
    }

    return results;
  }

  getEvidenceRecord(recordId) {
    const verifiedPath = this._getVerifiedPath(recordId);
    const pendingPath = this._getPendingPath(recordId);

    if (fs.existsSync(verifiedPath)) {
      return { ...JSON.parse(fs.readFileSync(verifiedPath, 'utf8')), state: 'verified' };
    }
    if (fs.existsSync(pendingPath)) {
      return { ...JSON.parse(fs.readFileSync(pendingPath, 'utf8')), state: 'pending' };
    }
    return null;
  }
}

export { LocalFileAnchorAdapter as default };