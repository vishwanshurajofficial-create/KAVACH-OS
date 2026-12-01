'use strict';

import { EvidenceAnchorAdapter } from '../../core/evidence/evidence-anchor.js';
import { validateEvidencePacket, canonicalize } from '../../core/evidence/evidence-packet.js';

export class Terminal3AnchorAdapter extends EvidenceAnchorAdapter {
  constructor(config = {}) {
    super({ ...config, enabled: config.enabled === true });
    this.config = {
      mapTail: config.mapTail || 'kavach_evidence_v1',
      ...config
    };
    this.mapStore = config.mapStore || null;
    this.initialized = false;
  }

  async initialize() {
    if (this.initialized) return { success: true };

    if (!this.mapStore) {
      return {
        success: false,
        error: 'Terminal3AnchorAdapter requires a mapStore implementation (EvidenceMapStore)'
      };
    }

    const result = await this.mapStore.ensureMap();
    if (!result.success) {
      return result;
    }

    this.initialized = true;
    return { success: true };
  }

  _generateAnchorKey(packet) {
    const seqPart = `${packet.sequenceRange.start}-${packet.sequenceRange.end}`;
    const timestamp = packet.timestampRange.start.replace(/[:.]/g, '-');
    return `${packet.projectId}_${seqPart}_${timestamp}_${packet.packetDigest.slice(0, 12)}`;
  }

  async anchorSessionEvidence(packet) {
    // Check the config flag, not isEnabled(): the latter also requires init,
    // so an uninitialized adapter would report "disabled" and never run.
    if (this.config.enabled !== true) {
      return { success: false, error: 'T3 adapter is disabled', skipped: true };
    }

    if (!this.initialized) {
      const initResult = await this.initialize();
      if (!initResult.success) return initResult;
    }

    const validation = validateEvidencePacket(packet);
    if (!validation.valid) {
      return { success: false, error: `Invalid evidence packet: ${validation.error}` };
    }

    try {
      const anchorKey = this._generateAnchorKey(packet);
      const value = canonicalize(packet);

      const putResult = await this.mapStore.put(anchorKey, value);
      if (!putResult.success) {
        return putResult;
      }

      const getResult = await this.mapStore.get(anchorKey);
      if (!getResult.success) {
        return { success: false, error: getResult.error };
      }

      if (getResult.value !== value) {
        return {
          success: false,
          error: 'T3 read-back verification failed: stored value does not match'
        };
      }

      return {
        success: true,
        anchorKey,
        mapTail: this.config.mapTail,
        receiptType: this.getReceiptType(),
        verified: true,
        idempotent: putResult.idempotent === true,
        message: putResult.idempotent === true
          ? 'Evidence already anchored (idempotent)'
          : 'Evidence anchored to T3 private map with read-back confirmation'
      };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }

  async verifyAnchoredEvidence(reference) {
    if (!this.isEnabled()) {
      return { success: false, error: 'T3 adapter is disabled', skipped: true };
    }

    if (!this.initialized) {
      const initResult = await this.initialize();
      if (!initResult.success) return initResult;
    }

    try {
      const getResult = await this.mapStore.get(reference);

      if (!getResult.success) {
        return { success: false, error: getResult.error, found: false };
      }

      if (getResult.value === null) {
        return { success: false, error: `Anchor not found: ${reference}`, found: false };
      }

      const packet = JSON.parse(getResult.value);
      const validation = validateEvidencePacket(packet);

      return {
        success: true,
        found: true,
        anchorKey: reference,
        packetDigest: packet.packetDigest,
        packetValid: validation.valid,
        receiptType: this.getReceiptType(),
        message: 'T3 anchor verified via read-back'
      };
    } catch (error) {
      return { success: false, error: error.message, found: false };
    }
  }

  getReceiptType() {
    return 't3-kv-confirmed';
  }

  isEnabled() {
    return this.config.enabled === true && this.initialized;
  }

  async getMapStatus() {
    if (!this.initialized) {
      const initResult = await this.initialize();
      if (!initResult.success) return initResult;
    }
    return this.mapStore.getStatus();
  }

  // The authenticated client the store holds, so a caller can read the T3
  // activity log without constructing a second SDK client. TenantClient keeps
  // its base client on `config.t3n` (the property is not exposed directly).
  getActivityClient() {
    const tenantClient = this.mapStore && this.mapStore.tenantClient;
    return tenantClient && tenantClient.config && tenantClient.config.t3n
      ? tenantClient.config.t3n
      : null;
  }

  // Explicit health for activation reporting. Only a store that can report its
  // own state contributes one; nothing here infers success from initialize().
  async health() {
    if (!this.config.enabled) {
      return {
        state: 'FAILED',
        error: 'T3 adapter is disabled in config',
        mapTail: this.config.mapTail,
        environment: this.config.environment || 'testnet',
      };
    }
    if (!this.initialized) {
      const initResult = await this.initialize();
      if (!initResult.success) {
        return {
          state: 'FAILED',
          error: initResult.error,
          mapTail: this.config.mapTail,
          environment: this.config.environment || 'testnet',
        };
      }
    }
    if (typeof this.mapStore.health !== 'function') {
      return {
        state: 'MAP_READY',
        mapTail: this.config.mapTail,
        environment: this.config.environment || 'testnet',
        note: 'mapStore does not report health states',
      };
    }
    return this.mapStore.health();
  }
}

export { Terminal3AnchorAdapter as default };