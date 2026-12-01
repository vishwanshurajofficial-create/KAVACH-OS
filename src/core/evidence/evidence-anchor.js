'use strict';

export class EvidenceAnchorAdapter {
  constructor(config = {}) {
    this.config = config;
    this.initialized = false;
  }

  async initialize() {
    this.initialized = true;
    return { success: true };
  }

  async anchorSessionEvidence(packet) {
    throw new Error('anchorSessionEvidence not implemented');
  }

  async verifyAnchoredEvidence(reference) {
    throw new Error('verifyAnchoredEvidence not implemented');
  }

  isEnabled() {
    return this.config.enabled === true;
  }

  getReceiptType() {
    return 'unknown';
  }
}

export function createEvidenceAnchorAdapter(type, config = {}) {
  switch (type) {
    case 'local':
      return new LocalFileAnchorAdapter(config);
    case 't3':
      return new Terminal3AnchorAdapter(config);
    default:
      throw new Error(`Unknown adapter type: ${type}`);
  }
}

class LocalFileAnchorAdapter extends EvidenceAnchorAdapter {
  constructor(config = {}) {
    super({ ...config, enabled: config.enabled !== false });
  }

  async anchorSessionEvidence(packet) {
    throw new Error('LocalFileAnchorAdapter.anchorSessionEvidence must be implemented by concrete class');
  }

  async verifyAnchoredEvidence(reference) {
    throw new Error('LocalFileAnchorAdapter.verifyAnchoredEvidence must be implemented by concrete class');
  }

  getReceiptType() {
    return 'local-file';
  }
}

class Terminal3AnchorAdapter extends EvidenceAnchorAdapter {
  constructor(config = {}) {
    super({ ...config, enabled: config.enabled === true });
  }

  async anchorSessionEvidence(packet) {
    throw new Error('Terminal3AnchorAdapter.anchorSessionEvidence must be implemented by concrete class');
  }

  async verifyAnchoredEvidence(reference) {
    throw new Error('Terminal3AnchorAdapter.verifyAnchoredEvidence must be implemented by concrete class');
  }

  getReceiptType() {
    return 't3-kv-confirmed';
  }
}

export { EvidenceAnchorAdapter as BaseEvidenceAnchorAdapter };