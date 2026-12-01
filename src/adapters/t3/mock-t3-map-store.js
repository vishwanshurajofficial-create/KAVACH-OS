'use strict';

import { EvidenceMapStore } from './evidence-map-store.js';

export class MockT3MapStore extends EvidenceMapStore {
  constructor(config = {}) {
    super();
    this.config = {
      mapTail: config.mapTail || 'kavach_evidence_v1',
      failOnConflict: config.failOnConflict !== false,
      ...config
    };
    this.store = new Map();
    this.initialized = false;
  }

  async initialize() {
    this.initialized = true;
    return { success: true };
  }

  async ensureMap() {
    if (!this.initialized) await this.initialize();
    return { success: true };
  }

  async put(key, value) {
    if (!this.initialized) await this.initialize();

    if (this.store.has(key)) {
      const existing = this.store.get(key);
      if (existing === value) {
        return { success: true, idempotent: true };
      }
      if (this.config.failOnConflict) {
        return { success: false, error: 'Key already exists with different value', conflict: true };
      }
    }

    this.store.set(key, value);
    return { success: true };
  }

  async get(key) {
    if (!this.initialized) await this.initialize();

    const value = this.store.get(key);
    if (value === undefined) {
      return { success: true, value: null };
    }
    return { success: true, value };
  }

  async getStatus() {
    if (!this.initialized) await this.initialize();
    return { success: true, status: 'active' };
  }

  clear() {
    this.store.clear();
  }

  getSize() {
    return this.store.size;
  }
}

export { MockT3MapStore as default };