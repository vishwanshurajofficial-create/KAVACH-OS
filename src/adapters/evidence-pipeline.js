'use strict';

import { EvidenceAnchorAdapter } from '../core/evidence/evidence-anchor.js';
import { LocalFileAnchorAdapter } from './local/local-file-anchor-adapter.js';
import { Terminal3AnchorAdapter } from './t3/terminal3-anchor-adapter.js';
import { T3AgentAnchorAdapter } from './t3/t3-agent-anchor-adapter.js';
import { T3BridgeMapStore } from './t3/t3-bridge-map-store.js';
import { createEvidenceMapStore } from './t3/evidence-map-store.js';

export const AdapterType = {
  LOCAL: 'local',
  T3: 't3',
  T3_AGENT: 't3-agent'
};

export const SourceType = {
  KILO_OBSERVER: 'kilo-observer',
  DEEPAI_OBSERVER: 'deepai-observer',
  FLIGHT_RECORDER: 'kavach-flight-recorder'
};

export function createEvidenceAdapter(type, config = {}) {
  switch (type) {
    case AdapterType.LOCAL:
      return new LocalFileAnchorAdapter(config);
    case AdapterType.T3_AGENT:
      // Optional and fail-closed: a delegated agent can only `check`; it never
      // anchors evidence or participates in policy evaluation.
      return new T3AgentAnchorAdapter(config);
    case AdapterType.T3:
      // If mapStore is provided, use it directly
      if (config.mapStore) {
        return new Terminal3AnchorAdapter({ ...config, mapStore: config.mapStore });
      }
      // A bridge socket is what selects the bridge path. mapTail alone is a map
      // name, not a transport choice, so it must not silently pick the bridge.
      if (config.socketPath) {
        const mapStore = new T3BridgeMapStore({
          socketPath: config.socketPath,
          mapTail: config.mapTail,
          requestTimeout: config.requestTimeout,
          connectionTimeout: config.connectionTimeout
        });
        return new Terminal3AnchorAdapter({ ...config, mapStore });
      }
      // Default for a direct T3 adapter: talk to the SDK in-process. The key is
      // read from the environment by the store, never passed through config.
      return new Terminal3AnchorAdapter({ ...config, mapStore: createEvidenceMapStore('t3', config) });
    default:
      throw new Error(`Unknown adapter type: ${type}`);
  }
}

export class EvidencePipeline {
  constructor(config = {}) {
    if (!config.sourceId) {
      throw new Error('sourceId is required. Use SourceType.KILO_OBSERVER or SourceType.FLIGHT_RECORDER');
    }
    if (!Object.values(SourceType).includes(config.sourceId)) {
      throw new Error(`Invalid sourceId: ${config.sourceId}. Must be one of: ${Object.values(SourceType).join(', ')}`);
    }

    this.config = {
      projectId: config.projectId || 'kavach',
      sourceId: config.sourceId,
      adapters: config.adapters || [AdapterType.LOCAL],
      adapterConfigs: config.adapterConfigs || {},
      ...config
    };
    this.adapters = new Map();
    this.initialized = false;
  }

  async initialize() {
    for (const type of this.config.adapters) {
      const adapterConfig = this.config.adapterConfigs[type] || {};
      const adapter = createEvidenceAdapter(type, adapterConfig);
      const result = await adapter.initialize();
      if (!result.success && type === AdapterType.LOCAL) {
        throw new Error(`Required local adapter failed to initialize: ${result.error}`);
      }
      this.adapters.set(type, adapter);
    }
    this.initialized = true;
    return { success: true };
  }

  async anchorEvidence(packet) {
    if (!this.initialized) await this.initialize();

    const results = {};

    for (const [type, adapter] of this.adapters) {
      if (!adapter.isEnabled()) {
        results[type] = { success: false, error: 'Adapter disabled', skipped: true };
        continue;
      }
      try {
        results[type] = await adapter.anchorSessionEvidence(packet);
      } catch (error) {
        results[type] = { success: false, error: error.message };
      }
    }

    return results;
  }

  async verifyEvidence(reference, adapterType = AdapterType.LOCAL) {
    if (!this.initialized) await this.initialize();

    const adapter = this.adapters.get(adapterType);
    if (!adapter) {
      throw new Error(`Adapter not found: ${adapterType}`);
    }
    return adapter.verifyAnchoredEvidence(reference);
  }

  getAdapter(type) {
    return this.adapters.get(type);
  }
}

export { EvidencePipeline as default };