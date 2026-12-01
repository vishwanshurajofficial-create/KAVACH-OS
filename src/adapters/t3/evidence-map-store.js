'use strict';

export class EvidenceMapStore {
  async ensureMap() {
    throw new Error('ensureMap not implemented');
  }

  async put(key, value) {
    throw new Error('put not implemented');
  }

  async get(key) {
    throw new Error('get not implemented');
  }

  async getStatus() {
    throw new Error('getStatus not implemented');
  }
}

export function createEvidenceMapStore(type, config = {}) {
  switch (type) {
    case 't3':
      return new T3EvidenceMapStore(config);
    default:
      throw new Error(`Unknown evidence map store type: ${type}`);
  }
}

class T3EvidenceMapStore extends EvidenceMapStore {
  constructor(config = {}) {
    super();
    this.config = {
      environment: config.environment || 'testnet',
      mapTail: config.mapTail || 'kavach_evidence_v1',
      apiKeyEnvVar: config.apiKeyEnvVar || 'T3N_API_KEY',
      ...config
    };
    this.tenantClient = null;
    this.t3nClient = null;
    this.initialized = false;
    this.tenantDid = null;
  }

  async _initialize() {
    if (this.initialized) return { success: true, tenantDid: this.tenantDid };

    const apiKey = process.env[this.config.apiKeyEnvVar];
    if (!apiKey) {
      return {
        success: false,
        error: `T3N_API_KEY not found in environment variable ${this.config.apiKeyEnvVar}`
      };
    }

    try {
      const {
        T3nClient,
        TenantClient,
        setEnvironment,
        loadWasmComponent,
        resolveTrustAnchor,
        getNodeUrl,
        eth_get_address,
        metamask_sign,
        createEthAuthInput
      } = await import('@terminal3/t3n-sdk');

      setEnvironment(this.config.environment);

      const address = eth_get_address(apiKey);
      const wasmComponent = await loadWasmComponent();

      this.t3nClient = new T3nClient({
        trustAnchor: await resolveTrustAnchor(this.config.environment),
        wasmComponent,
        handlers: {
          EthSign: metamask_sign(address, undefined, apiKey)
        }
      });

      await this.t3nClient.handshake();

      const did = await this.t3nClient.authenticate(createEthAuthInput(address));
      const tenantDid = did.value;

      this.tenantClient = new TenantClient({
        t3n: this.t3nClient,
        baseUrl: getNodeUrl(),
        tenantDid,
        environment: this.config.environment
      });

      await this.tenantClient.tenant.me();

      this.initialized = true;
      this.tenantDid = tenantDid;
      return { success: true, tenantDid };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }

  async ensureMap() {
    if (!this.initialized) {
      const initResult = await this._initialize();
      if (!initResult.success) return initResult;
    }

    // getStatus reports lifecycle state, not existence: "absent" is a success
    // answer meaning the name is free, so a non-throwing call proves nothing.
    let status;
    try {
      status = await this.tenantClient.maps.getStatus(this.config.mapTail);
    } catch (error) {
      return { success: false, error: `Map status check failed: ${error.message}` };
    }

    if (status === 'active') return { success: true, created: false };

    if (status === 'deleting') {
      return { success: false, error: 'Map is still being deleted; retry after the host sweeper drains it' };
    }

    try {
      await this.tenantClient.maps.create({
        tail: this.config.mapTail,
        visibility: 'private',
        writers: { only: [] },
        readers: { only: [] }
      });
      // A private map with contract readers unset is write-only, including for
      // its creator, which would defeat the adapter's own read-back check.
      await this.tenantClient.maps.update(this.config.mapTail, { adminReadable: true });
      return { success: true, created: true };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }

  getTenantDid() {
    return this.tenantDid;
  }

  // Explicit health for the activation report. Every state is earned by an
  // observed result; nothing is inferred from a previous step succeeding.
  async health() {
    const state = {
      state: 'INITIALIZED',
      environment: this.config.environment,
      mapTail: this.config.mapTail,
      tenantDid: null,
      error: null,
    };
    const init = await this._initialize();
    if (!init.success) return { ...state, state: 'FAILED', error: init.error };

    state.state = 'AUTHENTICATED';
    state.tenantDid = init.tenantDid;

    const map = await this.ensureMap();
    if (!map.success) return { ...state, state: 'FAILED', error: map.error };
    state.state = 'MAP_READY';

    return state;
  }

  async put(key, value) {
    if (!this.initialized) {
      const initResult = await this._initialize();
      if (!initResult.success) return initResult;
    }

    try {
      await this.tenantClient.maps.entrySet(this.config.mapTail, key, value);
      return { success: true };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }

  async get(key) {
    if (!this.initialized) {
      const initResult = await this._initialize();
      if (!initResult.success) return initResult;
    }

    try {
      const value = await this.tenantClient.maps.entryGet(this.config.mapTail, key);
      return { success: true, value };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }

  async getStatus() {
    if (!this.initialized) {
      const initResult = await this._initialize();
      if (!initResult.success) return initResult;
    }
    try {
      const status = await this.tenantClient.maps.getStatus(this.config.mapTail);
      return { success: true, status };
    } catch (error) {
      return { success: false, error: error.message };
    }
  }
}