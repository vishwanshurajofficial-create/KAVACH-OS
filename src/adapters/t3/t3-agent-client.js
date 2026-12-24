'use strict';

// Terminal 3 agent integration.
//
// Two credentials, two roles, never mixed:
//   - the owner/tenant credential (`T3N_API_KEY`) opens an authenticated
//     T3nClient session for discovery, delegation reads and activity-log reads;
//   - the agent credential (`T3_AGENT_API_KEY`) is the only credential ever
//     sent to `invoke` / `discover*`. It must never be the tenant key.
//
// Nothing here logs, returns or interpolates a credential. Error text is
// sanitized before it leaves the module, including against SDK messages that
// might echo a header or response body.

import { createHash } from 'node:crypto';

export const T3_AGENT_ERROR_CODES = Object.freeze({
  ENVIRONMENT_NOT_ALLOWED: 'ENVIRONMENT_NOT_ALLOWED',
  TENANT_CREDENTIAL_MISSING: 'TENANT_CREDENTIAL_MISSING',
  AGENT_CREDENTIAL_MISSING: 'AGENT_CREDENTIAL_MISSING',
  CREDENTIAL_REUSE: 'CREDENTIAL_REUSE',
  TENANT_DID_MISMATCH: 'TENANT_DID_MISMATCH',
  AGENT_DID_MISMATCH: 'AGENT_DID_MISMATCH',
  AGENT_DID_EQUALS_TENANT: 'AGENT_DID_EQUALS_TENANT',
  AGENT_NOT_IN_ORGANISATION: 'AGENT_NOT_IN_ORGANISATION',
  OWNER_SESSION_FAILED: 'OWNER_SESSION_FAILED',
  AGENT_DISCOVERY_FAILED: 'AGENT_DISCOVERY_FAILED',
  CONTRACT_NAME_UNRESOLVED: 'CONTRACT_NAME_UNRESOLVED',
  CONTRACT_DESCRIBE_FAILED: 'CONTRACT_DESCRIBE_FAILED',
  DELEGATION_NOT_AUTHORISED: 'DELEGATION_NOT_AUTHORISED',
  AGENT_INVOKE_FAILED: 'AGENT_INVOKE_FAILED',
  INVALID_CHECK_RESPONSE: 'INVALID_CHECK_RESPONSE',
  ACTIVITY_VERIFICATION_FAILED: 'ACTIVITY_VERIFICATION_FAILED',
  INVALID_INPUT: 'INVALID_INPUT',
});

export class T3AgentError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = 'T3AgentError';
    this.code = code;
    this.details = details;
  }
}

const SECRET_TOKEN = /t3n_key_[A-Za-z0-9._-]+/g;
const LONG_HEX = /\b(?:0x)?[0-9a-fA-F]{32,}\b/g;

export function sanitizeText(value, secrets = []) {
  let text = typeof value === 'string' ? value : String(value ?? '');
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length >= 4) {
      text = text.split(secret).join('[REDACTED]');
    }
  }
  text = text.replace(SECRET_TOKEN, '[REDACTED]');
  text = text.replace(LONG_HEX, '[REDACTED]');
  if (text.length > 400) text = `${text.slice(0, 397)}...`;
  return text;
}

// One-way short fingerprint so two credentials can be compared in a report
// without exposing either. It is not reversible and is never an authenticator.
export function fingerprintSecret(secret) {
  if (typeof secret !== 'string' || secret.length === 0) return null;
  return `sha256:${createHash('sha256').update(secret, 'utf8').digest('hex').slice(0, 12)}`;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function didHex(did) {
  const value = String(did || '');
  if (value.startsWith('did:t3n:')) return value.slice('did:t3n:'.length);
  return value;
}

function canonicalTenantName(tenantDid, tail) {
  if (typeof tail !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(tail)) return null;
  const hex = didHex(tenantDid);
  if (!/^[0-9a-fA-F]{40}$/.test(hex)) return null;
  return `z:${hex}:${tail}`;
}

function summarizeGrant(grant) {
  if (!isPlainObject(grant)) return null;
  return {
    grantee: grant.grantee ?? null,
    contract_id: grant.contract_id ?? null,
    function: grant.function ?? null,
    scopes: Array.isArray(grant.scopes) ? grant.scopes.length : 0,
    allowed_hosts: Array.isArray(grant.allowed_hosts) ? grant.allowed_hosts : [],
    window: grant.window ?? null,
  };
}

function summarizeActivityEntry(entry) {
  if (!isPlainObject(entry)) return null;
  return {
    seq_no: entry.seq_no ?? null,
    hash: entry.hash ?? null,
    timestamp_ms: entry.timestamp_ms ?? null,
    caller_type: entry.caller_type ?? null,
    actor: entry.actor ?? null,
    on_behalf_of: entry.on_behalf_of ?? null,
    org: entry.org ?? null,
    contract: entry.contract ?? null,
    function: entry.function ?? null,
    outcome: entry.outcome ?? null,
    custom: isPlainObject(entry.custom) ? entry.custom : null,
  };
}

export class T3AgentClient {
  constructor(config = {}, deps = {}) {
    this.config = {
      environment: config.environment || 'testnet',
      contractId: String(config.contractId || config.contract_id || '1281'),
      contractName: config.contractName || config.contract_name || null,
      contractTail: config.contractTail || config.contract_tail || null,
      contractVersion: config.contractVersion || config.contract_version || null,
      expectedTenantDid: config.expectedTenantDid || config.tenantDid || null,
      expectedAgentDid: config.expectedAgentDid || config.agentDid || null,
      organisationDid: config.organisationDid || config.organisation_did || null,
      piiDid: config.piiDid || config.pii_did || null,
      tenantApiKeyEnvVar: config.tenantApiKeyEnvVar || 'T3N_API_KEY',
      agentApiKeyEnvVar: config.agentApiKeyEnvVar || 'T3_AGENT_API_KEY',
      nodeUrl: config.nodeUrl || null,
      ...config,
    };
    this.env = deps.env || process.env;
    this._sdkOverride = deps.sdk || null;

    this._owner = null;
    this._baseUrl = null;
    this._environmentSet = false;
  }

  _secrets() {
    const secrets = [];
    for (const name of [this.config.tenantApiKeyEnvVar, this.config.agentApiKeyEnvVar]) {
      const value = this.env[name];
      if (typeof value === 'string' && value.length > 0) secrets.push(value);
    }
    return secrets;
  }

  _fail(code, message, error = null, details = null) {
    const raw = error && error.message ? error.message : message;
    throw new T3AgentError(code, sanitizeText(raw, this._secrets()), details);
  }

  _assertEnvironment() {
    if (this.config.environment !== 'testnet') {
      this._fail(
        T3_AGENT_ERROR_CODES.ENVIRONMENT_NOT_ALLOWED,
        `T3 agent integration is testnet-only; refusing environment "${this.config.environment}"`,
      );
    }
  }

  // Read-only credential state for status output. Never returns raw keys.
  describeCredentials() {
    const tenantKey = this.env[this.config.tenantApiKeyEnvVar];
    const agentKey = this.env[this.config.agentApiKeyEnvVar];
    const hasTenant = typeof tenantKey === 'string' && tenantKey.length > 0;
    const hasAgent = typeof agentKey === 'string' && agentKey.length > 0;
    const reused = hasTenant && hasAgent && tenantKey === agentKey;
    return {
      tenantKey: {
        envVar: this.config.tenantApiKeyEnvVar,
        present: hasTenant,
        fingerprint: hasTenant ? fingerprintSecret(tenantKey) : null,
      },
      agentKey: {
        envVar: this.config.agentApiKeyEnvVar,
        present: hasAgent,
        fingerprint: hasAgent ? fingerprintSecret(agentKey) : null,
      },
      reused,
    };
  }

  _readCredentials({ requireTenant, requireAgent }) {
    this._assertEnvironment();
    const tenantKey = this.env[this.config.tenantApiKeyEnvVar];
    const agentKey = this.env[this.config.agentApiKeyEnvVar];
    const hasTenant = typeof tenantKey === 'string' && tenantKey.length > 0;
    const hasAgent = typeof agentKey === 'string' && agentKey.length > 0;

    // Reuse is refused whenever both are visible, even if only one is needed.
    if (hasTenant && hasAgent && tenantKey === agentKey) {
      this._fail(
        T3_AGENT_ERROR_CODES.CREDENTIAL_REUSE,
        `The agent credential (${this.config.agentApiKeyEnvVar}) must be separate from the tenant credential (${this.config.tenantApiKeyEnvVar}); refusing to use a reused key`,
      );
    }
    if (requireTenant && !hasTenant) {
      this._fail(
        T3_AGENT_ERROR_CODES.TENANT_CREDENTIAL_MISSING,
        `Tenant credential missing from ${this.config.tenantApiKeyEnvVar}`,
      );
    }
    if (requireAgent && !hasAgent) {
      this._fail(
        T3_AGENT_ERROR_CODES.AGENT_CREDENTIAL_MISSING,
        `Agent credential missing from ${this.config.agentApiKeyEnvVar}; it is never read from ${this.config.tenantApiKeyEnvVar}`,
      );
    }
    return {
      tenantKey: hasTenant ? tenantKey : null,
      agentKey: hasAgent ? agentKey : null,
    };
  }

  async _sdk() {
    if (this._sdkOverride) return this._sdkOverride;
    return import('@terminal3/t3n-sdk');
  }

  async _prepareSdk() {
    this._assertEnvironment();
    const sdk = await this._sdk();
    if (!this._environmentSet && typeof sdk.setEnvironment === 'function') {
      sdk.setEnvironment(this.config.environment);
      this._environmentSet = true;
    }
    if (!this._baseUrl) {
      this._baseUrl = this.config.nodeUrl || (typeof sdk.getNodeUrl === 'function' ? sdk.getNodeUrl() : null);
    }
    if (!this._baseUrl) {
      this._fail(T3_AGENT_ERROR_CODES.OWNER_SESSION_FAILED, 'Could not resolve the T3 node URL');
    }
    return sdk;
  }

  async _connectOwner() {
    if (this._owner) return this._owner;
    const { tenantKey } = this._readCredentials({ requireTenant: true, requireAgent: false });
    const sdk = await this._prepareSdk();

    try {
      const address = sdk.eth_get_address(tenantKey);
      const wasmComponent = await sdk.loadWasmComponent();
      const t3nClient = new sdk.T3nClient({
        trustAnchor: await sdk.resolveTrustAnchor(this.config.environment),
        wasmComponent,
        handlers: { EthSign: sdk.metamask_sign(address, undefined, tenantKey) },
      });
      await t3nClient.handshake();
      const did = await t3nClient.authenticate(sdk.createEthAuthInput(address));
      const ownerDid = did && did.value ? String(did.value) : null;
      if (!ownerDid) {
        this._fail(T3_AGENT_ERROR_CODES.OWNER_SESSION_FAILED, 'Owner authentication returned no DID');
      }

      const tenantClient = new sdk.TenantClient({
        t3n: t3nClient,
        baseUrl: this._baseUrl,
        tenantDid: this.config.expectedTenantDid || ownerDid,
        environment: this.config.environment,
      });
      const tenantMe = await tenantClient.tenant.me();
      const observedTenantDid = tenantMe && tenantMe.tenant
        ? String(tenantMe.tenant)
        : ownerDid;

      if (
        this.config.expectedTenantDid &&
        observedTenantDid !== this.config.expectedTenantDid
      ) {
        this._fail(
          T3_AGENT_ERROR_CODES.TENANT_DID_MISMATCH,
          'Observed tenant DID does not match the expected tenant DID',
          null,
          { expectedTenantDid: this.config.expectedTenantDid, observedTenantDid },
        );
      }

      const orgData = typeof sdk.createOrgDataClientFromSession === 'function'
        ? sdk.createOrgDataClientFromSession(t3nClient, this._baseUrl)
        : null;

      this._owner = {
        sdk,
        t3nClient,
        tenantClient,
        orgData,
        ownerDid,
        tenantDid: observedTenantDid,
        tenantStatus: tenantMe && tenantMe.status ? tenantMe.status : 'unknown',
      };
      return this._owner;
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      this._fail(T3_AGENT_ERROR_CODES.OWNER_SESSION_FAILED, 'Owner session could not be established', error);
    }
  }

  // Owner-side, read-only. Verifies the tenant DID from the platform rather
  // than trusting the configured candidate.
  async ownerStatus() {
    const conn = await this._connectOwner();
    const errors = [];
    const status = {
      environment: this.config.environment,
      baseUrl: this._baseUrl,
      ownerDid: conn.ownerDid,
      tenantDid: conn.tenantDid,
      tenantStatus: conn.tenantStatus,
      expectedTenantDid: this.config.expectedTenantDid,
      tenantDidMatchesExpected: this.config.expectedTenantDid
        ? conn.tenantDid === this.config.expectedTenantDid
        : null,
      organisations: [],
      agents: [],
      contracts: null,
      balance: null,
      delegationGrants: null,
      agentCredential: this.describeCredentials(),
    };

    try {
      const orgs = await conn.t3nClient.myOrgs();
      status.organisations = (orgs || []).map((org) => (org && org.value ? String(org.value) : String(org)));
    } catch (error) {
      errors.push({ step: 'myOrgs', message: sanitizeText(error && error.message ? error.message : error, this._secrets()) });
    }

    try {
      const row = await conn.t3nClient.getBalance();
      status.balance = row
        ? { available: row.available, reserved: row.reserved, credit_exhausted: row.credit_exhausted === true }
        : null;
    } catch (error) {
      errors.push({ step: 'getBalance', message: sanitizeText(error && error.message ? error.message : error, this._secrets()) });
    }

    try {
      const names = await conn.tenantClient.contracts.list();
      status.contracts = Array.isArray(names)
        ? names.map((entry) => (typeof entry === 'string' ? entry : entry && entry.name ? entry.name : null)).filter(Boolean)
        : [];
    } catch (error) {
      errors.push({ step: 'tenantContractsList', message: sanitizeText(error && error.message ? error.message : error, this._secrets()) });
    }

    if (conn.orgData) {
      for (const orgDid of status.organisations) {
        try {
          const page = await conn.orgData.listAgents({ orgDid, limit: 100 });
          const agents = Array.isArray(page && page.agents) ? page.agents : [];
          status.agents.push({
            organisationDid: orgDid,
            agents: agents.map((agent) => ({
              did: agent.did ?? null,
              name: agent.name ?? null,
              kind: agent.kind ?? null,
              contract_count: agent.contract_count ?? null,
            })),
            next_cursor: page && page.next_cursor ? String(page.next_cursor) : null,
          });
        } catch (error) {
          errors.push({ step: 'listAgents', organisationDid: orgDid, message: sanitizeText(error && error.message ? error.message : error, this._secrets()) });
        }
      }
    }

    try {
      const doc = await conn.t3nClient.getMemberDelegation();
      const grants = Array.isArray(doc && doc.grants) ? doc.grants : [];
      status.delegationGrants = grants
        .map(summarizeGrant)
        .filter(Boolean)
        .filter((grant) => !this.config.expectedAgentDid || grant.grantee === this.config.expectedAgentDid);
    } catch (error) {
      errors.push({ step: 'getMemberDelegation', message: sanitizeText(error && error.message ? error.message : error, this._secrets()) });
    }

    return { ...status, errors };
  }

  // Agent-side identity via stateless keyed discovery. Only the agent key is sent.
  async whoami() {
    const { agentKey } = this._readCredentials({ requireTenant: false, requireAgent: true });
    const sdk = await this._prepareSdk();
    if (typeof sdk.discoverWhoami !== 'function') {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED, 'SDK does not expose discoverWhoami');
    }

    let result;
    try {
      result = await sdk.discoverWhoami({ baseUrl: this._baseUrl, apiKey: agentKey });
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED, 'Agent identity lookup failed', error);
    }

    const did = result && result.did ? String(result.did) : null;
    if (!did) {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED, 'Agent identity lookup returned no DID');
    }
    const organisations = Array.isArray(result.organisations) ? result.organisations.map(String) : [];

    if (this.config.expectedTenantDid && did === this.config.expectedTenantDid) {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DID_EQUALS_TENANT, 'Agent credential resolves to the tenant DID, not a separate agent');
    }
    if (this.config.expectedAgentDid && did !== this.config.expectedAgentDid) {
      this._fail(
        T3_AGENT_ERROR_CODES.AGENT_DID_MISMATCH,
        'Observed agent DID does not match the expected agent DID',
        null,
        { expectedAgentDid: this.config.expectedAgentDid, observedAgentDid: did },
      );
    }
    if (this.config.organisationDid && !organisations.includes(this.config.organisationDid)) {
      this._fail(
        T3_AGENT_ERROR_CODES.AGENT_NOT_IN_ORGANISATION,
        'Agent identity is not a member of the configured organisation',
        null,
        { organisationDid: this.config.organisationDid, agentOrganisations: organisations },
      );
    }

    return {
      did,
      organisations,
      owner: result.owner ?? null,
      name: result.name ?? null,
      environment: this.config.environment,
      baseUrl: this._baseUrl,
    };
  }

  async _agentDiscoveryOptions() {
    const { agentKey } = this._readCredentials({ requireTenant: false, requireAgent: true });
    await this._prepareSdk();
    return { baseUrl: this._baseUrl, apiKey: agentKey };
  }

  async _listCandidateContracts({ whoami } = {}) {
    const candidates = new Map();
    const errors = [];
    const addName = (name) => {
      if (typeof name !== 'string' || !name.startsWith('z:')) return;
      const tail = name.split(':').slice(2).join(':');
      candidates.set(name, { name, short_name: tail });
    };

    // Owner admin inventory, when the owner credential is available.
    try {
      if (this._owner || (this.env[this.config.tenantApiKeyEnvVar] && this.env[this.config.tenantApiKeyEnvVar].length > 0)) {
        const conn = await this._connectOwner();
        const names = await conn.tenantClient.contracts.list();
        if (Array.isArray(names)) {
          for (const entry of names) addName(typeof entry === 'string' ? entry : entry && entry.name);
        }
      }
    } catch (error) {
      errors.push(sanitizeText(error && error.message ? error.message : error, this._secrets()));
    }

    // Agent keyed discovery.
    try {
      const sdk = await this._sdk();
      const opts = await this._agentDiscoveryOptions();
      const identity = whoami || await this.whoami();
      const orgDids = this.config.organisationDid
        ? [this.config.organisationDid]
        : identity.organisations;
      const piiDid = this._effectivePiiDid(identity);

      if (typeof sdk.discoverListContracts === 'function') {
        for (const orgDid of orgDids) {
          try {
            const page = await sdk.discoverListContracts(opts, { scope: 'org', org_did: orgDid, pii_did: piiDid || undefined, limit: 100 });
            for (const entry of (page && page.contracts) || []) {
              if (entry && typeof entry.name === 'string') {
                candidates.set(entry.name, { name: entry.name, short_name: entry.short_name || entry.name.split(':').slice(2).join(':') });
              }
            }
          } catch (error) {
            errors.push(sanitizeText(error && error.message ? error.message : error, this._secrets()));
          }
        }
        if (piiDid) {
          try {
            const page = await sdk.discoverListContracts(opts, { scope: 'self', pii_did: piiDid, limit: 100 });
            for (const entry of (page && page.contracts) || []) {
              if (entry && typeof entry.name === 'string') {
                candidates.set(entry.name, { name: entry.name, short_name: entry.short_name || entry.name.split(':').slice(2).join(':') });
              }
            }
          } catch (error) {
            errors.push(sanitizeText(error && error.message ? error.message : error, this._secrets()));
          }
        }
      }
    } catch (error) {
      errors.push(sanitizeText(error && error.message ? error.message : error, this._secrets()));
    }

    return { candidates: [...candidates.values()], errors };
  }

  _effectivePiiDid(identity = null) {
    if (this.config.piiDid) return this.config.piiDid;
    if (this.config.expectedTenantDid) return this.config.expectedTenantDid;
    if (this._owner && this._owner.tenantDid) return this._owner.tenantDid;
    if (identity && this.config.organisationDid && identity.organisations.includes(this.config.organisationDid)) {
      return this.config.organisationDid;
    }
    if (identity && Array.isArray(identity.organisations) && identity.organisations.length === 1) {
      return identity.organisations[0];
    }
    return null;
  }

  async resolveContractName({ whoami } = {}) {
    if (this.config.contractName) {
      const name = String(this.config.contractName);
      if (name.startsWith('z:')) return name;
      const tenantDid = this.config.expectedTenantDid || (this._owner && this._owner.tenantDid);
      const canonical = canonicalTenantName(tenantDid, name);
      if (!canonical) {
        this._fail(
          T3_AGENT_ERROR_CODES.CONTRACT_NAME_UNRESOLVED,
          'Contract tail could not be canonicalized; set a full z:<tid>:<tail> contract name or provide the tenant DID',
        );
      }
      return canonical;
    }

    const { candidates, errors } = await this._listCandidateContracts({ whoami });
    if (this.config.contractTail) {
      const matches = candidates.filter((c) => c.short_name === this.config.contractTail);
      if (matches.length === 1) return matches[0].name;
    }
    const vaultMatches = candidates.filter((c) => String(c.short_name).toLowerCase().includes('vault'));
    if (vaultMatches.length === 1) return vaultMatches[0].name;

    this._fail(
      T3_AGENT_ERROR_CODES.CONTRACT_NAME_UNRESOLVED,
      'Contract name could not be resolved uniquely; set T3_AGENT_CONTRACT_NAME to the canonical z:<tid>:<tail> name',
      null,
      {
        candidates: candidates.map((c) => c.name),
        discoveryErrors: errors.filter(Boolean).slice(0, 5),
      },
    );
  }

  async describeContract({ contractName, version } = {}) {
    const sdk = await this._sdk();
    const opts = await this._agentDiscoveryOptions();
    if (typeof sdk.discoverDescribeContract !== 'function') {
      this._fail(T3_AGENT_ERROR_CODES.CONTRACT_DESCRIBE_FAILED, 'SDK does not expose discoverDescribeContract');
    }
    const name = contractName || await this.resolveContractName();
    const requestedVersion = version || this.config.contractVersion || undefined;
    let result;
    try {
      result = await sdk.discoverDescribeContract(
        opts,
        requestedVersion ? { contract: name, version: requestedVersion } : { contract: name },
      );
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      this._fail(T3_AGENT_ERROR_CODES.CONTRACT_DESCRIBE_FAILED, 'Contract description failed', error);
    }
    if (!result || typeof result !== 'object' || !result.version) {
      this._fail(T3_AGENT_ERROR_CODES.CONTRACT_DESCRIBE_FAILED, 'Contract description returned no version');
    }
    const descriptor = isPlainObject(result.descriptor) ? result.descriptor : {};
    const functions = Array.isArray(descriptor.functions)
      ? descriptor.functions
        .filter((fn) => isPlainObject(fn) && typeof fn.name === 'string')
        .map((fn) => ({ name: fn.name, mutates: fn.mutates === true, summary: typeof fn.summary === 'string' ? fn.summary : null }))
      : [];
    return {
      contract: result.contract || name,
      version: String(result.version),
      summary: typeof descriptor.summary === 'string' ? descriptor.summary : null,
      tags: Array.isArray(descriptor.tags) ? descriptor.tags.map(String) : [],
      functions,
    };
  }

  async checkDelegation({
    contractName,
    functions = ['check'],
    scopes = [],
    piiDid,
    whoami,
  } = {}) {
    const sdk = await this._sdk();
    const opts = await this._agentDiscoveryOptions();
    if (typeof sdk.discoverCheckDelegation !== 'function') {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED, 'SDK does not expose discoverCheckDelegation');
    }
    const identity = whoami || null;
    const name = contractName || await this.resolveContractName({ whoami: identity });
    const targetPii = piiDid || this._effectivePiiDid(identity);
    if (!targetPii) {
      this._fail(
        T3_AGENT_ERROR_CODES.INVALID_INPUT,
        'Delegation check needs a target pii_did; set T3_TENANT_DID or T3_ORGANISATION_DID',
      );
    }
    let result;
    try {
      result = await sdk.discoverCheckDelegation(opts, {
        contract: name,
        pii_did: targetPii,
        functions: [...functions],
        scopes: [...scopes],
      });
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED, 'Delegation check failed', error);
    }
    const disclosed = result && result.disclosed === true;
    const authorised = disclosed && result && result.authorised === true;
    return {
      contract: name,
      piiDid: targetPii,
      functions: [...functions],
      scopes: [...scopes],
      authorised,
      disclosed,
      satisfied: Array.isArray(result && result.satisfied) ? result.satisfied : [],
      missing: Array.isArray(result && result.missing) ? result.missing : [],
    };
  }

  async _activityBaseline(agentDid) {
    const hasTenant = this.env[this.config.tenantApiKeyEnvVar] && this.env[this.config.tenantApiKeyEnvVar].length > 0;
    if (!hasTenant) return null;
    const conn = await this._connectOwner();
    try {
      const page = await conn.t3nClient.getActivityLog({ did: agentDid, caller_type: 'agent', limit: 1 });
      const entries = Array.isArray(page && page.entries) ? page.entries : [];
      return entries.length > 0 && typeof entries[0].seq_no === 'number' ? entries[0].seq_no : 0;
    } catch (error) {
      this._fail(T3_AGENT_ERROR_CODES.ACTIVITY_VERIFICATION_FAILED, 'Activity baseline could not be read', error);
    }
  }

  // Invoke `check` as the agent. Order matters: identity, contract describe,
  // delegation verdict, then the single stateless invoke. Any earlier failure
  // stops before a request is sent.
  async invokeCheck({
    input,
    contractName,
    contractVersion,
    piiDid,
    functionName = 'check',
    expectedCustom = null,
  } = {}) {
    if (!isPlainObject(input)) {
      this._fail(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'check input must be a JSON object');
    }
    this._readCredentials({ requireTenant: false, requireAgent: true });
    const sdk = await this._prepareSdk();
    if (typeof sdk.invoke !== 'function') {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_INVOKE_FAILED, 'SDK does not expose invoke');
    }

    const whoami = await this.whoami();
    const name = contractName || await this.resolveContractName({ whoami });
    const described = await this.describeContract({ contractName: name, version: contractVersion });
    const version = String(described.version);
    const targetPii = piiDid || this._effectivePiiDid(whoami);
    if (!targetPii) {
      this._fail(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'Invocation needs a target pii_did; set T3_TENANT_DID');
    }
    if (whoami.did === targetPii) {
      this._fail(T3_AGENT_ERROR_CODES.AGENT_DID_EQUALS_TENANT, 'Agent DID equals the delegated-call target DID; refusing self-invocation');
    }

    const delegation = await this.checkDelegation({
      contractName: name,
      functions: [functionName],
      piiDid: targetPii,
      whoami,
    });
    if (!delegation.authorised) {
      this._fail(
        T3_AGENT_ERROR_CODES.DELEGATION_NOT_AUTHORISED,
        `Agent is not authorised for ${functionName} on ${name}`,
        null,
        { missing: delegation.missing, disclosed: delegation.disclosed },
      );
    }

    const baselineSeq = await this._activityBaseline(whoami.did);
    const { agentKey } = this._readCredentials({ requireTenant: false, requireAgent: true });

    let raw;
    try {
      raw = await sdk.invoke({
        baseUrl: this._baseUrl,
        apiKey: agentKey,
        request: {
          contract_id: String(this.config.contractId),
          contract_version: version,
          function_name: functionName,
          pii_did: targetPii,
          input,
        },
      });
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      const status = error && typeof error.status === 'number' ? error.status : null;
      this._fail(T3_AGENT_ERROR_CODES.AGENT_INVOKE_FAILED, 'Agent contract invocation failed', error, { status });
    }

    if (!isPlainObject(raw) || !isPlainObject(raw.answers)) {
      this._fail(T3_AGENT_ERROR_CODES.INVALID_CHECK_RESPONSE, 'check response did not include an answers object');
    }
    for (const [key, value] of Object.entries(raw.answers)) {
      if (typeof value !== 'boolean') {
        this._fail(T3_AGENT_ERROR_CODES.INVALID_CHECK_RESPONSE, `check answer "${key}" is not a boolean`);
      }
    }

    // The node lifts `custom` from the response onto the activity entry. Keep
    // a copy when present; never invent labels.
    const custom = isPlainObject(raw.custom)
      ? Object.fromEntries(Object.entries(raw.custom).map(([k, v]) => [k, String(v)]))
      : null;
    if (expectedCustom && isPlainObject(expectedCustom) && custom) {
      for (const [key, value] of Object.entries(expectedCustom)) {
        if (custom[key] !== String(value)) {
          this._fail(
            T3_AGENT_ERROR_CODES.INVALID_CHECK_RESPONSE,
            `check response custom label "${key}" did not match the expected value`,
          );
        }
      }
    }

    return {
      agentDid: whoami.did,
      contractName: name,
      contractId: this.config.contractId,
      contractVersion: version,
      functionName,
      piiDid: targetPii,
      answers: raw.answers,
      custom,
      baselineSeq,
    };
  }

  // Owner-side read of the append-only activity log. A claim of success only
  // comes back when a row proves the exact call: same actor, on_behalf_of,
  // contract, function, outcome success, and custom labels when required.
  async verifyActivity({
    sinceSeq = 0,
    agentDid,
    contractName,
    functionName = 'check',
    piiDid,
    expectedCustom = null,
    limit = 50,
  } = {}) {
    if (typeof agentDid !== 'string' || !agentDid) {
      this._fail(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'verifyActivity needs the agent DID');
    }
    const conn = await this._connectOwner();
    const targetPii = piiDid || this._effectivePiiDid();
    const name = contractName || this.config.contractName || null;

    const query = {
      did: agentDid,
      caller_type: 'agent',
      function: functionName,
      limit,
    };
    if (name) query.contract = name;

    let report;
    try {
      report = await conn.t3nClient.getActivityLog(query);
    } catch (error) {
      if (error instanceof T3AgentError) throw error;
      this._fail(T3_AGENT_ERROR_CODES.ACTIVITY_VERIFICATION_FAILED, 'Activity log read failed', error);
    }
    const entries = Array.isArray(report && report.entries) ? report.entries : [];
    const matching = entries.filter((entry) => {
      if (!isPlainObject(entry)) return false;
      if (typeof sinceSeq === 'number' && typeof entry.seq_no === 'number' && entry.seq_no <= sinceSeq) return false;
      if (entry.actor !== agentDid) return false;
      if (targetPii && entry.on_behalf_of !== targetPii) return false;
      if (entry.function !== functionName) return false;
      if (entry.outcome !== 'success') return false;
      if (name && entry.contract !== name) return false;
      if (isPlainObject(expectedCustom)) {
        const custom = isPlainObject(entry.custom) ? entry.custom : {};
        for (const [key, value] of Object.entries(expectedCustom)) {
          if (custom[key] !== String(value)) return false;
        }
      }
      return true;
    });

    if (matching.length === 0) {
      return {
        verified: false,
        reason: 'NO_MATCHING_ACTIVITY_ENTRY',
        checkedEntries: entries.length,
        sinceSeq,
        expected: {
          actor: agentDid,
          on_behalf_of: targetPii,
          contract: name,
          function: functionName,
          outcome: 'success',
          custom: expectedCustom || null,
        },
        entries: entries.slice(0, 5).map(summarizeActivityEntry),
      };
    }

    const best = matching.reduce((a, b) => (b.seq_no > a.seq_no ? b : a));
    return {
      verified: true,
      checkedEntries: entries.length,
      sinceSeq,
      entry: summarizeActivityEntry(best),
    };
  }
}

export default T3AgentClient;
