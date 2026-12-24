'use strict';

// Focused tests for the Terminal 3 agent integration.
//
// Everything here uses an injected fake SDK. No live credential is read, no
// network call is made, and no mock is registered as a production adapter.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const {
  T3AgentClient,
  T3AgentError,
  T3_AGENT_ERROR_CODES,
  fingerprintSecret,
  sanitizeText,
} = await import('../../src/adapters/t3/t3-agent-client.js');
const { T3AgentAnchorAdapter } = await import('../../src/adapters/t3/t3-agent-anchor-adapter.js');
const {
  createEvidenceAdapter,
  EvidencePipeline,
  AdapterType,
} = await import('../../src/adapters/evidence-pipeline.js');
const { runT3AgentCommand } = await import('../../scripts/t3-agent-cli.js');

const HEX_A = 'a'.repeat(40);
const HEX_B = 'b'.repeat(40);
const TENANT_DID = `did:t3n:${HEX_A}`;
const AGENT_DID = `did:t3n:${HEX_B}`;
const CONTRACT_NAME = `z:${HEX_A}:agent-vault`;

const TENANT_KEY = 't3n_key_tenant_aaaaaaaaaaaa';
const AGENT_KEY = 't3n_key_agent_bbbbbbbbbbbb';

function makeSdk(overrides = {}) {
  const calls = {
    setEnvironment: [],
    tenantSignKeys: [],
    discoverWhoami: [],
    discoverCheckDelegation: [],
    discoverDescribeContract: [],
    discoverListContracts: [],
    invoke: [],
    getActivityLog: [],
    contractsList: [],
    listAgents: [],
  };

  class FakeT3nClient {
    async handshake() {}
    async authenticate() { return { value: overrides.ownerDid || TENANT_DID }; }
    async myOrgs() { return (overrides.orgs || [TENANT_DID]).map((value) => ({ value })); }
    async getBalance() { return overrides.balance || { available: 5000, reserved: 0, credit_exhausted: false }; }
    async getMemberDelegation() { return { grants: overrides.grants || [], discover_dids: [] }; }
    async getActivityLog(opts) {
      calls.getActivityLog.push(opts);
      const isBaseline = opts && opts.limit === 1 && !opts.function;
      if (isBaseline) {
        return { entries: [{ seq_no: overrides.baselineSeq ?? 5 }], next_seq: null };
      }
      return { entries: overrides.activityEntries || [], next_seq: null };
    }
  }

  class FakeTenantClient {
    constructor(config) {
      this.config = config;
      this.tenant = {
        me: async () => overrides.tenantMe || { tenant: TENANT_DID, status: 'active' },
      };
      this.contracts = {
        list: async () => {
          calls.contractsList.push(true);
          return overrides.contracts || [CONTRACT_NAME];
        },
      };
    }
  }

  const sdk = {
    setEnvironment(env) { calls.setEnvironment.push(env); },
    getNodeUrl: () => 'https://testnet.example.invalid',
    eth_get_address: (key) => `addr:${key.length}`,
    loadWasmComponent: async () => ({ kind: 'fake-wasm' }),
    resolveTrustAnchor: async () => ({ kind: 'fake-trust-anchor' }),
    metamask_sign: (address, opts, key) => {
      calls.tenantSignKeys.push(key);
      return () => {};
    },
    createEthAuthInput: (address) => ({ address }),
    T3nClient: FakeT3nClient,
    TenantClient: FakeTenantClient,
    createOrgDataClientFromSession: () => ({
      listAgents: async (input) => {
        calls.listAgents.push(input);
        return overrides.agents || { agents: [{ did: AGENT_DID, name: 'KAVACH agent', kind: 'agent', contract_count: 1 }], next_cursor: null };
      },
    }),
    discoverWhoami: async (opts) => {
      calls.discoverWhoami.push(opts);
      if (overrides.whoamiError) throw overrides.whoamiError;
      return overrides.whoami || {
        did: AGENT_DID,
        organisations: overrides.organisations || [TENANT_DID],
        owner: TENANT_DID,
        name: 'KAVACH agent',
      };
    },
    discoverCheckDelegation: async (opts, params) => {
      calls.discoverCheckDelegation.push({ opts, params });
      if (overrides.delegationError) throw overrides.delegationError;
      return overrides.delegation || { authorised: true, disclosed: true, satisfied: [], missing: [] };
    },
    discoverDescribeContract: async (opts, params) => {
      calls.discoverDescribeContract.push({ opts, params });
      if (overrides.describeError) throw overrides.describeError;
      return overrides.describe || {
        contract: params.contract,
        version: '0.1.0',
        descriptor: {
          name: 'agent-vault',
          summary: 'Private customer vault with boolean checks',
          tags: ['vault'],
          functions: [
            { name: 'store', mutates: true },
            { name: 'check', mutates: false },
            { name: 'forget', mutates: true },
          ],
        },
      };
    },
    discoverListContracts: async (opts, params) => {
      calls.discoverListContracts.push({ opts, params });
      if (overrides.listContractsError) throw overrides.listContractsError;
      return overrides.agentListContracts || { scope: params.scope, contracts: [], next_offset: null };
    },
    invoke: async (opts) => {
      calls.invoke.push(opts);
      if (overrides.invokeError) throw overrides.invokeError;
      return overrides.invokeResult || {
        answers: { min_age: true, kyc_verified: true },
        custom: { vault_op: 'check', all_passed: 'true' },
      };
    },
  };

  return { sdk, calls };
}

function makeEnv(extra = {}) {
  return {
    T3N_API_KEY: TENANT_KEY,
    T3_AGENT_API_KEY: AGENT_KEY,
    T3_TENANT_DID: TENANT_DID,
    ...extra,
  };
}

function makeClient({ sdk, env = makeEnv(), config = {} } = {}) {
  return new T3AgentClient({
    expectedTenantDid: TENANT_DID,
    expectedAgentDid: AGENT_DID,
    organisationDid: TENANT_DID,
    contractName: CONTRACT_NAME,
    ...config,
  }, { env, sdk: sdk || makeSdk().sdk });
}

async function expectError(promise, code) {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof T3AgentError, `expected T3AgentError, got ${error}`);
    assert.strictEqual(error.code, code);
    return error;
  }
  assert.fail(`expected ${code} but call succeeded`);
}

describe('T3 agent credentials', () => {
  test('agent credential is never read from T3N_API_KEY', async () => {
    const { sdk, calls } = makeSdk();
    const client = makeClient({
      sdk,
      env: { T3N_API_KEY: TENANT_KEY, T3_TENANT_DID: TENANT_DID },
    });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.AGENT_CREDENTIAL_MISSING);
    assert.strictEqual(calls.discoverWhoami.length, 0, 'no request may be sent without an agent key');
  });

  test('reused tenant key is refused before any SDK request', async () => {
    const { sdk, calls } = makeSdk();
    const client = makeClient({
      sdk,
      env: makeEnv({ T3_AGENT_API_KEY: TENANT_KEY }),
    });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.CREDENTIAL_REUSE);
    await expectError(client.ownerStatus(), T3_AGENT_ERROR_CODES.CREDENTIAL_REUSE);
    assert.strictEqual(calls.discoverWhoami.length, 0);
    assert.strictEqual(calls.setEnvironment.length, 0);
  });

  test('describeCredentials reports fingerprints and presence, never raw keys', () => {
    const client = makeClient({ env: makeEnv() });
    const described = client.describeCredentials();
    assert.strictEqual(described.tenantKey.present, true);
    assert.strictEqual(described.agentKey.present, true);
    assert.strictEqual(described.reused, false);
    assert.notStrictEqual(described.tenantKey.fingerprint, described.agentKey.fingerprint);
    assert.match(described.tenantKey.fingerprint, /^sha256:[0-9a-f]{12}$/);
    const text = JSON.stringify(described);
    assert.ok(!text.includes(TENANT_KEY));
    assert.ok(!text.includes(AGENT_KEY));
  });

  test('only testnet is allowed', async () => {
    const { sdk } = makeSdk();
    const client = makeClient({ sdk, config: { environment: 'production' } });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.ENVIRONMENT_NOT_ALLOWED);
    await expectError(client.ownerStatus(), T3_AGENT_ERROR_CODES.ENVIRONMENT_NOT_ALLOWED);
  });

  test('sanitizeText removes secrets and key-shaped tokens', () => {
    const text = sanitizeText(`boom ${TENANT_KEY} and t3n_key_other_123 and ${AGENT_KEY}`, [TENANT_KEY, AGENT_KEY]);
    assert.ok(!text.includes(TENANT_KEY));
    assert.ok(!text.includes(AGENT_KEY));
    assert.ok(!text.includes('t3n_key_other_123'));
    assert.match(text, /\[REDACTED\]/);
    assert.strictEqual(fingerprintSecret(''), null);
  });
});

describe('T3 agent identity', () => {
  test('whoami uses the agent key and returns observed identity', async () => {
    const { sdk, calls } = makeSdk();
    const client = makeClient({ sdk });
    const who = await client.whoami();
    assert.strictEqual(who.did, AGENT_DID);
    assert.deepStrictEqual(who.organisations, [TENANT_DID]);
    assert.strictEqual(who.owner, TENANT_DID);
    assert.strictEqual(calls.discoverWhoami.length, 1);
    assert.strictEqual(calls.discoverWhoami[0].apiKey, AGENT_KEY);
    assert.notStrictEqual(calls.discoverWhoami[0].apiKey, TENANT_KEY);
    assert.ok(JSON.stringify(who).indexOf(AGENT_KEY) === -1);
  });

  test('agent DID must not be the tenant DID', async () => {
    const { sdk } = makeSdk({ whoami: { did: TENANT_DID, organisations: [TENANT_DID], owner: TENANT_DID } });
    const client = makeClient({ sdk });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.AGENT_DID_EQUALS_TENANT);
  });

  test('expected agent DID mismatch fails closed', async () => {
    const { sdk } = makeSdk();
    const client = makeClient({
      sdk,
      config: { expectedAgentDid: `did:t3n:${'c'.repeat(40)}` },
    });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.AGENT_DID_MISMATCH);
  });

  test('agent must belong to the configured organisation', async () => {
    const { sdk } = makeSdk({ organisations: [`did:t3n:${'d'.repeat(40)}`] });
    const client = makeClient({ sdk });
    await expectError(client.whoami(), T3_AGENT_ERROR_CODES.AGENT_NOT_IN_ORGANISATION);
  });

  test('SDK error that echoes a key is sanitized', async () => {
    const { sdk } = makeSdk({
      whoamiError: new Error(`403 rejected key ${AGENT_KEY} and ${TENANT_KEY}`),
    });
    const client = makeClient({ sdk });
    const error = await expectError(client.whoami(), T3_AGENT_ERROR_CODES.AGENT_DISCOVERY_FAILED);
    assert.ok(!error.message.includes(AGENT_KEY));
    assert.ok(!error.message.includes(TENANT_KEY));
  });
});

describe('T3 owner session and tenant verification', () => {
  test('ownerStatus observes tenant DID from the platform and lists org assets', async () => {
    const { sdk, calls } = makeSdk({
      grants: [{ grantee: AGENT_DID, contract_id: CONTRACT_NAME, function: 'check', scopes: [], allowed_hosts: [], window: null }],
      contracts: [CONTRACT_NAME],
      agents: { agents: [{ did: AGENT_DID, name: 'KAVACH agent', kind: 'agent', contract_count: 1 }], next_cursor: null },
    });
    const client = makeClient({ sdk, config: { contractName: null, expectedAgentDid: AGENT_DID, organisationDid: null } });
    const status = await client.ownerStatus();
    assert.strictEqual(status.tenantDid, TENANT_DID);
    assert.strictEqual(status.tenantDidMatchesExpected, true);
    assert.deepStrictEqual(status.organisations, [TENANT_DID]);
    assert.deepStrictEqual(status.contracts, [CONTRACT_NAME]);
    assert.strictEqual(status.balance.available, 5000);
    assert.strictEqual(status.agents.length, 1);
    assert.strictEqual(status.agents[0].agents[0].did, AGENT_DID);
    assert.strictEqual(status.delegationGrants.length, 1);
    assert.strictEqual(status.delegationGrants[0].function, 'check');
    assert.deepStrictEqual(status.errors, []);
    assert.strictEqual(calls.tenantSignKeys[0], TENANT_KEY, 'owner session uses the tenant key');
    assert.ok(!JSON.stringify(status).includes(TENANT_KEY));
    assert.ok(!JSON.stringify(status).includes(AGENT_KEY));
  });

  test('expected tenant DID is verified, not assumed', async () => {
    const { sdk } = makeSdk({ tenantMe: { tenant: `did:t3n:${'e'.repeat(40)}`, status: 'active' } });
    const client = makeClient({ sdk });
    const error = await expectError(client.ownerStatus(), T3_AGENT_ERROR_CODES.TENANT_DID_MISMATCH);
    assert.strictEqual(error.details.expectedTenantDid, TENANT_DID);
    assert.strictEqual(error.details.observedTenantDid, `did:t3n:${'e'.repeat(40)}`);
  });

  test('ownerStatus fails closed without the tenant credential', async () => {
    const { sdk } = makeSdk();
    const client = makeClient({ sdk, env: { T3_AGENT_API_KEY: AGENT_KEY } });
    await expectError(client.ownerStatus(), T3_AGENT_ERROR_CODES.TENANT_CREDENTIAL_MISSING);
  });
});

describe('T3 contract name resolution and describe', () => {
  test('resolves the single vault contract from the tenant inventory', async () => {
    const { sdk, calls } = makeSdk({ contracts: [`z:${HEX_A}:other`, CONTRACT_NAME] });
    const client = makeClient({ sdk, config: { contractName: null, contractTail: null } });
    const name = await client.resolveContractName();
    assert.strictEqual(name, CONTRACT_NAME);
    assert.ok(calls.contractsList.length >= 1);
  });

  test('a tail is canonicalized against the verified tenant DID', async () => {
    const { sdk } = makeSdk();
    const client = makeClient({ sdk, config: { contractName: 'agent-vault' } });
    assert.strictEqual(await client.resolveContractName(), CONTRACT_NAME);
  });

  test('ambiguous discovery fails closed with candidate names', async () => {
    const { sdk } = makeSdk({ contracts: [`z:${HEX_A}:vault-one`, `z:${HEX_A}:vault-two`] });
    const client = makeClient({ sdk, config: { contractName: null, contractTail: null } });
    const error = await expectError(client.resolveContractName(), T3_AGENT_ERROR_CODES.CONTRACT_NAME_UNRESOLVED);
    assert.deepStrictEqual(error.details.candidates.sort(), [`z:${HEX_A}:vault-one`, `z:${HEX_A}:vault-two`].sort());
  });

  test('describe uses the agent key and returns version and functions', async () => {
    const { sdk, calls } = makeSdk();
    const client = makeClient({ sdk });
    const described = await client.describeContract();
    assert.strictEqual(described.contract, CONTRACT_NAME);
    assert.strictEqual(described.version, '0.1.0');
    assert.strictEqual(described.summary, 'Private customer vault with boolean checks');
    assert.deepStrictEqual(described.functions.map((f) => f.name), ['store', 'check', 'forget']);
    assert.strictEqual(calls.discoverDescribeContract[0].opts.apiKey, AGENT_KEY);
    assert.strictEqual(calls.discoverDescribeContract[0].params.contract, CONTRACT_NAME);
  });
});

describe('T3 delegation verdict', () => {
  test('authorised verdict requires disclosed:true as well as authorised:true', async () => {
    const { sdk, calls } = makeSdk({ delegation: { authorised: true, disclosed: true, satisfied: [], missing: [] } });
    const client = makeClient({ sdk });
    const verdict = await client.checkDelegation({ piiDid: TENANT_DID });
    assert.strictEqual(verdict.authorised, true);
    assert.strictEqual(verdict.disclosed, true);
    assert.deepStrictEqual(verdict.functions, ['check']);
    assert.strictEqual(calls.discoverCheckDelegation[0].opts.apiKey, AGENT_KEY);
    assert.deepStrictEqual(calls.discoverCheckDelegation[0].params, {
      contract: CONTRACT_NAME,
      pii_did: TENANT_DID,
      functions: ['check'],
      scopes: [],
    });
  });

  test('undisclosed uniform verdict is never treated as authorised', async () => {
    const { sdk } = makeSdk({ delegation: { authorised: true, disclosed: false, satisfied: [], missing: [] } });
    const client = makeClient({ sdk });
    const verdict = await client.checkDelegation({ piiDid: TENANT_DID });
    assert.strictEqual(verdict.authorised, false);
  });
});

describe('T3 agent check invocation', () => {
  test('invokes contract 1281 check as the agent with evidence baseline', async () => {
    const { sdk, calls } = makeSdk({ baselineSeq: 41 });
    const client = makeClient({ sdk });
    const input = { rules: { min_age: 18, kyc_verified: true } };
    const result = await client.invokeCheck({ input });

    assert.strictEqual(result.agentDid, AGENT_DID);
    assert.strictEqual(result.contractId, '1281');
    assert.strictEqual(result.contractVersion, '0.1.0');
    assert.strictEqual(result.functionName, 'check');
    assert.strictEqual(result.piiDid, TENANT_DID);
    assert.deepStrictEqual(result.answers, { min_age: true, kyc_verified: true });
    assert.strictEqual(result.custom.vault_op, 'check');
    assert.strictEqual(result.baselineSeq, 41);

    assert.strictEqual(calls.invoke.length, 1);
    assert.strictEqual(calls.invoke[0].apiKey, AGENT_KEY);
    assert.notStrictEqual(calls.invoke[0].apiKey, TENANT_KEY);
    assert.deepStrictEqual(calls.invoke[0].request, {
      contract_id: '1281',
      contract_version: '0.1.0',
      function_name: 'check',
      pii_did: TENANT_DID,
      input,
    });
    assert.strictEqual(calls.getActivityLog.length, 1, 'a baseline read happens before invoking');
    assert.strictEqual(calls.getActivityLog[0].limit, 1);
  });

  test('delegation refusal stops before invoke', async () => {
    const { sdk, calls } = makeSdk({ delegation: { authorised: false, disclosed: true, satisfied: [], missing: [{ grant: 'member_delegation', contract: CONTRACT_NAME, functions: ['check'], scopes: [] }] } });
    const client = makeClient({ sdk });
    await expectError(client.invokeCheck({ input: { rules: { min_age: 18 } } }), T3_AGENT_ERROR_CODES.DELEGATION_NOT_AUTHORISED);
    assert.strictEqual(calls.invoke.length, 0);
  });

  test('non-boolean answers are rejected rather than passed through', async () => {
    const { sdk } = makeSdk({ invokeResult: { answers: { name: 'Alex Example' } } });
    const client = makeClient({ sdk });
    await expectError(client.invokeCheck({ input: { rules: { min_age: 18 } } }), T3_AGENT_ERROR_CODES.INVALID_CHECK_RESPONSE);
  });

  test('invoke failure is sanitized and keeps its HTTP status', async () => {
    const failure = Object.assign(new Error(`403 refused ${AGENT_KEY} ${TENANT_KEY}`), { status: 403 });
    const { sdk } = makeSdk({ invokeError: failure });
    const client = makeClient({ sdk });
    const error = await expectError(client.invokeCheck({ input: { rules: { min_age: 18 } } }), T3_AGENT_ERROR_CODES.AGENT_INVOKE_FAILED);
    assert.strictEqual(error.details.status, 403);
    assert.ok(!error.message.includes(AGENT_KEY));
    assert.ok(!error.message.includes(TENANT_KEY));
  });

  test('input must be a JSON object', async () => {
    const client = makeClient();
    await expectError(client.invokeCheck({ input: 'not-an-object' }), T3_AGENT_ERROR_CODES.INVALID_INPUT);
  });
});

describe('T3 activity-log verification', () => {
  const goodEntry = {
    seq_no: 42,
    hash: 'f'.repeat(64),
    timestamp_ms: 1700000000000,
    caller_type: 'agent',
    actor: AGENT_DID,
    on_behalf_of: TENANT_DID,
    org: TENANT_DID,
    contract: CONTRACT_NAME,
    function: 'check',
    outcome: 'success',
    custom: { vault_op: 'check', all_passed: 'true' },
  };

  test('a matching success entry verifies the call with platform evidence', async () => {
    const { sdk, calls } = makeSdk({ activityEntries: [goodEntry] });
    const client = makeClient({ sdk });
    const result = await client.verifyActivity({
      sinceSeq: 41,
      agentDid: AGENT_DID,
      contractName: CONTRACT_NAME,
      functionName: 'check',
      expectedCustom: { vault_op: 'check' },
    });
    assert.strictEqual(result.verified, true);
    assert.strictEqual(result.entry.seq_no, 42);
    assert.strictEqual(result.entry.hash, 'f'.repeat(64));
    assert.strictEqual(result.entry.actor, AGENT_DID);
    assert.strictEqual(result.entry.on_behalf_of, TENANT_DID);
    assert.strictEqual(result.entry.outcome, 'success');
    assert.strictEqual(result.entry.custom.vault_op, 'check');
    assert.strictEqual(calls.getActivityLog[0].did, AGENT_DID);
    assert.strictEqual(calls.getActivityLog[0].caller_type, 'agent');
    assert.strictEqual(calls.getActivityLog[0].function, 'check');
    assert.strictEqual(calls.getActivityLog[0].contract, CONTRACT_NAME);
  });

  test('entry at or before the baseline seq does not count', async () => {
    const { sdk } = makeSdk({ activityEntries: [{ ...goodEntry, seq_no: 41 }] });
    const client = makeClient({ sdk });
    const result = await client.verifyActivity({ sinceSeq: 41, agentDid: AGENT_DID, contractName: CONTRACT_NAME });
    assert.strictEqual(result.verified, false);
    assert.strictEqual(result.reason, 'NO_MATCHING_ACTIVITY_ENTRY');
  });

  test('denied outcome, wrong owner and wrong custom label are all rejected', async () => {
    for (const entry of [
      { ...goodEntry, outcome: 'denied' },
      { ...goodEntry, outcome: 'error' },
      { ...goodEntry, on_behalf_of: `did:t3n:${'c'.repeat(40)}` },
      { ...goodEntry, actor: TENANT_DID },
      { ...goodEntry, custom: { vault_op: 'store' } },
    ]) {
      const { sdk } = makeSdk({ activityEntries: [entry] });
      const client = makeClient({ sdk });
      const result = await client.verifyActivity({
        sinceSeq: 41,
        agentDid: AGENT_DID,
        contractName: CONTRACT_NAME,
        expectedCustom: { vault_op: 'check' },
      });
      assert.strictEqual(result.verified, false, `entry should not verify: ${JSON.stringify(entry)}`);
    }
  });

  test('no entries is an honest unverified result, not an error or a pass', async () => {
    const { sdk } = makeSdk({ activityEntries: [] });
    const client = makeClient({ sdk });
    const result = await client.verifyActivity({ sinceSeq: 0, agentDid: AGENT_DID, contractName: CONTRACT_NAME });
    assert.strictEqual(result.verified, false);
    assert.strictEqual(result.checkedEntries, 0);
  });
});

describe('T3 agent adapter', () => {
  test('adapter is disabled unless explicitly enabled and writes fail closed', async () => {
    const adapter = new T3AgentAnchorAdapter({});
    assert.strictEqual(adapter.isEnabled(), false);
    const init = await adapter.initialize();
    assert.strictEqual(init.success, false);
    assert.strictEqual(init.skipped, true);
    const anchored = await adapter.anchorSessionEvidence({ any: 'packet' });
    assert.strictEqual(anchored.success, false);
    assert.strictEqual(anchored.skipped, true);
  });

  test('enabled adapter initializes with agent identity and still refuses anchoring', async () => {
    const { sdk } = makeSdk();
    const adapter = new T3AgentAnchorAdapter({
      enabled: true,
      environment: 'testnet',
      expectedTenantDid: TENANT_DID,
      expectedAgentDid: AGENT_DID,
      organisationDid: TENANT_DID,
      contractName: CONTRACT_NAME,
      client: makeClient({ sdk }),
    });
    const init = await adapter.initialize();
    assert.strictEqual(init.success, true);
    assert.strictEqual(init.agentDid, AGENT_DID);
    assert.strictEqual(adapter.getReceiptType(), 't3-agent-check');

    const anchored = await adapter.anchorSessionEvidence({});
    assert.strictEqual(anchored.success, false);
    assert.strictEqual(anchored.code, 'AGENT_WRITE_UNSUPPORTED');
    const verified = await adapter.verifyAnchoredEvidence('key');
    assert.strictEqual(verified.success, false);
    assert.strictEqual(verified.found, false);
  });

  test('checkPolicyRules returns booleans plus activity evidence', async () => {
    const activityEntry = {
      seq_no: 77,
      hash: 'a'.repeat(64),
      timestamp_ms: 1,
      caller_type: 'agent',
      actor: AGENT_DID,
      on_behalf_of: TENANT_DID,
      org: TENANT_DID,
      contract: CONTRACT_NAME,
      function: 'check',
      outcome: 'success',
      custom: { vault_op: 'check' },
    };
    const { sdk } = makeSdk({ baselineSeq: 76, activityEntries: [activityEntry] });
    const adapter = new T3AgentAnchorAdapter({
      enabled: true,
      environment: 'testnet',
      expectedTenantDid: TENANT_DID,
      expectedAgentDid: AGENT_DID,
      organisationDid: TENANT_DID,
      contractName: CONTRACT_NAME,
      client: makeClient({ sdk }),
    });
    const result = await adapter.checkPolicyRules(
      { rules: { min_age: 18 } },
      { expectedCustom: { vault_op: 'check' } },
    );
    assert.strictEqual(result.success, true);
    assert.deepStrictEqual(result.answers, { min_age: true, kyc_verified: true });
    assert.strictEqual(result.activity.verified, true);
    assert.strictEqual(result.activity.entry.seq_no, 77);
    assert.strictEqual(result.receiptType, 't3-agent-check');
  });

  test('checkPolicyRules fails closed when delegation is missing', async () => {
    const { sdk } = makeSdk({ delegation: { authorised: false, disclosed: true, satisfied: [], missing: [] } });
    const adapter = new T3AgentAnchorAdapter({
      enabled: true,
      expectedTenantDid: TENANT_DID,
      expectedAgentDid: AGENT_DID,
      organisationDid: TENANT_DID,
      contractName: CONTRACT_NAME,
      client: makeClient({ sdk }),
    });
    const result = await adapter.checkPolicyRules({ rules: { min_age: 18 } });
    assert.strictEqual(result.success, false);
    assert.strictEqual(result.code, T3_AGENT_ERROR_CODES.DELEGATION_NOT_AUTHORISED);
  });

  test('pipeline factory registers t3-agent without changing the default local path', async () => {
    const adapter = createEvidenceAdapter(AdapterType.T3_AGENT, {});
    assert.ok(adapter instanceof T3AgentAnchorAdapter);
    assert.strictEqual(AdapterType.T3_AGENT, 't3-agent');
    assert.strictEqual(AdapterType.LOCAL, 'local');
    assert.strictEqual(AdapterType.T3, 't3');

    const pipeline = new EvidencePipeline({
      projectId: 'kavach',
      sourceId: 'kilo-observer',
      adapters: ['local', 't3-agent'],
      adapterConfigs: { local: {}, 't3-agent': {} },
    });
    const init = await pipeline.initialize();
    assert.strictEqual(init.success, true);
    assert.ok(pipeline.getAdapter('local'));
    assert.ok(pipeline.getAdapter('t3-agent'));
    assert.strictEqual(pipeline.getAdapter('t3-agent').isEnabled(), false);
  });

  test('T3 agent modules never reference evaluatePolicy', () => {
    for (const file of [
      'src/adapters/t3/t3-agent-client.js',
      'src/adapters/t3/t3-agent-anchor-adapter.js',
      'scripts/t3-agent-cli.js',
    ]) {
      const source = fs.readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');
      assert.ok(!/evaluatePolicy/.test(source), `${file} must not touch policy evaluation`);
      assert.ok(!/createAgent\(|fundAgent\(|updateMemberDelegation\(/.test(source), `${file} must stay read-only`);
    }
  });
});

describe('kavach t3 CLI', () => {
  function captureWrite() {
    const lines = [];
    return { lines, write: (line) => lines.push(line) };
  }

  test('agent-status reports identity, contract and delegation', async () => {
    const { sdk } = makeSdk();
    const out = captureWrite();
    const code = await runT3AgentCommand(['agent-status'], { env: makeEnv(), sdk, write: out.write });
    assert.strictEqual(code, 0);
    const json = JSON.parse(out.lines.join('\n'));
    assert.strictEqual(json.ok, true);
    assert.strictEqual(json.whoami.did, AGENT_DID);
    assert.strictEqual(json.contract.version, '0.1.0');
    assert.strictEqual(json.delegation.authorised, true);
    assert.ok(!out.lines.join('\n').includes(AGENT_KEY));
    assert.ok(!out.lines.join('\n').includes(TENANT_KEY));
  });

  test('check invokes the agent, verifies the activity entry and returns booleans only', async () => {
    const entry = {
      seq_no: 12,
      hash: 'e'.repeat(64),
      timestamp_ms: 1700000000000,
      caller_type: 'agent',
      actor: AGENT_DID,
      on_behalf_of: TENANT_DID,
      org: TENANT_DID,
      contract: CONTRACT_NAME,
      function: 'check',
      outcome: 'success',
      custom: { vault_op: 'check', all_passed: 'true' },
    };
    const { sdk, calls } = makeSdk({ baselineSeq: 11, activityEntries: [entry] });
    const out = captureWrite();
    const code = await runT3AgentCommand(
      ['check', '--rules-json', JSON.stringify({ rules: { min_age: 18 } })],
      { env: makeEnv(), sdk, write: out.write },
    );
    assert.strictEqual(code, 0);
    const json = JSON.parse(out.lines.join('\n'));
    assert.strictEqual(json.ok, true);
    assert.strictEqual(json.invocation.contractId, '1281');
    assert.deepStrictEqual(json.invocation.answers, { min_age: true, kyc_verified: true });
    assert.strictEqual(json.verification.verified, true);
    assert.strictEqual(json.verification.entry.seq_no, 12);
    assert.strictEqual(calls.invoke.length, 1);
    assert.strictEqual(calls.invoke[0].apiKey, AGENT_KEY);
  });

  test('check fails with non-zero exit when the activity entry is absent', async () => {
    const { sdk } = makeSdk({ baselineSeq: 11, activityEntries: [] });
    const out = captureWrite();
    const code = await runT3AgentCommand(
      ['check', '--rules-json', JSON.stringify({ rules: { min_age: 18 } })],
      { env: makeEnv(), sdk, write: out.write },
    );
    assert.strictEqual(code, 1);
    const json = JSON.parse(out.lines.join('\n'));
    assert.strictEqual(json.ok, false);
    assert.strictEqual(json.verification.verified, false);
    assert.strictEqual(json.invocation.answers.min_age, true);
  });

  test('verify requires a matching entry and honours --since-seq', async () => {
    const entry = {
      seq_no: 20,
      hash: 'd'.repeat(64),
      timestamp_ms: 1700000000000,
      caller_type: 'agent',
      actor: AGENT_DID,
      on_behalf_of: TENANT_DID,
      org: TENANT_DID,
      contract: CONTRACT_NAME,
      function: 'check',
      outcome: 'success',
      custom: { vault_op: 'check' },
    };
    const { sdk } = makeSdk({ activityEntries: [entry] });
    const out = captureWrite();
    const okCode = await runT3AgentCommand(['verify', '--since-seq', '19'], { env: makeEnv(), sdk, write: out.write });
    assert.strictEqual(okCode, 0);
    const okJson = JSON.parse(out.lines.join('\n'));
    assert.strictEqual(okJson.verification.verified, true);
    assert.strictEqual(okJson.verification.entry.seq_no, 20);

    const out2 = captureWrite();
    const failCode = await runT3AgentCommand(['verify', '--since-seq', '20'], { env: makeEnv(), sdk, write: out2.write });
    assert.strictEqual(failCode, 1);
    assert.strictEqual(JSON.parse(out2.lines.join('\n')).verification.verified, false);
  });

  test('status surfaces credential state and owner discovery without secrets', async () => {
    const { sdk } = makeSdk();
    const out = captureWrite();
    const code = await runT3AgentCommand(['status'], { env: makeEnv(), sdk, write: out.write });
    assert.strictEqual(code, 0);
    const text = out.lines.join('\n');
    const json = JSON.parse(text);
    assert.strictEqual(json.ok, true);
    assert.strictEqual(json.tenantDid, TENANT_DID);
    assert.strictEqual(json.agentCredential.reused, false);
    assert.ok(!text.includes(TENANT_KEY));
    assert.ok(!text.includes(AGENT_KEY));
  });

  test('CLI refuses a reused key and a non-testnet environment', async () => {
    const { sdk } = makeSdk();
    const out = captureWrite();
    const reusedCode = await runT3AgentCommand(['agent-status'], {
      env: makeEnv({ T3_AGENT_API_KEY: TENANT_KEY }),
      sdk,
      write: out.write,
    });
    assert.strictEqual(reusedCode, 1);
    assert.strictEqual(JSON.parse(out.lines.join('\n')).error.code, T3_AGENT_ERROR_CODES.CREDENTIAL_REUSE);

    const out2 = captureWrite();
    const prodCode = await runT3AgentCommand(['agent-status'], {
      env: makeEnv({ T3_AGENT_ENVIRONMENT: 'production' }),
      sdk,
      write: out2.write,
    });
    assert.strictEqual(prodCode, 1);
    assert.strictEqual(JSON.parse(out2.lines.join('\n')).error.code, T3_AGENT_ERROR_CODES.ENVIRONMENT_NOT_ALLOWED);
  });

  test('missing agent credential produces a clear, non-zero error', async () => {
    const { sdk } = makeSdk();
    const out = captureWrite();
    const code = await runT3AgentCommand(['agent-status'], {
      env: { T3N_API_KEY: TENANT_KEY, T3_TENANT_DID: TENANT_DID },
      sdk,
      write: out.write,
    });
    assert.strictEqual(code, 1);
    assert.strictEqual(JSON.parse(out.lines.join('\n')).error.code, T3_AGENT_ERROR_CODES.AGENT_CREDENTIAL_MISSING);
  });
});
