'use strict';

// Optional T3 agent adapter.
//
// The deployed agent-vault contract exposes `check` to a delegated agent and
// keeps `store` / `forget` for the customer. This adapter therefore exposes
// the agent's real capability (boolean predicate checks with platform activity
// evidence) and fails closed for evidence anchoring, which an agent credential
// cannot perform. It never touches policy evaluation: a network failure here
// cannot turn a DENY into an ALLOW because the policy path does not call it.

import { EvidenceAnchorAdapter } from '../../core/evidence/evidence-anchor.js';
import {
  T3AgentClient,
  T3AgentError,
  T3_AGENT_ERROR_CODES,
  sanitizeText,
} from './t3-agent-client.js';

const WRITE_UNSUPPORTED_MESSAGE =
  'T3 agent integration is check-only: the agent credential cannot store, forget or anchor evidence';

export class T3AgentAnchorAdapter extends EvidenceAnchorAdapter {
  constructor(config = {}) {
    super({ ...config, enabled: config.enabled === true });
    this.config = {
      environment: config.environment || 'testnet',
      contractId: String(config.contractId || config.contract_id || '1281'),
      ...config,
    };
    this.client = config.client || null;
    this.initialized = false;
    this.agentDid = null;
  }

  isEnabled() {
    return this.config.enabled === true;
  }

  getReceiptType() {
    return 't3-agent-check';
  }

  async _getClient() {
    if (!this.client) {
      this.client = new T3AgentClient(this.config);
    }
    return this.client;
  }

  async initialize() {
    if (!this.isEnabled()) {
      return { success: false, error: 'T3 agent adapter is disabled', skipped: true };
    }
    if (this.initialized) return { success: true, agentDid: this.agentDid };

    try {
      const client = await this._getClient();
      const whoami = await client.whoami();
      this.agentDid = whoami.did;
      this.initialized = true;
      return {
        success: true,
        agentDid: whoami.did,
        organisations: whoami.organisations,
        owner: whoami.owner,
      };
    } catch (error) {
      this.initialized = false;
      return {
        success: false,
        code: error instanceof T3AgentError ? error.code : 'AGENT_INIT_FAILED',
        error: sanitizeText(error && error.message ? error.message : error),
      };
    }
  }

  // Fail closed: an agent cannot write to the vault map or anchor evidence.
  async anchorSessionEvidence() {
    if (!this.isEnabled()) {
      return { success: false, error: 'T3 agent adapter is disabled', skipped: true };
    }
    return {
      success: false,
      code: 'AGENT_WRITE_UNSUPPORTED',
      error: WRITE_UNSUPPORTED_MESSAGE,
    };
  }

  async verifyAnchoredEvidence() {
    if (!this.isEnabled()) {
      return { success: false, error: 'T3 agent adapter is disabled', skipped: true, found: false };
    }
    return {
      success: false,
      found: false,
      code: 'AGENT_WRITE_UNSUPPORTED',
      error: WRITE_UNSUPPORTED_MESSAGE,
    };
  }

  // The real agent capability: delegated boolean predicate check. Returns only
  // booleans plus observed activity evidence; any failure is a failed result,
  // never an empty "pass".
  async checkPolicyRules(input, options = {}) {
    if (!this.isEnabled()) {
      return { success: false, error: 'T3 agent adapter is disabled', skipped: true };
    }
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { success: false, code: T3_AGENT_ERROR_CODES.INVALID_INPUT, error: 'check input must be a JSON object' };
    }
    if (!this.initialized) {
      const init = await this.initialize();
      if (!init.success) return { success: false, code: init.code, error: init.error };
    }

    try {
      const client = await this._getClient();
      const result = await client.invokeCheck({
        input,
        contractName: options.contractName,
        contractVersion: options.contractVersion,
        piiDid: options.piiDid,
      });
      let activity = null;
      if (result.baselineSeq !== null && typeof result.baselineSeq === 'number') {
        activity = await client.verifyActivity({
          sinceSeq: result.baselineSeq,
          agentDid: result.agentDid,
          contractName: result.contractName,
          functionName: result.functionName,
          piiDid: result.piiDid,
          expectedCustom: options.expectedCustom || null,
        });
      }
      return {
        success: true,
        agentDid: result.agentDid,
        contractName: result.contractName,
        contractId: result.contractId,
        contractVersion: result.contractVersion,
        functionName: result.functionName,
        piiDid: result.piiDid,
        answers: result.answers,
        custom: result.custom,
        activity,
        receiptType: this.getReceiptType(),
      };
    } catch (error) {
      return {
        success: false,
        code: error instanceof T3AgentError ? error.code : 'AGENT_CHECK_FAILED',
        error: sanitizeText(error && error.message ? error.message : error),
      };
    }
  }

  async health() {
    const base = {
      environment: this.config.environment,
      contractId: this.config.contractId,
      agentDid: this.agentDid,
      receiptType: this.getReceiptType(),
    };
    if (!this.isEnabled()) {
      return { ...base, state: 'FAILED', error: 'T3 agent adapter is disabled in config' };
    }
    const init = await this.initialize();
    if (!init.success) {
      return { ...base, state: 'FAILED', error: init.error, code: init.code || null };
    }
    return { ...base, state: 'AGENT_READY', agentDid: this.agentDid };
  }
}

export default T3AgentAnchorAdapter;
