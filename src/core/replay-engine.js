'use strict';

import {
  PolicyEngine,
  DECISION_ALLOW,
  DECISION_DENY,
  DECISION_REQUIRE_APPROVAL,
  DECISION_NEEDS_REVIEW,
} from './policy-engine.js';
import { ActionContext, buildActionContextFromEvent, isActionContextComplete } from './action-context.js';

const REPLAY_RESULT_CHANGED = 'changed';
const REPLAY_RESULT_UNCHANGED = 'unchanged';
const REPLAY_RESULT_NEWLY_DENIED = 'newly-denied';
const REPLAY_RESULT_NEWLY_ALLOWED = 'newly-allowed';
const REPLAY_RESULT_NEWLY_REQUIRES_APPROVAL = 'newly-requires-approval';

export {
  REPLAY_RESULT_CHANGED,
  REPLAY_RESULT_UNCHANGED,
  REPLAY_RESULT_NEWLY_DENIED,
  REPLAY_RESULT_NEWLY_ALLOWED,
  REPLAY_RESULT_NEWLY_REQUIRES_APPROVAL,
};

export class ReplayResult {
  constructor({
    eventId,
    sessionId,
    actionType,
    resourceType,
    resource,
    originalDecision,
    originalReason,
    alternativeDecision,
    alternativeReason,
    changed,
    changeType,
    uncertainty,
    missingContext,
  }) {
    this.eventId = eventId;
    this.sessionId = sessionId;
    this.actionType = actionType;
    this.resourceType = resourceType;
    this.resource = resource;
    this.originalDecision = originalDecision;
    this.originalReason = originalReason;
    this.alternativeDecision = alternativeDecision;
    this.alternativeReason = alternativeReason;
    this.changed = changed;
    this.changeType = changeType;
    this.uncertainty = uncertainty;
    this.missingContext = missingContext;
    this.timestampNs = Date.now();
  }

  toJSON() {
    return {
      eventId: this.eventId,
      sessionId: this.sessionId,
      actionType: this.actionType,
      resourceType: this.resourceType,
      resource: this.resource,
      originalDecision: this.originalDecision,
      originalReason: this.originalReason,
      alternativeDecision: this.alternativeDecision,
      alternativeReason: this.alternativeReason,
      changed: this.changed,
      changeType: this.changeType,
      uncertainty: this.uncertainty,
      missingContext: this.missingContext,
      timestampNs: this.timestampNs,
    };
  }
}

export class ReplayEngine {
  constructor(options = {}) {
    this.workspaceRoot = options.workspaceRoot || process.cwd();
    this.policies = options.policies || new Map(); // policyVersion -> PolicyEngine
    this.replayResults = options.replayResults || []; // Store replay results separately
  }

  /**
   * Register a policy version for replay evaluation.
   * Policies are stored separately from original event history.
   */
  registerPolicy(policyVersion, policy) {
    const engine = new PolicyEngine({
      workspaceRoot: this.workspaceRoot,
      policies: policy.policies || [],
      requireApproval: policy.requireApproval || [],
    });
    this.policies.set(policyVersion, engine);
  }

  /**
   * Get or create a policy engine for a version.
   * If not registered, creates an empty (default-deny) engine.
   */
  getPolicyEngine(policyVersion) {
    if (this.policies.has(policyVersion)) {
      return this.policies.get(policyVersion);
    }
    // Return empty engine (default-deny all) for unknown versions
    return new PolicyEngine({ workspaceRoot: this.workspaceRoot });
  }

  /**
   * Replay a single recorded action under an alternative policy.
   * Deterministic - no LLM calls, no side effects, no file writes.
   */
  replayAction(actionContext, alternativePolicyVersion) {
    const altEngine = this.getPolicyEngine(alternativePolicyVersion);

    // Check if context is complete enough for evaluation
    if (!isActionContextComplete(actionContext)) {
      return new ReplayResult({
        eventId: actionContext.eventId,
        sessionId: actionContext.sessionId,
        actionType: actionContext.actionType,
        resourceType: actionContext.resourceType,
        resource: actionContext.resource,
        originalDecision: actionContext.originalDecision,
        originalReason: actionContext.originalReason,
        alternativeDecision: DECISION_NEEDS_REVIEW,
        alternativeReason: 'Insufficient context for policy evaluation',
        changed: false,
        changeType: null,
        uncertainty: 'high',
        missingContext: ['actionType', 'resourceType', 'resource'].filter(
          f => !actionContext[f]
        ),
      });
    }

    // Evaluate under alternative policy
    const altDecision = altEngine.evaluate({
      capability: this._capabilityFromAction(actionContext),
      resource: actionContext.resource,
    });

    const changed = altDecision.decision !== actionContext.originalDecision;

    let changeType = null;
    if (changed) {
      if (altDecision.decision === DECISION_DENY && actionContext.originalDecision !== DECISION_DENY) {
        changeType = REPLAY_RESULT_NEWLY_DENIED;
      } else if (altDecision.decision === DECISION_ALLOW && actionContext.originalDecision !== DECISION_ALLOW) {
        changeType = REPLAY_RESULT_NEWLY_ALLOWED;
      } else if (altDecision.decision === DECISION_REQUIRE_APPROVAL && actionContext.originalDecision !== DECISION_REQUIRE_APPROVAL) {
        changeType = REPLAY_RESULT_NEWLY_REQUIRES_APPROVAL;
      } else {
        changeType = REPLAY_RESULT_CHANGED;
      }
    } else {
      changeType = REPLAY_RESULT_UNCHANGED;
    }

    const result = new ReplayResult({
      eventId: actionContext.eventId,
      sessionId: actionContext.sessionId,
      actionType: actionContext.actionType,
      resourceType: actionContext.resourceType,
      resource: actionContext.resource,
      originalDecision: actionContext.originalDecision,
      originalReason: actionContext.originalReason,
      alternativeDecision: altDecision.decision,
      alternativeReason: altDecision.reason,
      changed,
      changeType,
      uncertainty: 'low',
      missingContext: [],
    });

    // Store replay result separately from original event history
    this.replayResults.push(result);

    return result;
  }

  /**
   * Replay a session's recorded actions under an alternative policy.
   * Input: sessionId, recorded events, originalPolicyVersion, alternativePolicyVersion
   * Output: comparison results for each action
   */
  replaySession(sessionId, events, alternativePolicyVersion, originalPolicyVersion = 'default') {
    const results = [];
    let changedCount = 0;
    let newlyDenied = 0;
    let newlyAllowed = 0;
    let newlyRequiresApproval = 0;
    let unchangedCount = 0;
    let needsReviewCount = 0;

    for (const event of events) {
      // Build ActionContext from recorded event
      const actionContext = buildActionContextFromEvent(event, {
        workspaceRoot: this.workspaceRoot,
        policyVersion: originalPolicyVersion,
      });

      // Replay under alternative policy
      const result = this.replayAction(actionContext, alternativePolicyVersion);
      results.push(result);

      if (result.changed) {
        changedCount++;
        if (result.changeType === REPLAY_RESULT_NEWLY_DENIED) newlyDenied++;
        if (result.changeType === REPLAY_RESULT_NEWLY_ALLOWED) newlyAllowed++;
        if (result.changeType === REPLAY_RESULT_NEWLY_REQUIRES_APPROVAL) newlyRequiresApproval++;
      } else {
        unchangedCount++;
      }
      if (result.alternativeDecision === DECISION_NEEDS_REVIEW) {
        needsReviewCount++;
      }
    }

    const summary = {
      sessionId,
      originalPolicyVersion,
      alternativePolicyVersion,
      totalActions: results.length,
      changedCount,
      unchangedCount,
      newlyDenied,
      newlyAllowed,
      newlyRequiresApproval,
      needsReviewCount,
      timestampNs: Date.now(),
    };

    return {
      summary,
      results,
    };
  }

  /**
   * Get all replay results stored separately from original event history.
   */
  getReplayResults(sessionId = null) {
    if (sessionId) {
      return this.replayResults.filter(r => r.sessionId === sessionId);
    }
    return [...this.replayResults];
  }

  /**
   * Clear replay results (does not affect original event history).
   */
  clearReplayResults(sessionId = null) {
    if (sessionId) {
      this.replayResults = this.replayResults.filter(r => r.sessionId !== sessionId);
    } else {
      this.replayResults = [];
    }
  }

  /**
   * Map an action context to a capability for policy evaluation.
   * This is a best-effort mapping based on action type and resource.
   */
  _capabilityFromAction(action) {
    const actionType = (action.actionType || '').toLowerCase();
    const resourceType = action.resourceType;

    if (resourceType === 'path') {
      const op = (action.operation || '').toLowerCase();
      if (op === 'write' || op === 'create' || op === 'modify') return 'fs.write';
      if (op === 'delete') return 'fs.delete';
      if (op === 'move') return 'fs.move';
      return 'fs.read';
    }
    if (resourceType === 'command') return 'cmd.exec';
    if (resourceType === 'network') return 'net.connect';
    if (resourceType === 'mcp') return 'mcp.call';
    if (resourceType === 'secret') return 'secret.read';
    if (actionType.includes('tool') || actionType.includes('cmd')) return 'cmd.exec';
    if (actionType.includes('file') || actionType.includes('fs')) return 'fs.read';
    return 'system.read';
  }

  /**
   * Verify that replay is deterministic - same inputs produce same outputs.
   */
  verifyDeterminism(actionContext, alternativePolicyVersion, iterations = 3) {
    const results = [];
    for (let i = 0; i < iterations; i++) {
      results.push(this.replayAction(actionContext, alternativePolicyVersion));
    }

    const first = results[0];
    const deterministic = results.every(r =>
      r.alternativeDecision === first.alternativeDecision &&
      r.alternativeReason === first.alternativeReason &&
      r.changed === first.changed &&
      r.changeType === first.changeType
    );

    return {
      deterministic,
      iterations,
      results: results.map(r => r.toJSON()),
    };
  }
}
