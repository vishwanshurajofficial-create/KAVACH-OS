'use strict';

import path from 'node:path';
import crypto from 'node:crypto';

const DECISION_ALLOW = 'ALLOW';
const DECISION_DENY = 'DENY';
const DECISION_REQUIRE_APPROVAL = 'REQUIRE_APPROVAL';
const DECISION_NEEDS_REVIEW = 'NEEDS_REVIEW';

export {
  DECISION_ALLOW,
  DECISION_DENY,
  DECISION_REQUIRE_APPROVAL,
  DECISION_NEEDS_REVIEW,
};

// Resource types supported for action context
export const RESOURCE_TYPE_PATH = 'path';
export const RESOURCE_TYPE_COMMAND = 'command';
export const RESOURCE_TYPE_NETWORK = 'network';
export const RESOURCE_TYPE_MCP = 'mcp';
export const RESOURCE_TYPE_SECRET = 'secret';

/**
 * Build a canonicalized ActionContext for policy evaluation and replay.
 *
 * ActionContext captures only the minimum information necessary for policy
 * evaluation. It never stores prompts, source-file contents, raw environment
 * variables, credentials, or unnecessary raw tool arguments.
 *
 * For unsupported or incomplete contexts, decision should be NEEDS_REVIEW.
 */
export class ActionContext {
  constructor({
    eventId,
    sessionId,
    actorType = 'agent',
    actorId = 'unknown',
    actionType,
    resourceType,
    resource,
    operation,
    safeParams = {},
    policyVersion,
    originalDecision,
    originalReason,
    timestampNs = Date.now(),
  }) {
    this.eventId = eventId;
    this.sessionId = sessionId;
    this.actorType = actorType;
    this.actorId = actorId;
    this.actionType = actionType; // 'tool.call', 'file.write', 'command.exec', etc.
    this.resourceType = resourceType; // 'path', 'command', 'network', 'mcp', 'secret'
    this.resource = resource; // Normalized resource reference
    this.operation = operation; // 'read', 'write', 'delete', 'exec', 'connect', etc.
    this.safeParams = safeParams; // Safe metadata only (arg counts, sizes, etc.)
    this.policyVersion = policyVersion || 'default';
    this.originalDecision = originalDecision; // The decision that was originally made
    this.originalReason = originalReason; // Reason for the original decision
    this.timestampNs = timestampNs;
  }

  /**
   * Canonicalize a file path relative to workspace root.
   */
  static canonicalizePath(input, workspaceRoot) {
    const absolute = path.isAbsolute(input) ? input : path.join(workspaceRoot, input);
    return path.normalize(absolute);
  }

  /**
   * Canonicalize a command name (basename only).
   */
  static canonicalizeCommand(cmd) {
    return path.basename(cmd);
  }

  /**
   * Serialize to a stable JSON representation for storage and replay.
   * Field order is deterministic.
   */
  toCanonicalJSON() {
    return JSON.stringify({
      eventId: this.eventId,
      sessionId: this.sessionId,
      actorType: this.actorType,
      actorId: this.actorId,
      actionType: this.actionType,
      resourceType: this.resourceType,
      resource: this.resource,
      operation: this.operation,
      safeParams: this.safeParams,
      policyVersion: this.policyVersion,
      originalDecision: this.originalDecision,
      originalReason: this.originalReason,
      timestampNs: this.timestampNs,
    });
  }

  /**
   * Create an ActionContext from a stored canonical JSON.
   */
  static fromCanonicalJSON(json) {
    const obj = JSON.parse(json);
    return new ActionContext(obj);
  }

  /**
   * Hash the action context for deterministic comparison.
   */
  hash() {
    return crypto.createHash('sha256').update(this.toCanonicalJSON()).digest('hex');
  }
}

/**
 * Build an ActionContext from a raw tool execution event.
 * Only safe metadata is captured - no prompts, source contents, credentials.
 */
export function buildActionContextFromEvent(event, options = {}) {
  const { workspaceRoot = process.cwd(), policyVersion = 'default' } = options;

  const rawPayload = event.payload || event.payload_json || {};
  const payload = typeof rawPayload === 'string' ? JSON.parse(rawPayload) : rawPayload;
  const toolName = payload.tool || 'unknown';

  // Determine resource type and reference from safe metadata
  let resourceType = 'command';
  let resource = { type: 'command', name: toolName };
  let operation = 'exec';

  if (payload.operation) {
    operation = payload.operation;
  }

  if (payload.path) {
    resourceType = 'path';
    const canonPath = ActionContext.canonicalizePath(payload.path, workspaceRoot);
    resource = { type: 'path', value: canonPath };
  } else if (payload.command) {
    resourceType = 'command';
    resource = { type: 'command', name: ActionContext.canonicalizeCommand(payload.command) };
  } else if (payload.host && payload.port) {
    resourceType = 'network';
    resource = { type: 'network', host: payload.host, port: payload.port };
  }

  // Safe params - only non-sensitive metadata
  const safeParams = {};
  if (payload.argCount !== undefined) safeParams.argCount = payload.argCount;
  if (payload.outputSize !== undefined) safeParams.outputSize = payload.outputSize;
  if (payload.outputType !== undefined) safeParams.outputType = payload.outputType;
  if (payload.filePathsWritten) safeParams.filePathsWritten = payload.filePathsWritten;
  if (payload.hasFilePaths !== undefined) safeParams.hasFilePaths = payload.hasFilePaths;
  if (payload.hasNetworkRefs !== undefined) safeParams.hasNetworkRefs = payload.hasNetworkRefs;
  if (payload.argKeys) safeParams.argKeys = payload.argKeys;

  return new ActionContext({
    eventId: event.eventId ?? event.event_id,
    sessionId: event.sessionId ?? event.session_id,
    actorType: event.actorType ?? event.actor_type,
    actorId: event.actorId ?? event.actor_id,
    actionType: event.eventType ?? event.event_type ?? 'tool.start',
    resourceType,
    resource,
    operation,
    safeParams,
    policyVersion,
    originalDecision: payload.decision || DECISION_NEEDS_REVIEW,
    originalReason: payload.reason || 'No decision recorded',
    timestampNs: event.timestampNs ?? event.timestamp_ns,
  });
}

/**
 * Build a PolicyDecision from a stored decision.
 */
export function buildDecision(decisionType, reason, matchedRule = '') {
  return {
    decision: decisionType,
    reason,
    matchedRule,
  };
}

/**
 * Check if an ActionContext is complete enough for policy evaluation.
 * Returns NEEDS_REVIEW if critical fields are missing.
 */
export function isActionContextComplete(action) {
  if (!action.actionType) return false;
  if (!action.resourceType) return false;
  if (!action.resource) return false;
  return true;
}
