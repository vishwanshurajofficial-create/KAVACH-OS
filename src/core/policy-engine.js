'use strict';

import path from 'node:path';

const DECISION_ALLOW = 'ALLOW';
const DECISION_DENY = 'DENY';
const DECISION_REQUIRE_APPROVAL = 'REQUIRE_APPROVAL';
const DECISION_NEEDS_REVIEW = 'NEEDS_REVIEW';

function canonicalizeFilePath(input, workspaceRoot) {
  const absolute = path.isAbsolute(input) ? input : path.join(workspaceRoot, input);
  return path.normalize(absolute);
}

function canonicalizeCommand(cmd) {
  return path.basename(cmd);
}

// A glob segment, compiled so that the glob characters are the ones that mean
// something: metacharacters are escaped first, then `*` and `?` are translated.
// Translating in the other order is what made `secret-*` a regex quantifier:
// it matched `secret.txt` and missed `secret-a.txt`, which is a deny rule
// failing open.
function globSegmentToRegex(seg) {
  if (seg === '**') return '.*';
  return seg
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]');
}

function matchesGlob(pattern, testStr) {
  const regex = new RegExp(
    '^' + String(pattern).split('/').map(globSegmentToRegex).join('/') + '$'
  );
  return regex.test(testStr);
}

export class PolicyEngine {
  constructor(options = {}) {
    this.workspaceRoot = options.workspaceRoot || process.cwd();
    this.policies = options.policies || [];
    this.requireApproval = new Set(options.requireApproval || []);
  }

  addPolicy(policy) {
    this.policies.push(policy);
  }

  evaluate(action) {
    const { capability, resource } = action;

    const allowedCap = this.policies.some((p) => p.capabilities.includes(capability));
    if (!allowedCap) {
      return { decision: DECISION_DENY, reason: `Capability ${capability} not granted` };
    }

    const denied = this.policies.some((p) =>
      p.capabilities.includes(capability) && this._matchesResource(p.deny, resource)
    );
    if (denied) {
      return { decision: DECISION_DENY, reason: `Resource denied for capability ${capability}` };
    }

    const allowed = this.policies.some((p) =>
      p.capabilities.includes(capability) && this._matchesResource(p.allow, resource)
    );
    if (!allowed) {
      return { decision: DECISION_DENY, reason: `Resource not in allowlist for capability ${capability}` };
    }

    if (this.requireApproval.has(capability)) {
      return { decision: DECISION_REQUIRE_APPROVAL, reason: `Capability ${capability} requires human approval` };
    }

    return { decision: DECISION_ALLOW, reason: 'All checks passed' };
  }

  _matchesResource(rules, resource) {
    if (!rules || !Array.isArray(rules)) return false;
    return rules.some((rule) => {
      switch (resource.type) {
        case 'path': {
          const canon = canonicalizeFilePath(resource.value, this.workspaceRoot);
          return matchesGlob(rule.pattern, canon) || matchesGlob(rule.pattern, resource.value);
        }
        case 'command': {
          const canon = canonicalizeCommand(resource.name);
          return rule.pattern === canon || rule.pattern === resource.name;
        }
        case 'network': {
          return rule.host === resource.host && rule.port === resource.port;
        }
        default:
          return false;
      }
    });
  }
}

export {
  DECISION_ALLOW,
  DECISION_DENY,
  DECISION_REQUIRE_APPROVAL,
  DECISION_NEEDS_REVIEW,
  canonicalizeFilePath,
  canonicalizeCommand,
  matchesGlob,
  globSegmentToRegex
};
