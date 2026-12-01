'use strict';

// What a runtime adapter is allowed to be: a declaration.
//
// An adapter answers "what is this runtime and how is it started". It has no
// decision to make and no authority to exercise. The forbidden-member list is
// enforced at definition time, so an adapter that tries to carry a policy, a
// grant or an identity fails immediately instead of being silently ignored.

import { CONTRACT_VERSION, CONTRACT_MAJOR, COMPAT_LEVELS } from '../contract.js';

export const ADAPTER_FORBIDDEN_MEMBERS = Object.freeze([
  'sessionId', 'actorId', 'identity', 'grant', 'authorize', 'authorization',
  'policy', 'policies', 'decision', 'decide', 'evaluate', 'psk',
  'approve', 'override', 'enforce',
]);

const ADAPTER_ID = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const LEVELS = new Set(Object.values(COMPAT_LEVELS));

// Adapters declare a level; the Core decides what is proven. `declared` is an
// upper bound used for diagnostics only, never a label shown as achieved.
export function defineAdapter(spec = {}) {
  const errors = [];
  const { id, version, kind, capabilities, resolveExecutable, launchArgs, declared } = spec;

  if (typeof id !== 'string' || !ADAPTER_ID.test(id)) errors.push('id must match /^[a-z0-9][a-z0-9._-]{2,63}$/');
  if (typeof version !== 'string' || version.length === 0) errors.push('version must be a non-empty string');
  if (typeof kind !== 'string' || kind.length === 0) errors.push('kind must be a non-empty string');
  if (!Array.isArray(capabilities) || capabilities.length === 0) errors.push('capabilities must be a non-empty array');
  if (typeof resolveExecutable !== 'function') errors.push('resolveExecutable must be a function');
  if (launchArgs !== undefined && typeof launchArgs !== 'function') errors.push('launchArgs must be a function when present');
  for (const member of ['validateRuntime', 'translateToolRequest', 'supportedCapabilities', 'integrationFeatures']) {
    if (spec[member] !== undefined && typeof spec[member] !== 'function') {
      errors.push(`${member} must be a function when present`);
    }
  }
  if (declared !== undefined && !LEVELS.has(declared)) errors.push(`declared must be one of ${[...LEVELS].join(', ')}`);

  for (const member of Object.keys(spec)) {
    if (ADAPTER_FORBIDDEN_MEMBERS.includes(member)) {
      errors.push(`adapter may not carry "${member}": adapters translate runtimes, they do not make security decisions`);
    }
  }

  const contractVersion = spec.contractVersion || CONTRACT_VERSION;
  const major = Number(String(contractVersion).split('/v')[1]);
  if (!Number.isFinite(major)) errors.push(`contractVersion must look like kavach.runtime/v<n>, got ${contractVersion}`);
  else if (major !== CONTRACT_MAJOR) errors.push(`contractVersion ${contractVersion} is not compatible with ${CONTRACT_VERSION}`);

  if (errors.length > 0) {
    throw new Error(`invalid runtime adapter: ${errors.join('; ')}`);
  }

  // Frozen on purpose: the object is a description, and mutating it after
  // definition would let a caller change what "the runtime" means mid-session.
  return Object.freeze({
    id,
    version,
    kind,
    contractVersion,
    capabilities: Object.freeze([...capabilities]),
    declared: declared || COMPAT_LEVELS.L0,
    resolveExecutable,
    launchArgs: launchArgs || (() => []),
    requires: Object.freeze(Array.isArray(spec.requires) ? [...spec.requires] : []),
    desktop: spec.desktop ? Object.freeze({ ...spec.desktop }) : null,
    diagnostics: typeof spec.diagnostics === 'function' ? spec.diagnostics : () => ({}),
    // Optional declarations. A runtime-specific check or translation is a
    // description of the runtime, not a decision about it: none of these can
    // grant, deny or name an identity, and the supervisor still closes the run on
    // anything it reports as failing.
    validateRuntime: typeof spec.validateRuntime === 'function' ? spec.validateRuntime : null,
    translateToolRequest: typeof spec.translateToolRequest === 'function' ? spec.translateToolRequest : null,
    supportedCapabilities: typeof spec.supportedCapabilities === 'function'
      ? spec.supportedCapabilities
      : () => [...capabilities],
    integrationFeatures: typeof spec.integrationFeatures === 'function' ? spec.integrationFeatures : () => [],
  });
}

export function validateAdapter(adapter) {
  try {
    const again = defineAdapter({
      id: adapter.id,
      version: adapter.version,
      kind: adapter.kind,
      contractVersion: adapter.contractVersion,
      capabilities: adapter.capabilities,
      declared: adapter.declared,
      resolveExecutable: adapter.resolveExecutable,
      launchArgs: adapter.launchArgs,
      requires: adapter.requires,
      desktop: adapter.desktop,
      diagnostics: adapter.diagnostics,
      validateRuntime: adapter.validateRuntime || undefined,
      translateToolRequest: adapter.translateToolRequest || undefined,
      supportedCapabilities: adapter.supportedCapabilities,
      integrationFeatures: adapter.integrationFeatures,
    });
    return { ok: true, adapter: again };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
}

// The full declaration, for the architecture document and for diagnostics: what
// this adapter claims, what it needs, and what it refuses to be responsible for.
export function describeAdapter(adapter) {
  return {
    contractVersion: adapter.contractVersion,
    id: adapter.id,
    version: adapter.version,
    kind: adapter.kind,
    capabilities: [...adapter.capabilities],
    declaredLevel: adapter.declared,
    declarationOnly: true,
    makesSecurityDecisions: false,
    desktop: adapter.desktop,
    supportedCapabilities: adapter.supportedCapabilities(),
    integrationFeatures: adapter.integrationFeatures(),
    hasRuntimeValidation: typeof adapter.validateRuntime === 'function',
    hasToolTranslation: typeof adapter.translateToolRequest === 'function',
  };
}
