'use strict';

// Compatibility levels, and the rule that makes them mean something: a level is
// only ever reported at or below what evidence proves. An adapter's declaration
// is an upper bound for diagnostics, never a label.

import { COMPAT_LEVELS, COMPAT_MEANING } from './contract.js';

// What each level requires before it may be reported.
const REQUIREMENTS = Object.freeze({
  L0: { managedProcess: true },
  L1: { managedProcess: true, mediatedAllow: true, mediatedDeny: true, evidenceChainValid: true },
  L2: { managedProcess: true, mediatedAllow: true, mediatedDeny: true, evidenceChainValid: true, managedBackend: true },
});

export function requirementsFor(level) {
  return { ...(REQUIREMENTS[level] || {}) };
}

const ORDER = [COMPAT_LEVELS.UNSUPPORTED, COMPAT_LEVELS.L0, COMPAT_LEVELS.L1, COMPAT_LEVELS.L2];

function mockRank(level) {
  const index = ORDER.indexOf(level);
  return index < 0 ? 0 : index;
}

// Evidence gates: booleans the caller obtained from a real run. Anything missing
// is treated as unproven, so a caller cannot upgrade by omission.
export function provenLevel(evidence = {}) {
  let level = COMPAT_LEVELS.UNSUPPORTED;
  for (const candidate of [COMPAT_LEVELS.L0, COMPAT_LEVELS.L1, COMPAT_LEVELS.L2]) {
    const required = REQUIREMENTS[candidate];
    if (Object.keys(required).every((key) => evidence[key] === true)) level = candidate;
    else break;
  }
  return level;
}

export function classify({ adapter, evidence = {} } = {}) {
  const declared = adapter?.declared || COMPAT_LEVELS.UNSUPPORTED;
  const proven = provenLevel(evidence);
  const missing = Object.keys(REQUIREMENTS[proven === COMPAT_LEVELS.UNSUPPORTED ? 'L0' : proven])
    .filter((key) => evidence[key] !== true);

  const downgraded = mockRank(proven) < mockRank(declared);
  return {
    runtimeId: adapter?.id ?? null,
    adapterVersion: adapter?.version ?? null,
    declared,
    level: proven,
    label: proven === COMPAT_LEVELS.UNSUPPORTED ? 'unsupported' : COMPAT_MEANING[proven],
    downgraded,
    missing,
    desktop: adapter?.desktop ?? null,
    // A partially integrated runtime is reported as what it proved, never as
    // what was hoped for.
    note: downgraded
      ? `declared ${declared} but only ${proven} is proven; reporting ${proven}`
      : proven,
  };
}

// Desktop runtimes are classified separately and cannot inherit the agent level.
// Kilo Desktop's H3 verdict is NO-GO and this table is where that stays true.
export function classifyDesktop({ adapter, evidence = {} } = {}) {
  const declared = adapter?.desktop?.declared || null;
  const noGo = adapter?.desktop?.status === 'NO_GO';
  if (!declared) return { level: COMPAT_LEVELS.UNSUPPORTED, reason: 'runtime declares no desktop support' };
  if (noGo) {
    return {
      level: COMPAT_LEVELS.UNSUPPORTED,
      declared,
      reason: adapter.desktop.reason || 'desktop support is NO-GO',
      label: 'unsupported (desktop NO-GO)',
    };
  }
  return {
    level: provenLevel({ ...evidence, managedProcess: evidence.desktopManaged === true }),
    declared,
    reason: 'desktop requires a demonstrated managed backend',
    label: COMPAT_MEANING[COMPAT_LEVELS.L2],
  };
}
