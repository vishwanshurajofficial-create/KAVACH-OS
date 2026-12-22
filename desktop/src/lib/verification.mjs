// Verification descriptors — the single source of truth for what every
// verifyChain state is called and how it is toned.
//
// This module is pure: no React, no Node builtins, no I/O. The bridge imports it
// to normalise what a Core returns, the screens import it to render the result,
// and the Node tests import it directly so the label/tone mapping for all six
// states is exercised without a browser.
//
// Contract (from the working-tree Core):
//   {
//     valid: boolean,          // true ONLY when state === 'verified'
//     state: 'verified' | 'empty' | 'incomplete' | 'corrupted' | 'unsupported' | 'unavailable',
//     known: boolean,
//     events: number,
//     lastValidSeq: number,
//     corruptedSeq?: number | null,
//     reason?: string,
//     headSeq?: number | string,
//     headHash?: string,
//     schemaVersions?: number[],
//     via: 'core' | 'cli' | 'none',
//     durationMs: number,
//     warning?: string | null,
//   }
//
// Invariants enforced here, not in the surfaces:
//   * valid is derived from state; a caller cannot submit valid:true for a
//     non-verified state.
//   * A result that does not explicitly declare one of the six states is
//     `unavailable`, never `verified`. That includes the old
//     `{ valid: true, events: 0 }` shape, which used to render green.
//   * A result that claims `verified` with no populated events, or that
//     contradicts itself (state verified, valid false), is downgraded to
//     `unavailable` rather than trusted.

export const VERIFICATION_STATES = Object.freeze([
  'verified',
  'empty',
  'incomplete',
  'corrupted',
  'unsupported',
  'unavailable',
]);

/**
 * State -> presentation copy. `tone` is the semantic colour:
 *   pass    — the only green state, and only for `verified`
 *   warn    — actionable missing evidence (incomplete)
 *   fail    — demonstrable chain failure (corrupted)
 *   neutral — no conclusion: empty, unsupported, unavailable
 *
 * `stClass` and `glyph` match the StatusMark DOM in components/ui.tsx so the
 * screens can render a descriptor directly without inventing a second status
 * vocabulary. `statusMark` is the compatible CheckStatus for StatusMark callers.
 */
export const VERIFICATION_COPY = Object.freeze({
  verified: Object.freeze({
    label: 'Chain verified',
    tone: 'pass',
    stClass: 'st--pass',
    glyph: '✓',
    statusMark: 'PASS',
    noticeTone: 'info',
  }),
  empty: Object.freeze({
    label: 'No evidence yet',
    tone: 'neutral',
    stClass: 'st--skip',
    glyph: '·',
    statusMark: 'NOT_RUN',
    noticeTone: 'info',
  }),
  incomplete: Object.freeze({
    label: 'Evidence incomplete',
    tone: 'warn',
    stClass: 'st--warn',
    glyph: '!',
    statusMark: 'SKIP',
    noticeTone: 'warn',
  }),
  corrupted: Object.freeze({
    label: 'Chain corrupted',
    tone: 'fail',
    stClass: 'st--fail',
    glyph: '✕',
    statusMark: 'FAIL',
    noticeTone: 'deny',
  }),
  unsupported: Object.freeze({
    label: 'Unsupported evidence format',
    tone: 'neutral',
    stClass: 'st--ns',
    glyph: '×',
    statusMark: 'NOT_SUPPORTED',
    noticeTone: 'warn',
  }),
  unavailable: Object.freeze({
    label: 'Verification unavailable',
    tone: 'neutral',
    stClass: 'st--skip',
    glyph: '?',
    statusMark: 'SKIP',
    noticeTone: 'warn',
  }),
});

const DEFAULT_REASON = Object.freeze({
  verified: 'Events recomputed and matched the recorded head.',
  empty: 'No evidence has been recorded for this session yet. This is not an error, and it is not a verification pass.',
  incomplete: 'Authoritative session metadata exists, but the evidence is missing or truncated.',
  corrupted: 'Hash-chain verification failed.',
  unsupported: 'The evidence uses a schema version this build cannot verify. It is not treated as tampering.',
  unavailable: 'Verification could not run. No conclusion has been drawn about this chain.',
});

const VIA_LABEL = Object.freeze({
  core: 'live Core channel',
  cli: 'short-lived CLI Core',
  none: 'no verification channel',
});

/** Format a sequence/count without locale-dependent grouping surprises. */
function fmt(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value.toLocaleString('en-US');
  return String(value);
}

function plural(count, noun) {
  return `${fmt(count)} ${noun}${count === 1 ? '' : 's'}`;
}

/** Close a Core reason as one sentence without stacking punctuation. */
function sentence(text) {
  const trimmed = String(text).trim();
  if (/[.!?]$/.test(trimmed)) return trimmed;
  return `${trimmed.replace(/[.\s]+$/, '')}.`;
}

/** Accept a number or an exact decimal string; reject everything else. */
function seqValue(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return Number(value);
  if (typeof value === 'string' && /^-?\d+$/.test(value)) {
    const numeric = Number(value);
    return Number.isSafeInteger(numeric) ? numeric : value;
  }
  return null;
}

function countValue(value) {
  const numeric = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  if (typeof numeric !== 'number' || !Number.isFinite(numeric) || numeric < 0) return null;
  return Math.trunc(numeric);
}

function schemaValues(value) {
  if (!Array.isArray(value)) return [];
  const versions = new Set();
  for (const entry of value) {
    const numeric = countValue(entry);
    if (numeric !== null) versions.add(numeric);
  }
  return [...versions].sort((a, b) => a - b);
}

function viaValue(value) {
  return value === 'core' || value === 'cli' || value === 'none' ? value : 'none';
}

function reject(base, reason) {
  return {
    ...base,
    valid: false,
    state: 'unavailable',
    known: false,
    reason,
  };
}

/**
 * Normalise a raw Core/CLI verification result into the desktop contract.
 *
 * `meta` supplies what the bridge knows: `via`, `durationMs`, `warning`.
 * The input may already be normalised; the function is idempotent.
 */
export function normalizeVerification(raw, meta = {}) {
  const duration = Number(meta.durationMs);
  const base = {
    valid: false,
    state: 'unavailable',
    known: false,
    events: 0,
    lastValidSeq: 0,
    corruptedSeq: null,
    reason: null,
    headSeq: null,
    headHash: null,
    schemaVersions: [],
    via: viaValue(meta.via),
    durationMs: Number.isFinite(duration) && duration > 0 ? Math.round(duration) : 0,
    warning: typeof meta.warning === 'string' && meta.warning.length > 0 ? meta.warning : null,
  };

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return reject(base, 'Verification returned no result; no conclusion has been drawn.');
  }

  if (typeof raw.state !== 'string' || !VERIFICATION_STATES.includes(raw.state)) {
    // Deliberately includes the legacy `{ valid: true }` shape. An undeclared
    // state is not evidence of a verified chain.
    return reject(
      base,
      'Verification result did not declare a recognised state; no conclusion has been drawn.',
    );
  }

  const state = raw.state;
  const events = countValue(raw.events) ?? 0;
  const lastValidSeq = seqValue(raw.lastValidSeq) ?? 0;
  const corruptedSeq = seqValue(raw.corruptedSeq);
  const headSeq = seqValue(raw.headSeq);
  const headHash = typeof raw.headHash === 'string' && raw.headHash.length > 0 ? raw.headHash : null;
  const reason = typeof raw.reason === 'string' && raw.reason.trim().length > 0 ? raw.reason.trim() : null;
  const schemaVersions = schemaValues(raw.schemaVersions);

  if (state === 'verified') {
    if (raw.valid !== true) {
      return reject(
        base,
        'Verification result contradicted itself (state "verified" without valid=true); the result was rejected.',
      );
    }
    if (events <= 0) {
      return reject(
        base,
        'Verification claimed "verified" without a populated event set; the result was rejected.',
      );
    }
  }

  return {
    ...base,
    valid: state === 'verified',
    state,
    known: raw.known === true || state === 'verified',
    events,
    lastValidSeq,
    corruptedSeq,
    reason,
    headSeq: headSeq === null ? null : headSeq,
    headHash,
    schemaVersions,
  };
}

/**
 * Describe a verification result for rendering.
 *
 * Returns the normalised fields plus:
 *   label, tone, stClass, glyph, statusMark, noticeTone — presentation
 *   explanation — one sentence that is true for this state (never "matched the
 *                 recorded head" unless the state is verified)
 *   detail      — head/schema/known context, '' when nothing is known
 *   provenance  — via + duration + optional bridge warning
 */
export function describeVerification(raw) {
  const meta = raw && typeof raw === 'object'
    ? { via: raw.via, durationMs: raw.durationMs, warning: raw.warning }
    : {};
  const result = normalizeVerification(raw, meta);
  const copy = VERIFICATION_COPY[result.state];

  const parts = [];
  if (result.state === 'verified') {
    parts.push(`${plural(result.events, 'event')} recomputed and matched the recorded head.`);
    if (result.headSeq !== null) parts.push(`Head sequence #${fmt(result.headSeq)}.`);
  } else if (result.state === 'empty') {
    parts.push(DEFAULT_REASON.empty);
  } else if (result.state === 'incomplete') {
    parts.push(result.reason ? `The Core reports: ${sentence(result.reason)}` : DEFAULT_REASON.incomplete);
    if (result.corruptedSeq !== null) {
      parts.push(`Missing or unverifiable from sequence #${fmt(result.corruptedSeq)}.`);
    }
  } else if (result.state === 'corrupted') {
    const reason = (result.reason || DEFAULT_REASON.corrupted).replace(/[.\s]+$/, '');
    if (result.corruptedSeq !== null) parts.push(`Mismatch at sequence #${fmt(result.corruptedSeq)}: ${reason}.`);
    else parts.push(`${reason}.`);
  } else if (result.state === 'unsupported') {
    parts.push(sentence(result.reason || DEFAULT_REASON.unsupported));
    if (!/tamper/i.test(parts[0])) parts.push('It is not treated as tampering.');
  } else {
    parts.push(sentence(result.reason || DEFAULT_REASON.unavailable));
  }
  if (result.state === 'empty' && result.reason) parts.push(`The Core reports: ${sentence(result.reason)}`);

  const detail = [];
  if (result.state !== 'verified' && result.headSeq !== null) detail.push(`head #${fmt(result.headSeq)}`);
  if (result.headHash) detail.push(`head ${result.headHash.slice(0, 12)}…`);
  if (result.schemaVersions.length > 0) {
    detail.push(`schema ${result.schemaVersions.map((version) => `v${version}`).join(', ')}`);
  }

  const provenance = `via ${VIA_LABEL[result.via]} · ${result.durationMs} ms`
    + (result.warning ? ` · ${result.warning}` : '');

  return {
    ...result,
    ...copy,
    explanation: parts.join(' ').replace(/\s+/g, ' ').trim(),
    detail: detail.join(' · '),
    provenance,
  };
}
