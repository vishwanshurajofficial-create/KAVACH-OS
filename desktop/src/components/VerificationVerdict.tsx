import type { VerifyPayload } from '../lib/api';
import { describeVerification } from '../lib/verification.mjs';
import type { VerificationTone } from '../lib/verification.mjs';

/**
 * Presentation for chain verification. Every label, glyph, colour and sentence
 * comes from lib/verification.mjs so the Evidence table, Activity drawer and
 * Sessions drawer cannot disagree about what a state means.
 *
 * The left edge is the only coloured accent: green for `verified`, amber for
 * `incomplete`, red for `corrupted`, grey for the no-conclusion states. The
 * Notice primitive's default jade edge is deliberately overridden so `empty`
 * and `unavailable` never borrow the verified colour.
 */
const EDGE: Record<VerificationTone, string> = {
  pass: 'var(--signal)',
  warn: 'var(--amber)',
  fail: 'var(--deny)',
  neutral: 'var(--line-strong)',
};

/** The compact verdict mark used in table cells. */
export function VerificationMark({ result }: { result: VerifyPayload }) {
  const described = describeVerification(result);
  return (
    <span className={`st ${described.stClass}`} title={described.explanation} data-verification-state={described.state}>
      <span className="st-glyph" aria-hidden="true">{described.glyph}</span>
      <span>{described.label}</span>
    </span>
  );
}

/** The full result block used in drawers and the Evidence detail list. */
export function VerificationNotice({ result }: { result: VerifyPayload }) {
  const described = describeVerification(result);
  return (
    <div
      className="notice"
      role="status"
      aria-live="polite"
      data-verification-state={described.state}
      style={{ gridTemplateColumns: 'minmax(0, 1fr)', borderLeftColor: EDGE[described.tone] }}
    >
      <div style={{ display: 'grid', gap: 6 }}>
        <div className="notice-title">
          <VerificationMark result={result} />
        </div>
        <div>{described.explanation}</div>
        {described.detail ? <div className="small faint">{described.detail}</div> : null}
        <div className="small muted">{described.provenance}</div>
      </div>
    </div>
  );
}
