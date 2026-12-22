/* Type declarations for the pure verification descriptor module. */

export type VerificationState =
  | 'verified'
  | 'empty'
  | 'incomplete'
  | 'corrupted'
  | 'unsupported'
  | 'unavailable';

export type VerificationTone = 'pass' | 'warn' | 'fail' | 'neutral';
export type VerificationVia = 'core' | 'cli' | 'none';

export interface VerificationNormalized {
  /** Derived: true only for state === 'verified'. */
  valid: boolean;
  state: VerificationState;
  known: boolean;
  events: number;
  lastValidSeq: number | string;
  corruptedSeq: number | string | null;
  reason: string | null;
  headSeq: number | string | null;
  headHash: string | null;
  schemaVersions: number[];
  via: VerificationVia;
  durationMs: number;
  warning: string | null;
}

export interface VerificationMeta {
  via?: VerificationVia | string;
  durationMs?: number;
  warning?: string | null;
}

export interface VerificationRaw {
  valid?: boolean;
  state?: string;
  known?: boolean;
  events?: number | string;
  lastValidSeq?: number | string;
  corruptedSeq?: number | string | null;
  reason?: string | null;
  headSeq?: number | string | null;
  headHash?: string | null;
  schemaVersions?: number[];
  via?: string;
  durationMs?: number;
  warning?: string | null;
}

export interface VerificationCopy {
  label: string;
  tone: VerificationTone;
  stClass: string;
  glyph: string;
  statusMark: 'PASS' | 'FAIL' | 'SKIP' | 'NOT_RUN' | 'NOT_SUPPORTED';
  noticeTone: 'info' | 'warn' | 'deny';
}

export interface VerificationDescription extends VerificationNormalized, VerificationCopy {
  explanation: string;
  detail: string;
  provenance: string;
}

export declare const VERIFICATION_STATES: readonly VerificationState[];
export declare const VERIFICATION_COPY: Readonly<Record<VerificationState, VerificationCopy>>;
export declare function normalizeVerification(raw: unknown, meta?: VerificationMeta): VerificationNormalized;
export declare function describeVerification(raw: unknown): VerificationDescription;
