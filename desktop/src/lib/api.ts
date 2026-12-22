/* Typed client for the local bridge. The renderer has no other I/O path. */

export interface ProvenanceTagProps {
  kind: 'measured' | 'declared' | 'unproven' | 'unsupported';
}

export interface CoreState {
  reachable: boolean;
  code: string;
  detail: string | null;
  latencyMs: number | null;
  health: { status: string; recorder: boolean } | null;
}

export interface StatePayload {
  app: {
    name: string;
    product: string;
    tagline: string;
    version: string | null;
    /** Version declared by the package that owns the selected CLI executable; null when unknown. */
    cliVersion: string | null;
    /** Path of the package manifest that declared `cliVersion`, or null. */
    cliVersionSource: string | null;
    /** Whether the selected executable is this checkout's CLI or an explicit KAVACH_UI_CLI override. */
    cliSource: 'checkout' | 'override';
    /** Version of this repository's checkout, independent of the selected CLI. */
    checkoutVersion: string | null;
    instance: string;
    git: { branch: string | null; commit: string | null };
    uptimeMs: number;
  };
  platform: {
    os: string;
    release: string | null;
    arch: string;
    node: string;
    supported: boolean;
    supportNote: string;
  };
  paths: {
    cli: string;
    cliAvailable: boolean;
    workspace: string;
    home: string;
    db: string;
    socket: string;
    evidence: string;
    checkpoints: string;
  };
  core: CoreState;
  operator: { user: string | null; host: string | null };
  checkedAt: string;
}

export interface SessionRow {
  sessionId: string;
  /** Event rows actually present in the evidence store. */
  events: number;
  firstSeq: number | string | null;
  lastSeq: number | string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  firstTimestamp: string | null;
  lastTimestamp: string | null;
  kinds: number;
  head: { headSeq: number | string; headHash: string; updatedAt: string | null } | null;
  /** Where `head` came from: a real hash_head row, or a claim recorded in session metadata. */
  headSource: 'hash_head' | 'session_registry' | 'evidence_sessions' | null;
  /** True when authoritative metadata (session_registry or evidence_sessions) exists for this session. */
  registered: boolean;
  /** Event count the metadata recorded at last write; may exceed `events` if rows are missing. */
  registryEventCount: number | null;
  actor: { type: string | null; id: string | null } | null;
}

export interface SessionsPayload {
  available: boolean;
  code: string | null;
  detail: string | null;
  sessions: SessionRow[];
}

export type Severity = 'allow' | 'deny' | 'review' | 'failure' | 'audit' | 'diagnostic' | 'unavailable' | 'record' | 'info';

export interface EventRow {
  id: string;
  seq: number | string;
  sessionId: string;
  type: string;
  timestampNs: number | string | null;
  timestamp: string | null;
  recordedAt: string;
  actor: { type: string; id: string };
  payload: Record<string, unknown>;
  payloadTruncated: boolean;
  prevHash: string;
  hash: string;
  verdict: string | null;
  severity: Severity;
  operation: string | null;
  resource: unknown;
  reference: string | null;
  code: string | null;
  reason: string | null;
}

export interface EventsPayload {
  available: boolean;
  code: string | null;
  detail: string | null;
  total: number;
  events: EventRow[];
}

export interface SummaryPayload {
  available: boolean;
  total: number;
  sessions: number;
  types: { type: string; count: number }[];
  severity: Partial<Record<Severity, number>>;
  sampled: number;
}

export interface Receipt {
  timestamp: string | null;
  map: string | null;
  tenantDid: string | null;
  anchorKey: string | null;
  packetDigest: string | null;
  eventCount: number;
  readBackVerified: boolean;
  source: string | null;
}

export interface ReceiptsPayload {
  available: boolean;
  code: string | null;
  receipts: Receipt[];
}

export type Insight = {
  id: string;
  kind: string;
  title: string;
  detected: string;
  why: string;
  propose: string;
  cannot: string;
  action: { kind: 'navigate'; to: string } | { kind: 'run'; op: string } | null;
  tone: 'good' | 'warn' | 'danger' | 'neutral';
};

export interface RuntimeInfo {
  installed: boolean;
  path: string | null;
  managed: boolean;
  verified: boolean;
  note?: string;
}

export interface OverviewPayload {
  state: StatePayload;
  sessions: SessionRow[];
  sessionsError: { code: string; detail: string } | null;
  summary: SummaryPayload;
  summaryError: { code: string; detail: string } | null;
  recent: EventRow[];
  receipts: ReceiptsPayload;
  runtimes: { claude: RuntimeInfo; kilo: RuntimeInfo };
  insights: Insight[];
}

export type CheckStatus = 'PASS' | 'FAIL' | 'SKIP' | 'NOT_RUN' | 'NOT_SUPPORTED';

export interface PreflightCheck {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
  hint?: string;
  evidence?: string;
}

export interface DiagnosticsPayload {
  ranAt: string;
  durationMs: number;
  checks: PreflightCheck[];
  summary: { total: number; pass: number; fail: number; skip: number; notSupported: number };
}

export type VerificationState =
  | 'verified'
  | 'empty'
  | 'incomplete'
  | 'corrupted'
  | 'unsupported'
  | 'unavailable';

/**
 * Chain verification result. `valid` is true only when `state === 'verified'`;
 * every other state is a distinct non-green outcome. Screens must render the
 * derived labels from lib/verification.mjs, not a valid/invalid binary.
 */
export interface VerifyPayload {
  valid: boolean;
  state: VerificationState;
  /** True when the session has authoritative metadata (registry, head or rows). */
  known: boolean;
  events: number;
  lastValidSeq: number | string;
  /** First sequence with missing evidence (incomplete) or the failing sequence (corrupted). */
  corruptedSeq?: number | string | null;
  reason?: string | null;
  headSeq?: number | string | null;
  headHash?: string | null;
  schemaVersions?: number[];
  via: 'core' | 'cli' | 'none';
  durationMs: number;
  warning?: string | null;
}

export interface DecisionPayload {
  decision: string;
  reason: string;
  via: 'core' | 'cli';
  durationMs: number;
  warning?: string;
}

export interface CheckpointRow {
  id: string | null;
  label: string | null;
  timestamp: string | null;
  commitHash: string | null;
  projectId: string | null;
  includedCount: number;
  excludedCount: number;
}

export interface CheckpointsPayload {
  available: boolean;
  error: { code: string; message: string; stderr?: string; exitCode?: number } | null;
  checkpoints: CheckpointRow[];
  durationMs: number;
}

export interface LaunchPreflight {
  runtime: string;
  allowed: boolean;
  executable?: string;
  argv: string | null;
  roots?: string[];
  blockers: string[];
  notes: string[];
}

export class ApiError extends Error {
  code: string;
  detail: unknown;
  status: number;

  constructor(status: number, code: string, message: string, detail?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail ?? null;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { 'content-type': 'application/json' } : {}),
      ...(init?.method === 'POST' ? { 'x-kavach-ui': '1' } : {}),
      ...(init?.headers ?? {}),
    },
  });

  let payload: { ok?: boolean; data?: T; error?: { code?: string; message?: string; detail?: unknown } } | null = null;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError(response.status, 'BAD_RESPONSE', 'The bridge returned a non-JSON response.');
  }

  if (!response.ok || !payload || payload.ok !== true) {
    const error = payload?.error ?? {};
    throw new ApiError(
      response.status,
      error.code || 'BRIDGE_ERROR',
      error.message || `Request failed with status ${response.status}`,
      error.detail,
    );
  }

  return payload.data as T;
}

export const api = {
  overview: () => request<OverviewPayload>('/api/overview'),
  state: () => request<StatePayload>('/api/state'),
  sessions: () => request<SessionsPayload>('/api/sessions'),
  events: (params: { session?: string; types?: string[]; q?: string; limit?: number; offset?: number }) => {
    const search = new URLSearchParams();
    if (params.session) search.set('session', params.session);
    for (const type of params.types ?? []) search.append('type', type);
    if (params.q) search.set('q', params.q);
    if (params.limit) search.set('limit', String(params.limit));
    if (params.offset) search.set('offset', String(params.offset));
    return request<EventsPayload>(`/api/events?${search.toString()}`);
  },
  event: (id: string) => request<{ event: EventRow }>(`/api/events/${encodeURIComponent(id)}`),
  checkpoints: () => request<CheckpointsPayload>('/api/checkpoints'),
  diagnostics: () => request<DiagnosticsPayload>('/api/diagnostics'),
  runDiagnostics: () => request<DiagnosticsPayload>('/api/diagnostics/run', { method: 'POST', body: '{}' }),
  receipts: () => request<ReceiptsPayload>('/api/receipts'),
  runtimes: () => request<{ claude: RuntimeInfo; kilo: RuntimeInfo }>('/api/runtimes'),
  verifyChain: (sessionId: string) =>
    request<VerifyPayload>('/api/chain/verify', { method: 'POST', body: JSON.stringify({ sessionId }) }),
  evaluatePolicy: (body: { capability: string; resourceType: 'path' | 'command'; resourceValue: string }) =>
    request<DecisionPayload>('/api/policy/evaluate', { method: 'POST', body: JSON.stringify(body) }),
  launchPreflight: (body: { runtime: 'claude' | 'kilo'; roots: string[] }) =>
    request<LaunchPreflight>('/api/launch/preflight', { method: 'POST', body: JSON.stringify(body) }),
};
