/* Formatting helpers. Values are rendered as measured, not prettified. */

export function shortHash(value: string | null | undefined, length = 12): string {
  if (!value) return '—';
  return value.length <= length ? value : value.slice(0, length);
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date);
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(date);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return `${formatDate(iso)} ${formatTime(iso)}`;
}

/** SQLite's created_at is "YYYY-MM-DD HH:MM:SS" in UTC, without a zone marker. */
export function sqliteTime(value: string | null | undefined): string {
  if (!value) return '—';
  const normalised = value.includes('T') ? value : `${value.replace(' ', 'T')}Z`;
  return formatTime(normalised);
}

export function relativeFromNow(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'never';
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

/** Keep the tail of a path: the last segments identify it, the prefix rarely does. */
export function elidePath(value: string | null | undefined, max = 46): string {
  if (!value) return '—';
  if (value.length <= max) return value;
  return `…/${value.split('/').filter(Boolean).slice(-2).join('/')}`;
}

/** Where the selected CLI came from. The UI never labels an override as this checkout. */
export function cliSourceLabel(source: 'checkout' | 'override' | null | undefined): string {
  if (source === 'checkout') return "this checkout's src/cli.js";
  if (source === 'override') return 'explicit KAVACH_UI_CLI override';
  return 'unknown source';
}

export function count(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—';
  const numeric = typeof value === 'string' ? Number(value) : value;
  if (!Number.isFinite(numeric)) return String(value);
  return new Intl.NumberFormat('en-US').format(numeric);
}

export function seqLabel(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return '—';
  return `#${count(value)}`;
}

export function decisionTone(verdict: string | null): 'allow' | 'deny' | 'warn' | 'skip' {
  switch ((verdict ?? '').toUpperCase()) {
    case 'ALLOW':
      return 'allow';
    case 'DENY':
    case 'DENIED':
    case 'FAILED':
      return 'deny';
    case 'REQUIRE_APPROVAL':
    case 'NEEDS_REVIEW':
      return 'warn';
    default:
      return 'skip';
  }
}

export function severityTone(severity: string): 'allow' | 'deny' | 'warn' | 'skip' {
  switch (severity) {
    case 'allow':
      return 'allow';
    case 'deny':
    case 'failure':
      return 'deny';
    case 'review':
      return 'warn';
    default:
      return 'skip';
  }
}

/** True when a recorded resource actually carries fields (see claim EVIDENCE-FIELDS). */
export function hasResource(resource: unknown): boolean {
  if (!resource) return false;
  if (typeof resource === 'object') return Object.keys(resource as Record<string, unknown>).length > 0;
  return true;
}

export function describeResource(resource: unknown): string {
  if (!resource) return '—';
  if (typeof resource === 'string') return resource;
  if (typeof resource === 'object') {
    const record = resource as Record<string, unknown>;
    if (typeof record.value === 'string') return record.value;
    if (typeof record.name === 'string') return record.name;
    if (typeof record.host === 'string') return `${record.host}:${String(record.port ?? '')}`;
  }
  return JSON.stringify(resource);
}
