import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleSlash,
  Copy,
  Info,
  MinusCircle,
  X,
} from 'lucide-react';
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react';
import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { CheckStatus } from '../lib/api';

/* ── Button ─────────────────────────────────────────────────────────────── */

type ButtonVariant = 'primary' | 'default' | 'ghost' | 'danger';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: 'sm' | 'md';
  loading?: boolean;
  icon?: ReactNode;
}

export function Button({ variant = 'default', size = 'md', loading = false, icon, children, className = '', ...rest }: ButtonProps) {
  const classes = ['btn', variant !== 'default' ? `btn-${variant}` : '', size === 'sm' ? 'btn-sm' : '', className]
    .filter(Boolean)
    .join(' ');
  return (
    <button {...rest} className={classes} disabled={rest.disabled || loading}>
      {loading ? <span className="spinner" aria-hidden="true" /> : icon}
      {children}
    </button>
  );
}

export function IconButton({
  label,
  children,
  className = '',
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string; children: ReactNode }) {
  return (
    <button {...rest} className={`icon-btn ${className}`} aria-label={label} title={label}>
      {children}
    </button>
  );
}

/* ── Provenance ─────────────────────────────────────────────────────────── */

export type Provenance = 'measured' | 'declared' | 'unproven' | 'unsupported' | 'deny';

const PROVENANCE_COPY: Record<Provenance, string> = {
  measured: 'Measured: produced by a check that ran in this session',
  declared: 'Declared: stated by configuration or source, not executed now',
  unproven: 'Unproven: known limitation or unresolved finding',
  unsupported: 'Not supported by this build',
  deny: 'Demonstrated or decided against: an actual negative finding',
};

export function Tag({ kind, children }: { kind: Provenance; children: ReactNode }) {
  return (
    <span className={`tag tag--${kind}`} title={PROVENANCE_COPY[kind]}>
      {children}
    </span>
  );
}

/* ── Status mark ────────────────────────────────────────────────────────── */

const STATUS_GLYPH: Record<CheckStatus, string> = {
  PASS: '✓',
  FAIL: '✕',
  SKIP: '–',
  NOT_RUN: '·',
  NOT_SUPPORTED: '×',
};

const STATUS_TONE: Record<CheckStatus, string> = {
  PASS: 'pass',
  FAIL: 'fail',
  SKIP: 'skip',
  NOT_RUN: 'skip',
  NOT_SUPPORTED: 'ns',
};

export function StatusMark({ status, children }: { status: CheckStatus; children?: ReactNode }) {
  return (
    <span className={`st st--${STATUS_TONE[status]}`}>
      <span className="st-glyph" aria-hidden="true">{STATUS_GLYPH[status]}</span>
      <span>{children ?? status.replace('_', ' ')}</span>
    </span>
  );
}

export function Dot({ state }: { state: 'on' | 'off' | 'idle' }) {
  return <span className={`dot dot--${state}`} aria-hidden="true" />;
}

/* ── Layout helpers ─────────────────────────────────────────────────────── */

export function CellTitle({ icon, children, meta }: { icon?: ReactNode; children: ReactNode; meta?: ReactNode }) {
  return (
    <div className="cell-head">
      <h2 className="cell-title">
        {icon}
        {children}
      </h2>
      {meta ? <div className="cell-meta">{meta}</div> : null}
    </div>
  );
}

export function KV({ rows }: { rows: { key: string; value: ReactNode; title?: string; wrap?: boolean }[] }) {
  return (
    <dl className="kv">
      {rows.map((row) => (
        <div className="kv-row" key={row.key}>
          <dt className="kv-key">{row.key}</dt>
          <dd className={`kv-val ${row.wrap ? 'kv-val--wrap' : ''}`} title={row.title}>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Metric({ value, label }: { value: ReactNode; label: string }) {
  return (
    <div className="metric">
      <div className="metric-value">{value}</div>
      <div className="metric-label">{label}</div>
    </div>
  );
}

/* ── States ─────────────────────────────────────────────────────────────── */

export function Notice({
  tone = 'info',
  title,
  children,
}: {
  tone?: 'info' | 'warn' | 'deny';
  title?: ReactNode;
  children: ReactNode;
}) {
  const Icon = tone === 'warn' || tone === 'deny' ? AlertTriangle : Info;
  return (
    <div className={`notice ${tone !== 'info' ? `notice--${tone}` : ''}`}>
      <Icon size={14} aria-hidden="true" />
      <div>
        {title ? <div className="notice-title">{title}</div> : null}
        {children}
      </div>
    </div>
  );
}

export function ErrorBox({ code, message, detail }: { code: string; message: string; detail?: string | null }) {
  return (
    <div className="error-box" role="alert">
      <div className="error-code">{code}</div>
      <div className="small">{message}</div>
      {detail ? <pre className="error-detail">{detail}</pre> : null}
    </div>
  );
}

export function Empty({
  title,
  children,
  command,
  actions,
}: {
  title: string;
  children: ReactNode;
  command?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="empty">
      <div className="empty-title">{title}</div>
      <div className="empty-body">{children}</div>
      {command ? <code className="empty-code">{command}</code> : null}
      {actions ? <div className="hero-actions" style={{ marginTop: 6 }}>{actions}</div> : null}
    </div>
  );
}

export function Skeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="skeleton" aria-busy="true" aria-live="polite">
      <span className="visually-hidden">Loading</span>
      {Array.from({ length: rows }, (_, index) => (
        <div
          className="skeleton-line"
          key={index}
          style={{ width: `${[92, 74, 84, 62, 88][index % 5]}%`, height: index === 0 ? 14 : 10 }}
        />
      ))}
    </div>
  );
}

/* ── Inputs ─────────────────────────────────────────────────────────────── */

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  const id = useId();
  return (
    <label className="field" htmlFor={id}>
      <span className="field-label">{label}</span>
      {children}
      {hint ? <span className="setting-help">{hint}</span> : null}
    </label>
  );
}

export function TextInput(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`input ${props.className ?? ''}`} />;
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (next: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      className="switch"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
    />
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (next: T) => void;
  label: string;
}) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/* ── Copy ───────────────────────────────────────────────────────────────── */

export function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);

  useEffect(() => () => {
    if (timer.current) window.clearTimeout(timer.current);
  }, []);

  const handle = async () => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const area = document.createElement('textarea');
      area.value = value;
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    setCopied(true);
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <Button size="sm" variant="ghost" onClick={handle} icon={copied ? <Check size={13} /> : <Copy size={13} />} aria-live="polite">
      {copied ? 'Copied' : label}
    </Button>
  );
}

/* ── Overlays ───────────────────────────────────────────────────────────── */

function useDialogBehaviour(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return undefined;
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus?.();
    };
  }, [open, onClose]);
  return ref;
}

export function Drawer({
  open,
  title,
  onClose,
  children,
  footer,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const ref = useDialogBehaviour(open, onClose);
  if (!open) return null;
  // Portalled: the screen wrapper animates a transform, which would otherwise
  // make `position: fixed` resolve against the canvas instead of the window.
  return createPortal(
    <>
      <div className="overlay" onClick={onClose} aria-hidden="true" />
      <div className="drawer" role="dialog" aria-modal="true" aria-label="Details" tabIndex={-1} ref={ref}>
        <div className="drawer-head">
          <div className="drawer-title">{title}</div>
          <IconButton label="Close details" onClick={onClose}>
            <X size={15} />
          </IconButton>
        </div>
        <div className="drawer-body">{children}</div>
        {footer ? <div className="drawer-foot">{footer}</div> : null}
      </div>
    </>,
    document.body,
  );
}

export function Modal({
  open,
  title,
  onClose,
  children,
  actions,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
}) {
  const ref = useDialogBehaviour(open, onClose);
  if (!open) return null;
  return createPortal(
    <>
      <div className="overlay" onClick={onClose} aria-hidden="true" />
      <div className="modal" role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'Dialog'} tabIndex={-1} ref={ref}>
        <div className="modal-title">{title}</div>
        <div className="small muted">{children}</div>
        <div className="modal-actions">{actions}</div>
      </div>
    </>,
    document.body,
  );
}

/* ── Icons re-exported for screens ──────────────────────────────────────── */

export const Glyphs = {
  pass: <CheckCircle2 size={13} />,
  fail: <CircleSlash size={13} />,
  warn: <AlertTriangle size={13} />,
  skip: <MinusCircle size={13} />,
  chevron: <ChevronDown size={13} />,
};
