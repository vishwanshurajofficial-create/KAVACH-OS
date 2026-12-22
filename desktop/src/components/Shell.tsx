import {
  Activity,
  Database,
  Gauge,
  RefreshCw,
  Settings as SettingsIcon,
  ShieldCheck,
  Stethoscope,
  Users,
} from 'lucide-react';
import type { ReactNode } from 'react';
import { useEffect, useRef } from 'react';
import { ROUTES, useApp } from '../lib/app-context';
import type { Route } from '../lib/app-context';
import { cliSourceLabel, count, relativeFromNow } from '../lib/format';
import { Dot, IconButton, Tag } from './ui';

const ICONS: Record<Route, ReactNode> = {
  overview: <Gauge size={16} />,
  sessions: <Users size={16} />,
  activity: <Activity size={16} />,
  policies: <ShieldCheck size={16} />,
  evidence: <Database size={16} />,
  diagnostics: <Stethoscope size={16} />,
  settings: <SettingsIcon size={16} />,
};

export function Shell({ children }: { children: ReactNode }) {
  const { route, navigate, state, overview, refresh, notify } = useApp();
  const mainRef = useRef<HTMLElement>(null);
  const lastRoute = useRef<Route>(route);

  useEffect(() => {
    // A route change must move focus into the canvas, or keyboard users are left
    // on a nav item with the content changed silently behind them.
    if (lastRoute.current !== route) {
      lastRoute.current = route;
      mainRef.current?.focus({ preventScroll: true });
    }
  }, [route]);

  const coreOk = state?.core.reachable ?? false;
  const sessionCount = overview?.sessions.length ?? 0;
  const eventCount = overview?.summary.total ?? 0;
  const instance = state?.app.instance ?? 'local';
  const isDemo = instance !== 'local';

  const badgeFor = (id: Route): string | null => {
    if (id === 'sessions' && sessionCount > 0) return count(sessionCount);
    if (id === 'activity' && eventCount > 0) return count(eventCount);
    return null;
  };

  return (
    <div className="app">
      <aside className="rail">
        <div className="brand">
          <span className="mark" aria-hidden="true">K</span>
          <span className="brand-text">
            <span className="brand-name">KAVACH</span>
            <span className="brand-sub">Security Command Centre</span>
          </span>
        </div>

        <nav className="nav" aria-label="Primary">
          <div className="nav-group-label">Console</div>
          {ROUTES.map((item) => {
            const badge = badgeFor(item.id);
            return (
              <button
                key={item.id}
                type="button"
                className="nav-item"
                aria-current={route === item.id ? 'page' : undefined}
                onClick={() => navigate(item.id)}
                title={item.label}
              >
                {ICONS[item.id]}
                <span className="nav-label">{item.label}</span>
                {badge ? <span className="nav-count">{badge}</span> : <span />}
              </button>
            );
          })}
        </nav>

        <div className={`rail-foot ${coreOk ? 'is-ok' : ''}`}>
          <div className="foot-row">
            <span className="foot-key">Mode</span>
            <Tag kind="unproven">experimental</Tag>
          </div>
          <div className="foot-row">
            <span className="foot-key">Platform</span>
            <span className="foot-value">{state ? `${state.platform.os} ${state.platform.arch === 'Apple Silicon' ? 'arm64' : state.platform.arch}` : '—'}</span>
          </div>
          <div className="foot-row">
            <span className="foot-key">Core</span>
            <span className="foot-value" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Dot state={coreOk ? 'on' : 'off'} />
              {coreOk ? 'connected' : 'closed'}
            </span>
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="strip">
          <div className="strip-cell">
            <span className="strip-label">CLI build</span>
            <span
              className="strip-value"
              title={
                state
                  ? `${cliSourceLabel(state.app.cliSource)} · ${
                      state.app.cliVersionSource
                        ? `version declared by ${state.app.cliVersionSource}`
                        : 'no matching package manifest; version unreported'
                    }`
                  : undefined
              }
            >
              {state?.app.cliVersion ?? (state ? 'unreported' : '—')}
            </span>
          </div>
          <div className="strip-cell">
            <span className="strip-label">Platform</span>
            <span className="strip-value">{state?.platform.os ?? '—'}</span>
          </div>
          <div className="strip-cell">
            <span className="strip-label">Arch</span>
            <span className="strip-value">{state?.platform.arch === 'Apple Silicon' ? 'arm64' : state?.platform.arch ?? '—'}</span>
          </div>
          <div className="strip-cell">
            <span className="strip-label">Core</span>
            <span className="strip-value">
              <Dot state={coreOk ? 'on' : 'off'} />
              {coreOk ? `${state?.core.latencyMs ?? 0} ms` : 'closed'}
            </span>
          </div>
          <div className="strip-cell">
            <span className="strip-label">Evidence</span>
            <span className="strip-value" title="Rows in the evidence store this instance reads">
              {overview ? `${count(eventCount)} events` : '—'}
            </span>
          </div>
          <div className="strip-spacer" />
          {isDemo ? (
            <div className="strip-cell">
              <span className="strip-label">Instance</span>
              <span className="strip-value">
                <Tag kind="unproven">{instance}</Tag>
              </span>
            </div>
          ) : null}
          <div className="strip-cell">
            <span className="strip-label">Checked</span>
            <span className="strip-value">{relativeFromNow(state?.checkedAt)}</span>
          </div>
          <div className="strip-actions">
            <IconButton label="Refresh all data" onClick={() => { refresh(); notify('Reloaded from the Core and the evidence store'); }}>
              <RefreshCw size={14} />
            </IconButton>
          </div>
        </header>

        <main className="canvas" tabIndex={-1} ref={mainRef} id="canvas">
          <div className="canvas-inner">{children}</div>
        </main>
      </div>
    </div>
  );
}
