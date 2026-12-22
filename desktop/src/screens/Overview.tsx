import {
  Activity,
  ArrowUpRight,
  Database,
  HardDrive,
  ShieldAlert,
  Terminal,
  Users,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useApp } from '../lib/app-context';
import type { Route } from '../lib/app-context';
import { CLAIMS, POSTURE_SUMMARY } from '../lib/claims';
import { cliSourceLabel, count, decisionTone, describeResource, elidePath, hasResource, relativeFromNow, shortHash, sqliteTime } from '../lib/format';
import type { Insight } from '../lib/api';
import { Button, CellTitle, Empty, ErrorBox, KV, Metric, Notice, Skeleton, Tag } from '../components/ui';

export function Overview() {
  const { overview, state, loading, navigate, refresh, refreshToken, notify } = useApp();
  const [dismissed, setDismissed] = useState<string[]>([]);

  useEffect(() => {
    try {
      const raw = localStorage.getItem('kavach.ui.insights.dismissed');
      if (raw) setDismissed(JSON.parse(raw) as string[]);
    } catch { /* a corrupt preference must not block the screen */ }
  }, [refreshToken]);

  const dismiss = (id: string) => {
    const next = [...dismissed, id];
    setDismissed(next);
    try { localStorage.setItem('kavach.ui.insights.dismissed', JSON.stringify(next)); } catch { /* ignore */ }
  };

  const visibleInsights = useMemo(
    () => (overview?.insights ?? []).filter((item) => !dismissed.includes(item.id)).slice(0, 4),
    [overview, dismissed],
  );

  const severity = overview?.summary.severity ?? {};
  const denied = severity.deny ?? 0;
  const allowed = severity.allow ?? 0;

  return (
    <>
      {/* ── Hero: the product statement, and the honest posture ─────────── */}
      <section className="hero" aria-labelledby="overview-title">
        <div className="hero-lead">
          <div>
                        <div className="screen-kicker">
              <ShieldAlert size={12} aria-hidden="true" />
              <span>Command centre</span>
            </div>
            <h1 className="hero-title" id="overview-title">
              Your agents. Under control.
            </h1>
            <p className="hero-sub">
              Understand your AI agent activity, inspect the security decisions KAVACH recorded, and
              manage the controls this installation actually provides.
            </p>
          </div>

          <div className="hero-actions">
            <Button
              variant="primary"
              icon={<Activity size={14} />}
              onClick={() => { navigate('diagnostics'); notify('Running preflight diagnostics'); }}
            >
              Run diagnostics
            </Button>
            <Button icon={<Database size={14} />} onClick={() => navigate('evidence')}>
              Review evidence
            </Button>
            <Button variant="ghost" icon={<Users size={14} />} onClick={() => navigate('sessions')}>
              Agent sessions
            </Button>
          </div>

          <div className="hero-source">
            <span className="label">Reading</span>
            <span className="mono truncate" title={state?.paths.db ?? undefined}>
              {state?.paths.db ?? '—'}
            </span>
            {state && !state.core.reachable ? <Tag kind="declared">core closed</Tag> : null}
          </div>
        </div>

        <div className="hero-side">
          <div className="posture-head">
            <div>
              <div className="label">Security posture</div>
              <div className="posture-mode">{POSTURE_SUMMARY.mode}</div>
            </div>
            <Tag kind="unproven">not approved</Tag>
          </div>

          <div className="posture-grid">
            <div className="posture-row">
              <span className="posture-key">Platform</span>
              <span className="posture-val">
                <span className="posture-num">
                  {state ? `${state.platform.os} ${state.platform.arch === 'Apple Silicon' ? 'arm64' : state.platform.arch}` : '—'}
                </span>
                <Tag kind="measured">measured</Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">Core channel</span>
              <span className="posture-val">
                <span className="posture-num">
                  {state?.core.reachable ? `connected ${state.core.latencyMs ?? 0} ms` : state?.core.code ?? '—'}
                </span>
                <Tag kind={state?.core.reachable ? 'measured' : 'declared'}>
                  {state?.core.reachable ? 'live' : 'closed'}
                </Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">Production readiness</span>
              <span className="posture-val">
                <span className="posture-num">{POSTURE_SUMMARY.production}</span>
                <Tag kind="deny">declared</Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">A1 evidence</span>
              <span className="posture-val">
                <span className="posture-num">limited</span>
                <Tag kind="unproven">unproven</Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">A2, F1</span>
              <span className="posture-val">
                <span className="posture-num">unresolved</span>
                <Tag kind="unproven">unproven</Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">A3 same-UID</span>
              <span className="posture-val">
                <span className="posture-num">demonstrated</span>
                <Tag kind="deny">finding</Tag>
              </span>
            </div>
            <div className="posture-row">
              <span className="posture-key">Cross-UID proof</span>
              <span className="posture-val">
                <span className="posture-num">not run</span>
                <Tag kind="unsupported">absent</Tag>
              </span>
            </div>
          </div>

          <div className="posture-foot">
            <span className="faint small">From the project audit record, not measured here.</span>
            <Button size="sm" variant="ghost" onClick={() => navigate('evidence')} icon={<ArrowUpRight size={13} />}>
              Claim ledger
            </Button>
          </div>
        </div>
      </section>

      {/* ── Latest decisions + installation ────────────────────────────── */}
      <section className="bench" aria-label="Activity and installation">
        <div className="bench-row">
          <div className="bench-cell">
            <CellTitle
              icon={<Activity size={15} />}
              meta={overview ? `${count(overview.summary.total)} recorded` : undefined}
            >
              Latest decisions
            </CellTitle>

            {loading && !overview ? (
              <Skeleton rows={5} />
            ) : overview?.recent && overview.recent.length > 0 ? (
              <ul className="list">
                {overview.recent.slice(0, 5).map((event) => (
                  <li className="list-row" key={event.id}>
                    <span className="list-time">{sqliteTime(event.timestamp ?? event.recordedAt)}</span>
                    <span>
                      <span className="list-title">
                        <span className="tbl-type">{event.type}</span>
                        <span className={`tag tag--${decisionTone(event.verdict) === 'skip' ? 'declared' : decisionTone(event.verdict) === 'warn' ? 'unproven' : decisionTone(event.verdict) === 'deny' ? 'deny' : 'measured'}`}>
                          {event.verdict ?? 'recorded'}
                        </span>
                      </span>
                      <span className="list-sub truncate">
                        {event.sessionId}
                        {hasResource(event.resource) ? ` · ${describeResource(event.resource)}` : event.operation ? ` · ${event.operation}` : event.reference ? ` · ${event.reference}` : event.code ? ` · ${event.code}` : ''}
                      </span>
                    </span>
                    <Button size="sm" variant="ghost" onClick={() => navigate('activity')} icon={<ArrowUpRight size={13} />}>
                      Inspect
                    </Button>
                  </li>
                ))}
              </ul>
            ) : (
              <Empty
                title="No decisions recorded"
                command="kavach launch claude --protect <dir> --"
                actions={<Button size="sm" onClick={() => navigate('sessions')}>Compose a managed launch</Button>}
              >
                Flight Recorder writes one hash-chained row per governed action. This store is empty, so
                there is nothing to inspect yet. The interface does not generate sample activity.
              </Empty>
            )}
          </div>

          <div className="bench-cell cell-col">
            <CellTitle icon={<HardDrive size={15} />} meta="read only">
              Installation
            </CellTitle>
            <KV
              rows={[
                {
                  key: 'CLI build',
                  value: state?.app.cliVersion ?? (state ? 'unreported' : '—'),
                  title: state?.app.cliVersionSource
                    ? `Version declared by ${state.app.cliVersionSource}`
                    : 'Selected CLI has no package manifest that declares its version',
                },
                { key: 'CLI source', value: cliSourceLabel(state?.app.cliSource), title: state?.paths.cli },
                { key: 'Checkout version', value: state?.app.checkoutVersion ?? '—', title: "package.json version of this checkout (not the selected CLI)" },
                { key: 'Interface', value: state?.app.version ?? '—', title: 'Desktop application version' },
                { key: 'Executable', value: elidePath(state?.paths.cli), title: state?.paths.cli },
                { key: 'Evidence store', value: elidePath(state?.paths.db), title: state?.paths.db },
                { key: 'State dir', value: elidePath(state?.paths.home), title: state?.paths.home },
                { key: 'Core socket', value: elidePath(state?.paths.socket), title: state?.paths.socket },
                { key: 'Node', value: state?.platform.node ?? '—' },
                { key: 'Instance', value: state?.app.instance ?? '—' },
              ]}
            />
            <div className="cell-foot" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span className="faint small">Last checked {relativeFromNow(state?.checkedAt)}</span>
              <Button size="sm" variant="ghost" icon={<Terminal size={13} />} onClick={() => { refresh(); notify('Reloaded installation state'); }}>
                Re-check
              </Button>
            </div>
          </div>
        </div>

        {/* ── Sessions + insights ──────────────────────────────────────── */}
        <div className="bench-row bench-row--rev">
          <div className="bench-cell">
            <CellTitle icon={<Users size={15} />} meta="recorded sessions">
              Agent sessions
            </CellTitle>

            <div className="metric-strip" style={{ marginBottom: 12 }}>
              <Metric value={overview ? count(overview.summary.sessions) : '—'} label="sessions" />
              <Metric value={overview ? count(overview.summary.total) : '—'} label="events" />
              <Metric value={overview ? count(allowed) : '—'} label="allowed" />
              <Metric value={overview ? count(denied) : '—'} label="denied" />
            </div>

            {overview?.sessionsError ? (
              <ErrorBox code={overview.sessionsError.code} message={overview.sessionsError.detail ?? 'Evidence store unavailable'} />
            ) : overview && overview.sessions.length > 0 ? (
              <ul className="list">
                {overview.sessions.slice(0, 3).map((session) => (
                  <li className="list-row" key={session.sessionId}>
                    <span className="list-time">{sqliteTime(session.lastSeen)}</span>
                    <span>
                      <span className="list-title mono truncate">{session.sessionId}</span>
                      <span className="list-sub">
                        {count(session.events)} events · {session.kinds} types · head {shortHash(session.head?.headHash ?? null, 10)}
                      </span>
                    </span>
                    <Button size="sm" variant="ghost" onClick={() => navigate('sessions')} icon={<ArrowUpRight size={13} />}>
                      Open
                    </Button>
                  </li>
                ))}
              </ul>
            ) : (
              <Empty
                title="No recorded sessions"
                command="KAVACH_IPC_SOCKET=/tmp/kavach/core.sock node src/server.js"
              >
                Sessions appear here once a Core has recorded governed actions. A managed launch binds the
                session to the process the Core itself created; this table never invents one.
              </Empty>
            )}
          </div>

          <div className="bench-cell">
            <CellTitle icon={<ShieldAlert size={15} />} meta="deterministic">
              KAVACH Insights
            </CellTitle>

            {loading && !overview ? (
              <Skeleton rows={3} />
            ) : visibleInsights.length > 0 ? (
              <div>
                {visibleInsights.map((insight) => (
                  <InsightRow
                    key={insight.id}
                    insight={insight}
                    onDismiss={() => dismiss(insight.id)}
                    onAction={() => {
                      if (insight.action?.kind === 'navigate') navigate(insight.action.to as Route);
                    }}
                  />
                ))}
              </div>
            ) : (
              <Empty title="No outstanding suggestions">
                Every suggestion this build can derive from the current state has been dismissed or handled.
                Clearing the dismissal list is available in Settings.
              </Empty>
            )}
          </div>
        </div>
      </section>

      <div style={{ marginTop: 18 }}>
        <Notice title="What this screen will not tell you">
          A healthy installation is not a protected system. KAVACH is a research prototype: A3 same-UID
          compromise has been demonstrated, A2 and F1 remain unresolved, Kilo Desktop integration is NO-GO, and
          production readiness is NO-GO. {CLAIMS.length} claims are tracked in the ledger on the Evidence screen.
        </Notice>
      </div>
    </>
  );
}

function InsightRow({ insight, onAction, onDismiss }: { insight: Insight; onAction: () => void; onDismiss: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="insight">
      <button
        type="button"
        className="insight-trigger"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        <span className={`insight-tone insight-tone--${insight.tone}`} aria-hidden="true" />
        <span className="insight-title">{insight.title}</span>
        <span className="faint mono" aria-hidden="true">{open ? '−' : '+'}</span>
      </button>

      {open ? (
        <div className="insight-body">
          <dl className="insight-dl">
            <dt className="insight-dt">Detected</dt>
            <dd>{insight.detected}</dd>
            <dt className="insight-dt">Why</dt>
            <dd>{insight.why}</dd>
            <dt className="insight-dt">Propose</dt>
            <dd>{insight.propose}</dd>
            <dt className="insight-dt">Limits</dt>
            <dd>{insight.cannot}</dd>
          </dl>
          <div className="insight-actions">
            {insight.action ? (
              <Button size="sm" onClick={onAction}>
                Open
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" onClick={onDismiss}>
              Dismiss
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
