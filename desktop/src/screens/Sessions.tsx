import { ArrowUpRight, Copy, Play, ShieldQuestion, Terminal } from 'lucide-react';
import { useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { EventRow, LaunchPreflight, SessionRow, VerifyPayload } from '../lib/api';
import { useApp } from '../lib/app-context';
import { count, formatDateTime, shortHash, sqliteTime } from '../lib/format';
import { useQuery } from '../lib/useQuery';
import { ScreenHead } from '../components/ScreenHead';
import { VerificationNotice } from '../components/VerificationVerdict';
import {
  Button,
  CellTitle,
  CopyButton,
  Drawer,
  Empty,
  ErrorBox,
  Modal,
  Notice,
  Skeleton,
  Tag,
} from '../components/ui';

export function Sessions() {
  const { refreshToken, state, notify } = useApp();
  const sessions = useQuery(`sessions:${refreshToken}`, api.sessions);
  const runtimes = useQuery(`runtimes:${refreshToken}`, api.runtimes);
  const [selected, setSelected] = useState<SessionRow | null>(null);
  const [launchOpen, setLaunchOpen] = useState(false);

  return (
    <>
      <ScreenHead
        kicker="Runtime boundary"
        title="Agent sessions"
        intent="Sessions recorded by a Core, with the runtime that produced them. A session exists only because the Core bound it to a process it created — this table never invents one."
        actions={
          <Button size="sm" variant="ghost" onClick={() => { sessions.refetch(); runtimes.refetch(); notify('Sessions reloaded'); }}>
            Reload
          </Button>
        }
      />

      <section className="bench" style={{ marginTop: 0 }} aria-label="Recorded sessions">
        {sessions.loading && !sessions.data ? (
          <Skeleton rows={4} />
        ) : sessions.error ? (
          <div className="bench-cell">
            <ErrorBox code={sessions.error.code} message={sessions.error.message} detail={sessions.error.detail ? String(sessions.error.detail) : null} />
          </div>
        ) : !sessions.data?.available ? (
          <div className="bench-cell">
            <Empty title="Evidence store unavailable" command="kavach health">
              {sessions.data?.detail ?? 'The projection could not open the evidence database.'}
            </Empty>
          </div>
        ) : sessions.data.sessions.length === 0 ? (
          <div className="bench-cell">
            <Empty
              title="No recorded sessions"
              command="kavach launch claude --protect <dir> --"
              actions={<Button size="sm" onClick={() => setLaunchOpen(true)}>Compose a managed launch</Button>}
            >
              No session is registered in this store and no governed action has been recorded. A session appears
              here as soon as the Core registers it, even before its first event is written. Live process
              supervision is not exposed to this interface; the CLI's Core owns launch and session binding.
            </Empty>
          </div>
        ) : (
          <div className="tbl" role="table" aria-label="Recorded sessions">
            <div className="tbl-head" role="row" style={{ gridTemplateColumns: 'minmax(0,2.2fr) 74px 54px 132px minmax(0,1fr) 28px' }}>
              <span role="columnheader">Session</span>
              <span role="columnheader" style={{ textAlign: 'right' }}>Events</span>
              <span role="columnheader" style={{ textAlign: 'right' }}>Types</span>
              <span role="columnheader">Last record</span>
              <span role="columnheader">Chain head</span>
              <span />
            </div>
            {sessions.data.sessions.map((session) => {
              const registryGap = session.registered
                && session.registryEventCount !== null
                && session.registryEventCount > session.events;
              return (
                <button
                  type="button"
                  className="tbl-row"
                  role="row"
                  key={session.sessionId}
                  onClick={() => setSelected(session)}
                  style={{ gridTemplateColumns: 'minmax(0,2.2fr) 74px 54px 132px minmax(0,1fr) 28px' }}
                >
                  <span className="tbl-cell mono truncate" role="cell" title={session.sessionId}>{session.sessionId}</span>
                  <span
                    className="tbl-cell tbl-num"
                    role="cell"
                    title={registryGap
                      ? `Session metadata records ${count(session.registryEventCount)} events; ${count(session.events)} rows are present in this store. Verify the chain to classify the gap.`
                      : undefined}
                  >
                    {count(session.events)}
                    {registryGap ? <span aria-label="fewer rows than the registry records" style={{ color: 'var(--amber)', marginLeft: 3 }}>!</span> : null}
                  </span>
                  <span className="tbl-cell tbl-num" role="cell">{session.kinds}</span>
                  <span className="tbl-cell tbl-time" role="cell">{sqliteTime(session.lastSeen)}</span>
                  <span
                    className="tbl-cell mono truncate faint"
                    role="cell"
                    title={session.headSource === 'session_registry' || session.headSource === 'evidence_sessions'
                      ? `Head claimed by ${session.headSource}; no hash_head row is present.`
                      : undefined}
                  >
                    {session.head ? shortHash(session.head.headHash, 16) : 'no head recorded'}
                  </span>
                  <span className="tbl-cell" role="cell" aria-hidden="true"><ArrowUpRight size={13} /></span>
                </button>
              );
            })}
          </div>
        )}
      </section>

      <section className="bench" aria-label="Runtimes">
        <div className="bench-cell">
          <CellTitle icon={<Terminal size={15} />} meta="detected on PATH">
            Runtime adapters
          </CellTitle>

          {runtimes.loading && !runtimes.data ? (
            <Skeleton rows={3} />
          ) : (
            <div className="tbl" role="table" aria-label="Runtime adapters">
              <div className="tbl-head" role="row" style={{ gridTemplateColumns: '160px 96px minmax(0,1fr) auto' }}>
                <span role="columnheader">Runtime</span>
                <span role="columnheader">Support</span>
                <span role="columnheader">Detected</span>
                <span />
              </div>

              <div className="tbl-row" role="row" style={{ gridTemplateColumns: '160px 96px minmax(0,1fr) auto', cursor: 'default' }}>
                <span role="cell" className="tbl-main">Claude Code</span>
                <span role="cell"><Tag kind={runtimes.data?.claude.installed ? 'measured' : 'declared'}>{runtimes.data?.claude.installed ? 'managed' : 'absent'}</Tag></span>
                <span role="cell" className="mono small truncate" title={runtimes.data?.claude.path ?? undefined}>
                  {runtimes.data?.claude.path ?? 'not on PATH'}
                </span>
                <span role="cell">
                  <Button size="sm" icon={<Play size={12} />} onClick={() => setLaunchOpen(true)}>
                    Compose launch
                  </Button>
                </span>
              </div>

              <div className="tbl-row" role="row" style={{ gridTemplateColumns: '160px 96px minmax(0,1fr) auto', cursor: 'default' }}>
                <span role="cell" className="tbl-main">Kilo</span>
                <span role="cell"><Tag kind="unsupported">not offered</Tag></span>
                <span role="cell" className="mono small truncate" title={runtimes.data?.kilo.path ?? undefined}>
                  {runtimes.data?.kilo.path ?? 'not on PATH'}
                </span>
                <span role="cell">
                  <Button
                    size="sm"
                    disabled
                    title="This interface offers no Kilo launch path. Working-tree managed Kilo CLI sessions are exercised by tests/L1; no release claim is made and Kilo Desktop is NO-GO."
                  >
                    Not offered
                  </Button>
                </span>
              </div>

              <div className="tbl-row" role="row" style={{ gridTemplateColumns: '160px 96px minmax(0,1fr) auto', cursor: 'default' }}>
                <span role="cell" className="tbl-main">Service mode</span>
                <span role="cell"><Tag kind="unsupported">not installed</Tag></span>
                <span role="cell" className="small muted">
                  The privileged service architecture is not part of this distribution. The UI never
                  substitutes A1 for it.
                </span>
                <span role="cell">
                  <Button size="sm" disabled title="Not installed. Starting A1 instead would silently downgrade the mode you asked for.">
                    Unavailable
                  </Button>
                </span>
              </div>
            </div>
          )}
        </div>
      </section>

      <div style={{ marginTop: 18 }}>
        <Notice tone="warn" title="Session state, not process state">
          These rows are recorded sessions read from SQLite. They are not a live process list, and a row does
          not by itself prove that the chain is intact — that requires{' '}
          <span className="mono">verifyChain</span> through the Core.
        </Notice>
      </div>

      {/* Keyed by session: a verdict must not survive a switch to another chain. */}
      <SessionDrawer key={selected?.sessionId ?? 'none'} session={selected} onClose={() => setSelected(null)} />
      <LaunchModal open={launchOpen} onClose={() => setLaunchOpen(false)} defaultRoot={state?.paths.workspace ?? ''} />
    </>
  );
}

function SessionDrawer({ session, onClose }: { session: SessionRow | null; onClose: () => void }) {
  const [verification, setVerification] = useState<VerifyPayload | ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const events = useQuery(`session-events:${session?.sessionId ?? 'none'}`, () =>
    session ? api.events({ session: session.sessionId, limit: 200 }) : Promise.resolve(null),
  );

  const verify = async () => {
    if (!session) return;
    setBusy(true);
    setVerification(null);
    try {
      const result = await api.verifyChain(session.sessionId);
      setVerification(result);
    } catch (error) {
      setVerification(error as ApiError);
    } finally {
      setBusy(false);
    }
  };

  const types = new Map<string, number>();
  for (const event of events.data?.events ?? []) {
    types.set(event.type, (types.get(event.type) ?? 0) + 1);
  }

  return (
    <Drawer
      open={Boolean(session)}
      title={session ? session.sessionId : ''}
      onClose={onClose}
      footer={
        session ? (
          <>
            <span className="mono">head {session.head ? shortHash(session.head.headHash, 12) : 'not recorded'}</span>
            <div style={{ display: 'flex', gap: 6 }}>
              <CopyButton value={session.sessionId} label="Copy id" />
              <Button size="sm" variant="primary" onClick={verify} loading={busy} icon={<ShieldQuestion size={13} />}>
                Verify chain
              </Button>
            </div>
          </>
        ) : null
      }
    >
      {session ? (
        <>
          <dl className="kv">
            <div className="kv-row"><dt className="kv-key">Events present</dt><dd className="kv-val">{count(session.events)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Metadata count</dt><dd className="kv-val">{session.registered ? count(session.registryEventCount) : 'no session metadata'}</dd></div>
            <div className="kv-row"><dt className="kv-key">Sequence</dt><dd className="kv-val">{count(session.firstSeq)} → {count(session.lastSeq)}</dd></div>
            <div className="kv-row"><dt className="kv-key">First event</dt><dd className="kv-val">{formatDateTime(session.firstTimestamp ?? session.firstSeen)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Last event</dt><dd className="kv-val">{formatDateTime(session.lastTimestamp ?? session.lastSeen)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Event types</dt><dd className="kv-val">{session.kinds}</dd></div>
            <div className="kv-row"><dt className="kv-key">Head sequence</dt><dd className="kv-val">{session.head?.headSeq ?? '—'}</dd></div>
            <div className="kv-row"><dt className="kv-key">Head source</dt><dd className="kv-val">{session.headSource === 'hash_head' ? 'hash_head row' : session.headSource ? `${session.headSource} claim (no hash_head row)` : 'none recorded'}</dd></div>
            <div className="kv-row"><dt className="kv-key">Actor</dt><dd className="kv-val">{session.actor ? `${session.actor.type ?? '—'} ${session.actor.id ?? ''}`.trim() : '—'}</dd></div>
          </dl>

          {verification ? (
            'code' in verification ? (
              <ErrorBox code={verification.code} message={verification.message} detail={verification.detail ? String(verification.detail) : null} />
            ) : (
              <VerificationNotice result={verification} />
            )
          ) : null}

          <div>
            <div className="label" style={{ marginBottom: 6 }}>Event mix</div>
            <div className="chip-row">
              {[...types.entries()].map(([type, amount]) => (
                <span className="chip" key={type} style={{ cursor: 'default' }}>
                  {type} <span className="chip-count">{amount}</span>
                </span>
              ))}
            </div>
          </div>

          <div>
            <div className="label" style={{ marginBottom: 6 }}>Recent records</div>
            {events.loading && !events.data ? (
              <Skeleton rows={3} />
            ) : (
              <ul className="list">
                {(events.data?.events ?? []).slice(0, 10).map((event: EventRow) => (
                  <li className="list-row" key={event.id}>
                    <span className="list-time">{sqliteTime(event.timestamp ?? event.recordedAt)}</span>
                    <span>
                      <span className="list-title tbl-type">{event.type}</span>
                      <span className="list-sub truncate">{event.verdict ?? event.code ?? 'recorded'}</span>
                    </span>
                    <span className="mono faint" style={{ fontSize: 10 }}>#{event.seq}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : null}
    </Drawer>
  );
}

function LaunchModal({ open, onClose, defaultRoot }: { open: boolean; onClose: () => void; defaultRoot: string }) {
  const [roots, setRoots] = useState(defaultRoot);
  const [preflight, setPreflight] = useState<LaunchPreflight | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  const build = async () => {
    setBusy(true);
    setError(null);
    try {
      const parsed = roots.split(/[\n,]/).map((value) => value.trim()).filter(Boolean);
      setPreflight(await api.launchPreflight({ runtime: 'claude', roots: parsed }));
    } catch (caught) {
      setError(caught as ApiError);
      setPreflight(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      title="Compose a managed Claude launch"
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>Close</Button>
          <Button onClick={build} loading={busy} icon={<Terminal size={13} />}>Build command</Button>
        </>
      }
    >
      <div style={{ display: 'grid', gap: 12 }}>
        <label className="field">
          <span className="field-label">Protected roots</span>
          <input
            className="input"
            value={roots}
            onChange={(event) => setRoots(event.target.value)}
            placeholder="/absolute/path/to/workspace"
            spellCheck={false}
          />
        </label>

        <p className="small muted" style={{ margin: 0 }}>
          The launcher runs an interactive terminal agent. This interface composes and copies the exact
          command; it does not proxy an agent TTY, and it does not start the Core for you.
        </p>

        {error ? <ErrorBox code={error.code} message={error.message} /> : null}

        {preflight ? (
          <>
            {preflight.blockers.length > 0 ? (
              <Notice tone="deny" title="The launcher would refuse this">
                <ul style={{ display: 'grid', gap: 4 }}>
                  {preflight.blockers.map((blocker) => (
                    <li key={blocker}>{blocker}</li>
                  ))}
                </ul>
              </Notice>
            ) : (
              <Notice title="Preflight passed">
                Claude is on PATH and every protected root exists. This is not a guarantee that the Core
                will accept the launch.
              </Notice>
            )}

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className="label">argv preview</span>
                {preflight.argv ? <CopyButton value={preflight.argv} label="Copy command" /> : null}
              </div>
              <pre className="code">{preflight.argv ?? '—'}</pre>
            </div>

            <ul className="small muted" style={{ display: 'grid', gap: 4 }}>
              {preflight.notes.map((note) => (
                <li key={note} style={{ display: 'flex', gap: 6 }}>
                  <Copy size={12} aria-hidden="true" style={{ marginTop: 3, flex: '0 0 12px' }} />
                  {note}
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </div>
    </Modal>
  );
}
