import { ArrowUpRight, Filter, Search, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { EventRow, VerifyPayload } from '../lib/api';
import { useApp } from '../lib/app-context';
import { count, decisionTone, describeResource, formatDateTime, hasResource, shortHash, sqliteTime } from '../lib/format';
import { useDebounced, useQuery } from '../lib/useQuery';
import { ScreenHead } from '../components/ScreenHead';
import { VerificationNotice } from '../components/VerificationVerdict';
import {
  Button,
  Drawer,
  Empty,
  ErrorBox,
  IconButton,
  Notice,
  Skeleton,
  StatusMark,
  Tag,
} from '../components/ui';

const SEVERITY_LABEL: Record<string, string> = {
  allow: 'Allow',
  deny: 'Deny',
  review: 'Review',
  failure: 'Failure',
  audit: 'Integrity',
  diagnostic: 'Diagnostic',
  unavailable: 'Unavailable',
  record: 'Recorded',
  info: 'Info',
};

export function ActivityScreen() {
  const { overview, refreshToken, notify } = useApp();
  const [search, setSearch] = useState('');
  const [types, setTypes] = useState<string[]>([]);
  const [session, setSession] = useState('');
  const [selected, setSelected] = useState<EventRow | null>(null);
  const debounced = useDebounced(search, 250);

  const events = useQuery(
    `events:${refreshToken}:${debounced}:${types.join(',')}:${session}`,
    () => api.events({ q: debounced, types, session: session || undefined, limit: 200 }),
  );

  const sessions = useQuery(`activity-sessions:${refreshToken}`, api.sessions);
  const topTypes = useMemo(() => (overview?.summary.types ?? []).slice(0, 8), [overview]);

  const toggleType = (type: string) => {
    setTypes((current) => (current.includes(type) ? current.filter((value) => value !== type) : [...current, type]));
  };

  const total = events.data?.total ?? 0;
  const shown = events.data?.events.length ?? 0;

  return (
    <>
      <ScreenHead
        kicker="Recorded decisions"
        title="Security activity"
        intent="Every row is a decision KAVACH recorded, in hash-chain order. Reading a row is not the same as verifying it — verification is a separate command, shown on the record."
        actions={
          <Button size="sm" variant="ghost" onClick={() => { events.refetch(); sessions.refetch(); notify('Activity reloaded'); }}>
            Reload
          </Button>
        }
      />

      <section className="bench" style={{ marginTop: 0 }} aria-label="Filters">
        <div className="bench-cell" style={{ display: 'grid', gap: 12 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 220px auto', gap: 10, alignItems: 'end' }}>
            <label className="field">
              <span className="field-label">Search records</span>
              <span className="input-group">
                <Search size={13} />
                <input
                  className="input"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="event id, actor, payload text"
                  spellCheck={false}
                />
              </span>
            </label>

            <label className="field">
              <span className="field-label">Session</span>
              <select className="select" value={session} onChange={(event) => setSession(event.target.value)}>
                <option value="">All sessions</option>
                {(sessions.data?.sessions ?? []).map((row) => (
                  <option key={row.sessionId} value={row.sessionId}>{row.sessionId}</option>
                ))}
              </select>
            </label>

            <div className="small faint mono" style={{ paddingBottom: 8 }}>
              {count(shown)} of {count(total)}
            </div>
          </div>

          <div className="chip-row">
            <span className="label" style={{ marginRight: 2 }}>
              <Filter size={11} aria-hidden="true" /> Type
            </span>
            {topTypes.map((entry) => (
              <button
                key={entry.type}
                type="button"
                className="chip"
                aria-pressed={types.includes(entry.type)}
                onClick={() => toggleType(entry.type)}
              >
                {entry.type}
                <span className="chip-count">{count(entry.count)}</span>
              </button>
            ))}
            {types.length > 0 ? (
              <Button size="sm" variant="ghost" onClick={() => setTypes([])}>Clear</Button>
            ) : null}
          </div>
        </div>
      </section>

      <section className="bench" aria-label="Event records">
        {events.loading && !events.data ? (
          <Skeleton rows={6} />
        ) : events.error ? (
          <div className="bench-cell">
            <ErrorBox code={events.error.code} message={events.error.message} detail={events.error.detail ? String(events.error.detail) : null} />
          </div>
        ) : !events.data?.available ? (
          <div className="bench-cell">
            <Empty
              title="No evidence store to read"
              command="KAVACH_DB_PATH=<path> node src/server.js"
            >
              {events.data?.detail ?? 'The projection could not open the evidence database at the configured path.'}
            </Empty>
          </div>
        ) : shown === 0 ? (
          <div className="bench-cell">
            <Empty
              title={total === 0 ? 'No events recorded' : 'No record matches these filters'}
              command={total === 0 ? 'kavach launch claude --protect <dir> --' : undefined}
              actions={
                total > 0 && (search || types.length > 0 || session) ? (
                  <Button size="sm" onClick={() => { setSearch(''); setTypes([]); setSession(''); }}>Reset filters</Button>
                ) : undefined
              }
            >
              {total === 0
                ? 'Flight Recorder writes one hash-chained row per governed action. Nothing has been recorded into this store yet, and the interface will not fabricate activity.'
                : 'The store has records, but none match the current search, type filters and session.'}
            </Empty>
          </div>
        ) : (
          <div className="tbl" role="table" aria-label="Security events">
            <div
              className="tbl-head"
              role="row"
              style={{ gridTemplateColumns: '58px 20px 74px minmax(0,1.1fr) minmax(0,1.5fr) 104px 62px' }}
            >
              <span role="columnheader">Seq</span>
              <span role="columnheader" aria-hidden="true" />
              <span role="columnheader">Time</span>
              <span role="columnheader">Event</span>
              <span role="columnheader">Resource</span>
              <span role="columnheader">Decision</span>
              <span role="columnheader" style={{ textAlign: 'right' }}>Hash</span>
            </div>

            {(events.data?.events ?? []).map((event) => {
              const tone = decisionTone(event.verdict);
              return (
                <button
                  type="button"
                  className="tbl-row"
                  role="row"
                  key={event.id}
                  onClick={() => setSelected(event)}
                  style={{ gridTemplateColumns: '58px 20px 74px minmax(0,1.1fr) minmax(0,1.5fr) 104px 62px' }}
                >
                  <span className="tbl-cell mono faint" role="cell" style={{ fontSize: 10.5 }}>#{count(event.seq)}</span>
                  <span className="spine" role="cell" aria-hidden="true">
                    <span className={`spine-node ${event.severity === 'allow' ? 'spine-node--allow' : ''} ${event.severity === 'deny' ? 'spine-node--deny' : ''} ${event.severity === 'review' ? 'spine-node--review' : ''} ${event.severity === 'record' ? 'spine-node--record' : ''} ${event.severity === 'failure' ? 'spine-node--failure' : ''}`} />
                  </span>
                  <span className="tbl-cell tbl-time" role="cell">{sqliteTime(event.timestamp ?? event.recordedAt)}</span>
                  <span className="tbl-cell tbl-type" role="cell" title={event.type}>{event.type}</span>
                  <span className="tbl-cell tbl-main" role="cell" title={hasResource(event.resource) ? describeResource(event.resource) : 'No resource fields were recorded for this event. Rows written by older builds may have stored the resource as {} (claim EVIDENCE-FIELDS).'}>
                    {event.operation ? `${event.operation} · ` : ''}
                    {hasResource(event.resource) ? describeResource(event.resource) : '—'}
                  </span>
                  <span className="tbl-cell" role="cell">
                    <Tag kind={tone === 'allow' ? 'measured' : tone === 'deny' ? 'deny' : tone === 'warn' ? 'unproven' : 'declared'}>
                      {event.verdict ?? SEVERITY_LABEL[event.severity] ?? 'recorded'}
                    </Tag>
                  </span>
                  <span className="tbl-cell mono faint" role="cell" style={{ textAlign: 'right', fontSize: 10.5 }}>
                    {shortHash(event.hash, 8)}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </section>

      <div style={{ marginTop: 18 }}>
        <Notice tone="warn" title="What a row means">
          A recorded decision shows what the policy engine returned at the time. It does not prove the policy
          was enforced at the kernel, and it does not prove the chain is unmodified. Evidence screen → Chain
          runs the real verification.
        </Notice>
        <div style={{ marginTop: 10 }}>
          <Notice tone="warn" title="What a resource field proves">
            A resource is what the Core recorded for the decision. Working-tree rows keep the nested type,
            value and extra fields, and the payload hash covers them; rows written by older builds may still
            show <span className="mono">—</span> because their recorder stored <span className="mono">{'{}'}</span>.
            The field does not prove the path was opened or that content was read. Tracked as claim
            EVIDENCE-FIELDS on the Evidence screen.
          </Notice>
        </div>
      </div>

      {/* Keyed by event: a verification verdict belongs to one session chain and
          must not carry over when the drawer is pointed at another event. */}
      <EventDrawer key={selected?.id ?? 'none'} event={selected} onClose={() => setSelected(null)} />
    </>
  );
}

function EventDrawer({ event, onClose }: { event: EventRow | null; onClose: () => void }) {
  const [verification, setVerification] = useState<VerifyPayload | ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  const verify = async () => {
    if (!event) return;
    setBusy(true);
    setVerification(null);
    try {
      setVerification(await api.verifyChain(event.sessionId));
    } catch (error) {
      setVerification(error as ApiError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={Boolean(event)}
      title={event ? event.type : ''}
      onClose={onClose}
      footer={
        event ? (
          <>
            <span className="mono">{shortHash(event.id, 18)}</span>
            <div style={{ display: 'flex', gap: 6 }}>
              <Button size="sm" variant="ghost" icon={<ArrowUpRight size={13} />} onClick={() => { window.location.hash = '#/evidence'; onClose(); }}>
                Evidence
              </Button>
              <Button size="sm" variant="primary" loading={busy} icon={<ShieldCheck size={13} />} onClick={verify}>
                Verify session chain
              </Button>
            </div>
          </>
        ) : null
      }
    >
      {event ? (
        <>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {event.severity === 'allow' || event.severity === 'deny' || event.severity === 'review' || event.severity === 'failure' ? (
              <StatusMark status={event.severity === 'allow' ? 'PASS' : event.severity === 'review' ? 'SKIP' : 'FAIL'}>
                {event.verdict ?? SEVERITY_LABEL[event.severity]}
              </StatusMark>
            ) : (
              <Tag kind="declared">{SEVERITY_LABEL[event.severity] ?? 'recorded'}</Tag>
            )}
            <Tag kind="declared">{event.actor.type}</Tag>
            <span className="faint small mono">{event.actor.id}</span>
          </div>

          <dl className="kv">
            <div className="kv-row"><dt className="kv-key">Event id</dt><dd className="kv-val">{event.id}</dd></div>
            <div className="kv-row"><dt className="kv-key">Sequence</dt><dd className="kv-val">#{count(event.seq)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Recorded</dt><dd className="kv-val">{formatDateTime(event.timestamp ?? event.recordedAt)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Session</dt><dd className="kv-val">{event.sessionId}</dd></div>
            <div className="kv-row"><dt className="kv-key">Operation</dt><dd className="kv-val">{event.operation ?? '—'}</dd></div>
            <div className="kv-row"><dt className="kv-key">Resource</dt><dd className="kv-val">{describeResource(event.resource)}</dd></div>
            <div className="kv-row"><dt className="kv-key">Code</dt><dd className="kv-val">{event.code ?? '—'}</dd></div>
            <div className="kv-row"><dt className="kv-key">Reason</dt><dd className="kv-val">{event.reason ?? '—'}</dd></div>
          </dl>

          <div>
            <div className="label" style={{ marginBottom: 6 }}>Hash links</div>
            <dl className="kv">
              <div className="kv-row"><dt className="kv-key">prev_hash</dt><dd className="kv-val kv-val--wrap hash">{event.prevHash}</dd></div>
              <div className="kv-row"><dt className="kv-key">event_hash</dt><dd className="kv-val kv-val--wrap hash">{event.hash}</dd></div>
            </dl>
          </div>

          {verification ? (
            'code' in verification ? (
              <ErrorBox code={verification.code} message={verification.message} detail={verification.detail ? String(verification.detail) : null} />
            ) : (
              <VerificationNotice result={verification} />
            )
          ) : null}

          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
              <span className="label">Payload</span>
              <IconButton label="Copy payload" onClick={() => { void navigator.clipboard.writeText(JSON.stringify(event.payload, null, 2)); }}>
                <ArrowUpRight size={13} />
              </IconButton>
            </div>
            <pre className="code">{JSON.stringify(event.payload, null, 2)}</pre>
            {event.payloadTruncated ? <span className="faint small">Payload was truncated at 8 KiB by the projection.</span> : null}
          </div>
        </>
      ) : null}
    </Drawer>
  );
}
