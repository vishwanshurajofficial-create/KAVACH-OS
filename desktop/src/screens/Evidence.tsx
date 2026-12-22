import { Database, FileSearch, Fingerprint, Link2, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { EventRow, ReceiptsPayload, SessionsPayload, VerifyPayload } from '../lib/api';
import { useApp } from '../lib/app-context';
import { CLAIMS } from '../lib/claims';
import { count, formatDateTime, shortHash, sqliteTime } from '../lib/format';
import { useQuery } from '../lib/useQuery';
import type { QueryResult } from '../lib/useQuery';
import { ScreenHead } from '../components/ScreenHead';
import { VerificationMark, VerificationNotice } from '../components/VerificationVerdict';
import {
  Button,
  CellTitle,
  Drawer,
  Empty,
  ErrorBox,
  KV,
  Notice,
  Segmented,
  Skeleton,
  StatusMark,
  Tag,
} from '../components/ui';

type Tab = 'records' | 'chain' | 'claims';

export function Evidence() {
  const { refreshToken, overview } = useApp();
  const [tab, setTab] = useState<Tab>('records');
  const sessions = useQuery(`evidence-sessions:${refreshToken}`, api.sessions);
  const receipts = useQuery(`evidence-receipts:${refreshToken}`, api.receipts);

  return (
    <>
      <ScreenHead
        kicker="Hash chain"
        title="Evidence vault"
        intent="A local, versioned hash chain. Each row links to the one before it, and verification recomputes the links against the recorded head. This is local evidence-chain verification — not an independently anchored, tamper-proof log."
        actions={
          <Segmented
            label="Evidence view"
            value={tab}
            onChange={(next) => setTab(next)}
            options={[
              { value: 'records', label: 'Records' },
              { value: 'chain', label: 'Chain' },
              { value: 'claims', label: 'Claims' },
            ]}
          />
        }
      />

      {tab === 'records' ? <Records refreshToken={refreshToken} /> : null}
      {tab === 'chain' ? <Chain sessions={sessions} /> : null}
      {tab === 'claims' ? <Claims receipts={receipts} /> : null}

      <div style={{ marginTop: 18 }}>
        <Notice tone="warn" title="Integrity model, stated precisely">
          The chain is a sequence of SHA-256 links stored in the same SQLite file as the records, with a
          head row per session. It covers the payload bytes, including a nested resource. It does not cover
          event type, actor, session, timestamp or sequence columns, and it does not resist an attacker who
          can rewrite both the rows and the head — which is exactly the demonstrated A3 same-UID case.
          {overview?.receipts.available ? ' Anchored receipts, where present, are a separate claim.' : ''}
        </Notice>
      </div>
    </>
  );
}

function Records({ refreshToken }: { refreshToken: number }) {
  const events = useQuery(`evidence-records:${refreshToken}`, () => api.events({ limit: 200 }));
  const [selected, setSelected] = useState<EventRow | null>(null);

  if (events.loading && !events.data) return <div className="bench"><Skeleton rows={8} /></div>;
  if (events.error) {
    return (
      <div className="bench"><div className="bench-cell">
        <ErrorBox code={events.error.code} message={events.error.message} detail={events.error.detail ? String(events.error.detail) : null} />
      </div></div>
    );
  }
  if (!events.data?.available) {
    return (
      <div className="bench"><div className="bench-cell">
        <Empty title="No evidence store" command="KAVACH_DB_PATH=<path> node src/server.js">
          {events.data?.detail ?? 'No database could be opened at the configured path.'}
        </Empty>
      </div></div>
    );
  }
  if (events.data.events.length === 0) {
    return (
      <div className="bench"><div className="bench-cell">
        <Empty title="No records" command="kavach launch claude --protect <dir> --">
          Nothing has been recorded into this evidence store. The interface does not seed records.
        </Empty>
      </div></div>
    );
  }

  return (
    <>
      <section className="bench" style={{ marginTop: 0 }} aria-label="Evidence records">
        <div className="tbl" role="table" aria-label="Evidence records">
          <div className="tbl-head" role="row" style={{ gridTemplateColumns: '54px 122px minmax(0,1.3fr) 132px 96px 78px' }}>
            <span role="columnheader">Seq</span>
            <span role="columnheader">Event time</span>
            <span role="columnheader">Event</span>
            <span role="columnheader">Session</span>
            <span role="columnheader">Result</span>
            <span role="columnheader" style={{ textAlign: 'right' }}>Hash</span>
          </div>
          {events.data.events.map((event) => (
            <button
              type="button"
              className="tbl-row"
              role="row"
              key={event.id}
              aria-selected={selected?.id === event.id}
              onClick={() => setSelected(event)}
              style={{ gridTemplateColumns: '54px 122px minmax(0,1.3fr) 132px 96px 78px' }}
            >
              <span className="tbl-cell mono faint" role="cell" style={{ fontSize: 10.5 }}>#{count(event.seq)}</span>
              <span className="tbl-cell tbl-time" role="cell">{sqliteTime(event.timestamp ?? event.recordedAt)}</span>
              <span className="tbl-cell tbl-type" role="cell" title={event.type}>{event.type}</span>
              <span className="tbl-cell mono faint truncate" role="cell" title={event.sessionId}>{event.sessionId}</span>
              <span className="tbl-cell" role="cell">
                <Tag kind={event.severity === 'allow' ? 'measured' : event.severity === 'deny' || event.severity === 'failure' ? 'deny' : event.severity === 'review' ? 'unproven' : 'declared'}>
                  {event.verdict ?? 'recorded'}
                </Tag>
              </span>
              <span className="tbl-cell mono faint" role="cell" style={{ textAlign: 'right', fontSize: 10.5 }}>{shortHash(event.hash, 8)}</span>
            </button>
          ))}
        </div>
      </section>

      <RecordDrawer event={selected} onClose={() => setSelected(null)} />
    </>
  );
}

function RecordDrawer({ event, onClose }: { event: EventRow | null; onClose: () => void }) {
  return (
    <Drawer
      open={Boolean(event)}
      title={event ? `${event.type} · #${count(event.seq)}` : ''}
      onClose={onClose}
      footer={event ? <span className="mono">{event.sessionId}</span> : null}
    >
      {event ? (
        <>
          <KV
            rows={[
              { key: 'Event id', value: event.id },
              { key: 'Timestamp', value: formatDateTime(event.timestamp ?? event.recordedAt) },
              { key: 'Session', value: event.sessionId },
              { key: 'Actor', value: `${event.actor.type} ${event.actor.id}` },
              { key: 'Verdict', value: event.verdict ?? '—' },
              { key: 'Recorded at', value: formatDateTime(event.recordedAt) },
            ]}
          />
          <div>
            <div className="label" style={{ marginBottom: 6 }}>Chain links</div>
            <KV
              rows={[
                { key: 'prev_hash', value: <span className="hash">{event.prevHash}</span>, wrap: true },
                { key: 'event_hash', value: <span className="hash">{event.hash}</span>, wrap: true },
              ]}
            />
          </div>
          <div>
            <div className="label" style={{ marginBottom: 6 }}>Payload</div>
            <pre className="code">{JSON.stringify(event.payload, null, 2)}</pre>
          </div>
        </>
      ) : null}
    </Drawer>
  );
}

function Chain({ sessions }: { sessions: QueryResult<SessionsPayload> }) {
  const [results, setResults] = useState<Record<string, VerifyPayload | ApiError>>({});
  const [busy, setBusy] = useState<string | null>(null);

  const verify = async (sessionId: string) => {
    setBusy(sessionId);
    try {
      const result = await api.verifyChain(sessionId);
      setResults((current) => ({ ...current, [sessionId]: result }));
    } catch (error) {
      setResults((current) => ({ ...current, [sessionId]: error as ApiError }));
    } finally {
      setBusy(null);
    }
  };

  if (sessions.loading && !sessions.data) return <div className="bench"><Skeleton rows={4} /></div>;
  if (!sessions.data?.sessions.length) {
    return (
      <div className="bench"><div className="bench-cell">
        <Empty title="No chains to verify" command="kavach verify-chain <sessionId>">
          No session is registered and no record has been written, so there is no chain to verify. A session
          appears here as soon as the Core registers it.
        </Empty>
      </div></div>
    );
  }

  // Full statements (reason, via, duration) for every session whose chain was
  // actually examined; an ApiError is a failed request, not a verification state.
  const completed = sessions.data.sessions.flatMap((session) => {
    const result = results[session.sessionId];
    return result && !('code' in result) ? [{ session, result }] : [];
  });

  return (
    <section className="bench" style={{ marginTop: 0 }} aria-label="Chain verification">
      <div className="bench-cell">
        <CellTitle icon={<Link2 size={15} />} meta="verifyChain">
          Local chain verification
        </CellTitle>

        <div className="tbl" role="table" aria-label="Chains">
          <div className="tbl-head" role="row" style={{ gridTemplateColumns: 'minmax(0,1.6fr) 74px 74px minmax(0,1fr) auto' }}>
            <span role="columnheader">Session</span>
            <span role="columnheader" style={{ textAlign: 'right' }}>Events</span>
            <span role="columnheader" style={{ textAlign: 'right' }}>Head seq</span>
            <span role="columnheader">Head hash</span>
            <span role="columnheader" style={{ textAlign: 'right' }}>Verdict</span>
          </div>

          {sessions.data.sessions.map((session) => {
            const result = results[session.sessionId];
            const registryGap = session.registered
              && session.registryEventCount !== null
              && session.registryEventCount > session.events;
            return (
              <div className="tbl-row" role="row" key={session.sessionId} style={{ gridTemplateColumns: 'minmax(0,1.6fr) 74px 74px minmax(0,1fr) auto', cursor: 'default' }}>
                <span className="tbl-cell mono truncate" role="cell" title={session.sessionId}>{session.sessionId}</span>
                <span
                  className="tbl-cell tbl-num"
                  role="cell"
                  title={registryGap
                    ? `Session metadata records ${count(session.registryEventCount)} events; ${count(session.events)} rows are present in this store.`
                    : undefined}
                >
                  {count(session.events)}
                  {registryGap ? <span aria-label="fewer rows than the registry records" style={{ color: 'var(--amber)', marginLeft: 3 }}>!</span> : null}
                </span>
                <span className="tbl-cell tbl-num" role="cell">{session.head?.headSeq ?? '—'}</span>
                <span
                  className="tbl-cell mono faint truncate"
                  role="cell"
                  title={session.headSource === 'session_registry' || session.headSource === 'evidence_sessions'
                    ? `Head claimed by ${session.headSource}; no hash_head row is present.`
                    : undefined}
                >
                  {shortHash(session.head?.headHash ?? null, 18)}
                </span>
                <span className="tbl-cell" role="cell" style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, alignItems: 'center' }}>
                  {result ? (
                    'code' in result ? (
                      <span className="st st--fail"><span className="st-glyph" aria-hidden="true">✕</span>{result.code}</span>
                    ) : (
                      <VerificationMark result={result} />
                    )
                  ) : (
                    <Tag kind="declared">not run</Tag>
                  )}
                  <Button size="sm" onClick={() => verify(session.sessionId)} loading={busy === session.sessionId} icon={<ShieldCheck size={12} />}>
                    Verify
                  </Button>
                </span>
              </div>
            );
          })}
        </div>

        {completed.length > 0 ? (
          <div style={{ marginTop: 14, display: 'grid', gap: 8 }}>
            <div className="label">Verification detail</div>
            {completed.map(({ session, result }) => (
              <div key={session.sessionId}>
                <div className="small mono faint" style={{ marginBottom: 4 }}>{session.sessionId}</div>
                <VerificationNotice result={result} />
              </div>
            ))}
          </div>
        ) : null}

        <div style={{ marginTop: 14 }}>
          <KV
            rows={[
              { key: 'Algorithm', value: 'SHA-256 over prev_hash + canonical JSON payload' },
              { key: 'Covers', value: 'Payload bytes only, including nested resource fields; each event is linked to its predecessor by prev_hash' },
              { key: 'Head', value: 'One hash_head row per session (head_seq, head_hash)' },
              { key: 'Detects', value: 'Broken links, altered payloads, changed payload order within a session, truncated tails' },
              { key: 'Does not cover', value: 'Event type, actor, session, timestamp and sequence columns; global order across sessions; resource provenance, process attribution or kernel containment' },
              { key: 'Does not detect', value: 'A rewrite of both the rows and the head row by the same user, or a caller fabricating an event it never performed' },
            ]}
          />
        </div>
      </div>
    </section>
  );
}

function Claims({ receipts }: { receipts: QueryResult<ReceiptsPayload> }) {
  return (
    <>
      <section className="bench" style={{ marginTop: 0 }} aria-label="Claim ledger">
        <div className="bench-row bench-row--wide">
          <div className="bench-cell">
            <CellTitle icon={<Fingerprint size={15} />} meta="declared · project audit + working-tree tests">
              Security claim ledger
            </CellTitle>

            <div role="list">
              {CLAIMS.map((claim) => (
                <div className="claim" role="listitem" key={claim.id}>
                  <span className="claim-id">{claim.id}</span>
                  <Tag kind={claim.state}>{claim.state === 'deny' ? 'finding' : claim.state === 'unsupported' ? 'absent' : 'open'}</Tag>
                  <span className="claim-text">{claim.statement}</span>
                </div>
              ))}
            </div>

            <div style={{ marginTop: 12 }} className="small faint">
              These states are the project's audit findings and the status of two working-tree fixes,
              transcribed here. This interface did not measure them, and cannot upgrade them. A working-tree
              fix is not a published release.
            </div>
          </div>
        </div>
      </section>

      <section className="bench" aria-label="Anchored receipts">
        <div className="bench-cell">
          <CellTitle icon={<Database size={15} />} meta="dev-sync-receipts.jsonl">
            Anchored receipts
          </CellTitle>

          {receipts.loading && !receipts.data ? (
            <Skeleton rows={3} />
          ) : !receipts.data?.available || receipts.data.receipts.length === 0 ? (
            <Empty title="No anchored receipts" command="kavach sync-workspace --source deepai_observer_v1">
              No anchor has been recorded by this installation. A receipt would show what was anchored — its
              digest, map and read-back result at anchor time — which is a different claim from local chain
              verification.
            </Empty>
          ) : (
            <div className="tbl" role="table" aria-label="Receipts">
              <div className="tbl-head" role="row" style={{ gridTemplateColumns: '132px minmax(0,1fr) 84px minmax(0,1.2fr) 96px' }}>
                <span role="columnheader">Anchored</span>
                <span role="columnheader">Map</span>
                <span role="columnheader" style={{ textAlign: 'right' }}>Events</span>
                <span role="columnheader">Packet digest</span>
                <span role="columnheader" style={{ textAlign: 'right' }}>Read-back</span>
              </div>
              {receipts.data.receipts.map((receipt, index) => (
                <div className="tbl-row" role="row" key={`${receipt.anchorKey ?? index}`} style={{ gridTemplateColumns: '132px minmax(0,1fr) 84px minmax(0,1.2fr) 96px', cursor: 'default' }}>
                  <span className="tbl-cell tbl-time" role="cell">{receipt.timestamp ? formatDateTime(receipt.timestamp) : '—'}</span>
                  <span className="tbl-cell mono small truncate" role="cell" title={receipt.anchorKey ?? undefined}>{receipt.map ?? '—'}</span>
                  <span className="tbl-cell tbl-num" role="cell">{count(receipt.eventCount)}</span>
                  <span className="tbl-cell mono faint truncate" role="cell" title={receipt.packetDigest ?? undefined}>{shortHash(receipt.packetDigest, 20)}</span>
                  <span className="tbl-cell" role="cell" style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <StatusMark status={receipt.readBackVerified ? 'PASS' : 'FAIL'}>
                      {receipt.readBackVerified ? 'verified' : 'false'}
                    </StatusMark>
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="small faint" style={{ marginTop: 10 }}>
            <FileSearch size={11} aria-hidden="true" style={{ verticalAlign: 'middle' }} /> A receipt records what
            was anchored at that time. It does not prove the local database is unmodified now.
          </div>
        </div>
      </section>
    </>
  );
}
