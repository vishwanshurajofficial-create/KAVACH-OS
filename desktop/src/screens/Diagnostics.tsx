import { RefreshCw, Stethoscope } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import type { DiagnosticsPayload, PreflightCheck } from '../lib/api';
import { useApp } from '../lib/app-context';
import { count, relativeFromNow } from '../lib/format';
import { ScreenHead } from '../components/ScreenHead';
import { Button, CellTitle, CopyButton, Empty, ErrorBox, Metric, Notice, Skeleton, StatusMark, Tag } from '../components/ui';

export function Diagnostics() {
  const { refreshToken, notify } = useApp();
  const [data, setData] = useState<DiagnosticsPayload | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setData(await api.runDiagnostics());
    } catch (caught) {
      setError(caught as Error);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    let alive = true;
    setBusy(true);
    api.runDiagnostics()
      .then((result) => { if (alive) setData(result); })
      .catch((caught: Error) => { if (alive) setError(caught); })
      .finally(() => { if (alive) setBusy(false); });
    return () => { alive = false; };
  }, [refreshToken]);

  const measured = useMemo(() => (data?.checks ?? []).filter((check) => check.status !== 'NOT_SUPPORTED'), [data]);
  const unsupported = useMemo(() => (data?.checks ?? []).filter((check) => check.status === 'NOT_SUPPORTED'), [data]);

  return (
    <>
      <ScreenHead
        kicker="Preflight"
        title="Diagnostics"
        intent="Preflight for this installation. These checks run when you ask, against the real paths and the real CLI — nothing here is cached from a previous green run."
        actions={
          <>
            {data ? <CopyButton value={JSON.stringify(data, null, 2)} label="Copy report" /> : null}
            <Button variant="primary" onClick={() => { void run(); notify('Preflight re-run'); }} loading={busy} icon={<RefreshCw size={13} />}>
              Run again
            </Button>
          </>
        }
      />

      {error ? (
        <div className="bench" style={{ marginTop: 0 }}>
          <div className="bench-cell">
            <ErrorBox code="PREFLIGHT_FAILED" message={error.message} />
          </div>
        </div>
      ) : !data ? (
        <div className="bench" style={{ marginTop: 0 }}><Skeleton rows={6} /></div>
      ) : (
        <>
          <section className="diag-summary" aria-label="Preflight summary">
            <Metric value={count(data.summary.pass)} label="pass" />
            <Metric value={count(data.summary.fail)} label="fail" />
            <Metric value={count(data.summary.skip)} label="skip" />
            <Metric value={count(data.summary.notSupported)} label="not supported" />
            <div style={{ marginLeft: 'auto', alignSelf: 'center', padding: '0 18px', textAlign: 'right' }}>
              <div className="small faint">Ran {relativeFromNow(data.ranAt)} in {data.durationMs} ms</div>
              <div className="small">
                {data.summary.fail === 0 ? (
                  <Tag kind="measured">installation healthy</Tag>
                ) : (
                  <Tag kind="deny">{data.summary.fail} failing</Tag>
                )}
              </div>
            </div>
          </section>

          <section className="bench" style={{ marginTop: 0, borderTopLeftRadius: 0, borderTopRightRadius: 0 }} aria-label="Checks">
            <div className="bench-cell" style={{ padding: 0 }}>
              <div className="bench-cell" style={{ paddingBottom: 8 }}>
                <CellTitle icon={<Stethoscope size={15} />} meta="measured now">
                  Installation checks
                </CellTitle>
              </div>

              {measured.map((check) => (
                <CheckRow key={check.id} check={check} />
              ))}

              <div className="bench-cell" style={{ paddingTop: 18, paddingBottom: 8 }}>
                <CellTitle icon={<Stethoscope size={15} />} meta="not offered by this build">
                  Not supported here
                </CellTitle>
              </div>

              {unsupported.map((check) => (
                <CheckRow key={check.id} check={check} />
              ))}
            </div>
          </section>

          <div style={{ marginTop: 18, display: 'grid', gap: 12 }}>
            <Notice tone="warn" title="Healthy installation is not a protected system">
              A passing preflight says the runtime, CLI, state directory and Core channel are in order. It
              says nothing about production readiness — that remains NO-GO — nor about A2, A3, F1 or the
              unrun cross-UID proof.
            </Notice>
            <Notice title="Why some checks say not supported">
              This CLI build exposes no <span className="mono">doctor</span>, <span className="mono">status</span>{' '}
              or privileged service mode. Rather than fabricate those checks, the interface reports them as
              absent and runs the checks that actually gate this installation.
            </Notice>
          </div>
        </>
      )}
    </>
  );
}

function CheckRow({ check }: { check: PreflightCheck }) {
  return (
    <div className="diag-check">
      <StatusMark status={check.status} />
      <span className="diag-label">
        {check.label}
        <div className="diag-id">{check.id}</div>
      </span>
      <span className="diag-detail">
        {check.detail}
        {check.evidence ? <><br /><span className="faint">{check.evidence}</span></> : null}
        {check.hint ? <><br /><span className="faint">{check.hint}</span></> : null}
      </span>
    </div>
  );
}

export function DiagnosticsEmpty() {
  return <Empty title="Not run" >Preflight has not been executed in this session.</Empty>;
}
