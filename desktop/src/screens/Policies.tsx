import { Lock, ShieldCheck, ShieldX, Terminal } from 'lucide-react';
import { useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { DecisionPayload } from '../lib/api';
import { useApp } from '../lib/app-context';
import { ScreenHead } from '../components/ScreenHead';
import { Button, CellTitle, Empty, ErrorBox, Notice, Segmented, StatusMark, Tag } from '../components/ui';

const STEPS = [
  {
    n: '1',
    title: 'Capability granted',
    detail: 'Any loaded bundle must list the capability. With no bundles, nothing is granted.',
    outcome: 'DENY — capability not granted',
  },
  {
    n: '2',
    title: 'Deny rules',
    detail: 'A matching deny rule for the resource wins immediately, even if an allow rule also matches.',
    outcome: 'DENY — resource denied',
  },
  {
    n: '3',
    title: 'Allow rules',
    detail: 'The resource must match an allow rule for that capability. No match is a denial, never a pass.',
    outcome: 'DENY — resource not in allowlist',
  },
  {
    n: '4',
    title: 'Human approval',
    detail: 'If the capability is in the approval set, the decision is REQUIRE_APPROVAL rather than ALLOW.',
    outcome: 'REQUIRE_APPROVAL',
  },
  {
    n: '5',
    title: 'Allow',
    detail: 'Only after every earlier gate passes is ALLOW returned.',
    outcome: 'ALLOW',
  },
];

export function Policies() {
  const { state } = useApp();
  const [capability, setCapability] = useState('fs.read');
  const [resourceType, setResourceType] = useState<'path' | 'command'>('path');
  const [resourceValue, setResourceValue] = useState(state?.paths.workspace ?? '');
  const [result, setResult] = useState<DecisionPayload | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  const evaluate = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.evaluatePolicy({ capability, resourceType, resourceValue }));
    } catch (caught) {
      setError(caught as ApiError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <ScreenHead
        kicker="Enforcement"
        title="Policies"
        intent="This is a read-only view of the engine that actually decides. The evaluator below calls the same handler the agent does — it is not a simulator."
        actions={<Tag kind="declared">read only</Tag>}
      />

      <section className="bench" style={{ marginTop: 0 }} aria-label="Policy engine">
        <div className="bench-row">
          <div className="bench-cell">
            <CellTitle icon={<ShieldCheck size={15} />} meta="policy-engine.js">
              Decision path
            </CellTitle>

            <div className="tbl" role="list" aria-label="Evaluation order">
              {STEPS.map((step) => (
                <div
                  key={step.n}
                  role="listitem"
                  style={{
                    display: 'grid',
                    gridTemplateColumns: '26px minmax(0, 1fr)',
                    gap: 10,
                    padding: '10px 0',
                    borderBottom: '1px solid var(--line-soft)',
                  }}
                >
                  <span className="mono faint" style={{ fontSize: 11 }}>{step.n}</span>
                  <div>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'baseline', flexWrap: 'wrap' }}>
                      <span className="small" style={{ fontWeight: 500 }}>{step.title}</span>
                      <span className="mono faint" style={{ fontSize: 10 }}>{step.outcome}</span>
                    </div>
                    <div className="small muted" style={{ marginTop: 2 }}>{step.detail}</div>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ marginTop: 12 }}>
              <Notice tone="warn" title="Step 1 currently fails for every capability">
                No policy bundle is loaded in this installation: the Core constructs its engine without a
                policy list. The engine therefore returns DENY for every request, which is default-deny by
                construction rather than by configuration.
              </Notice>
            </div>
          </div>

          <div className="bench-cell">
            <CellTitle icon={<Terminal size={15} />} meta="live handler">
              Test a decision
            </CellTitle>

            <div style={{ display: 'grid', gap: 12 }}>
              <label className="field">
                <span className="field-label">Capability</span>
                <input
                  className="input"
                  value={capability}
                  onChange={(event) => setCapability(event.target.value)}
                  spellCheck={false}
                  placeholder="fs.read"
                />
              </label>
              <p className="small faint" style={{ margin: '-4px 0 0' }}>
                Capability strings are free-form. The engine matches whatever the caller passes; there is no
                capability enum to pick from.
              </p>

              <div className="field">
                <span className="field-label">Resource type</span>
                <Segmented
                  label="Resource type"
                  value={resourceType}
                  onChange={(next) => setResourceType(next)}
                  options={[
                    { value: 'path', label: 'Path' },
                    { value: 'command', label: 'Command' },
                  ]}
                />
              </div>

              <label className="field">
                <span className="field-label">Resource value</span>
                <input
                  className="input"
                  value={resourceValue}
                  onChange={(event) => setResourceValue(event.target.value)}
                  spellCheck={false}
                  placeholder={resourceType === 'path' ? '/Users/you/project/src' : 'git'}
                />
              </label>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Button variant="primary" onClick={evaluate} loading={busy} disabled={!capability.trim() || !resourceValue.trim()}>
                  Evaluate
                </Button>
                <span className="faint small">Calls evaluatePolicy through the Core</span>
              </div>

              {error ? <ErrorBox code={error.code} message={error.message} detail={error.detail ? String(error.detail) : null} /> : null}

              {result ? (
                <div className="notice" role="status" aria-live="polite" style={{ borderLeftColor: result.decision === 'ALLOW' ? 'var(--signal)' : result.decision === 'REQUIRE_APPROVAL' ? 'var(--amber)' : 'var(--deny)' }}>
                  <div style={{ gridColumn: '1 / -1', display: 'grid', gap: 8 }}>
                    <StatusMark status={result.decision === 'ALLOW' ? 'PASS' : result.decision === 'REQUIRE_APPROVAL' ? 'SKIP' : 'FAIL'}>
                      {result.decision}
                    </StatusMark>
                    <div className="small">{result.reason}</div>
                    <div className="faint small mono">
                      via {result.via === 'core' ? 'live Core channel' : 'short-lived CLI Core'} · {result.durationMs} ms
                      {result.warning ? ` · ${result.warning}` : ''}
                    </div>
                  </div>
                </div>
              ) : (
                <div style={{ borderTop: '1px solid var(--line-soft)', paddingTop: 14, display: 'grid', gap: 8 }}>
                  <div className="label">Possible outcomes</div>
                  {[
                    ['ALLOW', 'every gate passed', 'measured'],
                    ['DENY', 'the default for anything not explicitly allowed', 'deny'],
                    ['REQUIRE_APPROVAL', 'allowed only with a human in the loop', 'unproven'],
                  ].map(([decision, meaning, tone]) => (
                    <div key={decision} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <Tag kind={tone as 'measured' | 'deny' | 'unproven'}>{decision}</Tag>
                      <span className="small muted">{meaning}</span>
                    </div>
                  ))}
                  <div className="small faint" style={{ marginTop: 2 }}>
                    Evaluating does not execute the action and does not install a rule.
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="bench" aria-label="Policy bundles">
        <div className="bench-row bench-row--wide">
          <div className="bench-cell">
            <CellTitle icon={<Lock size={15} />} meta="write path">
              Bundles and modification
            </CellTitle>

            <Empty
              title="0 policy bundles loaded"
              command="kavach evaluate-policy <capability> <path|command> <value>"
              actions={
                <Button size="sm" disabled title="The CLI exposes no policy write path. A toggle here would change only this interface, not the engine.">
                  Install a bundle
                </Button>
              }
            >
              There is no supported way to add, edit or remove a policy bundle through the current CLI or
              Core channel. This screen therefore exposes no switches: a control that changes only frontend
              state would let you believe a rule had been installed when the engine never saw it.
            </Empty>

            <div style={{ marginTop: 12 }}>
              <Notice tone="deny" title="A visual control is not enforcement">
                If a write path is added later, it belongs in the CLI and the Core — with the evidence row it
                produces — before it belongs here.
              </Notice>
            </div>
          </div>
        </div>
      </section>

      <div style={{ marginTop: 18 }}>
        <Notice title="What the evaluator can and cannot tell you">
          It returns the decision the engine makes for one hypothetical request. It does not execute the
          action, does not prove kernel-level enforcement, and does not install anything.
          {' '}
          <ShieldX size={11} aria-hidden="true" style={{ verticalAlign: 'middle' }} />
        </Notice>
      </div>
    </>
  );
}
