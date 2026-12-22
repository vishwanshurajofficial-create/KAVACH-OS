import { Database, Info, MonitorCog, Plug, Trash2, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import type { ReactNode } from 'react';
import { api } from '../lib/api';
import { useApp } from '../lib/app-context';
import { CLAIMS } from '../lib/claims';
import { cliSourceLabel, count } from '../lib/format';
import { useSettings } from '../lib/settings';
import type { Density, Theme } from '../lib/settings';
import { ScreenHead } from '../components/ScreenHead';
import { Button, CopyButton, KV, Notice, Segmented, Switch, Tag } from '../components/ui';

type Section = 'general' | 'appearance' | 'connection' | 'installation' | 'about' | 'consequential';

const SECTIONS: { id: Section; label: string }[] = [
  { id: 'general', label: 'General' },
  { id: 'appearance', label: 'Appearance' },
  { id: 'connection', label: 'CLI connection' },
  { id: 'installation', label: 'Installation' },
  { id: 'about', label: 'About' },
  { id: 'consequential', label: 'Consequential' },
];

export function Settings() {
  const [section, setSection] = useState<Section>('general');
  const { state, notify, refresh } = useApp();
  const { settings, setSetting } = useSettings();
  const [cleared, setCleared] = useState(false);

  const clearDismissed = () => {
    try { localStorage.removeItem('kavach.ui.insights.dismissed'); } catch { /* ignore */ }
    setCleared(true);
    notify('Dismissed insights cleared');
  };

  const testConnection = async () => {
    try {
      const next = await api.state();
      notify(next.core.reachable ? `Core answered in ${next.core.latencyMs ?? 0} ms` : `Core closed — ${next.core.code}`);
    } catch (error) {
      notify(error instanceof Error ? error.message : 'Connection test failed');
    }
    refresh();
  };

  return (
    <>
      <ScreenHead
        kicker="Local preferences"
        title="Settings"
        intent="Local preferences and read-only facts about this installation. Nothing on this screen changes KAVACH's security behaviour."
      />

      <div className="settings-grid">
        <nav className="settings-nav" aria-label="Settings sections">
          {SECTIONS.map((entry) => (
            <button
              key={entry.id}
              type="button"
              aria-current={section === entry.id}
              onClick={() => setSection(entry.id)}
            >
              {entry.label}
            </button>
          ))}
        </nav>

        <div className="settings-body">
          {section === 'general' ? (
            <>
              <SectionTitle icon={<MonitorCog size={15} />} title="General" />
              <div className="setting">
                <div>
                  <div className="setting-name">Operator context</div>
                  <div className="setting-help">The local account this bridge runs as.</div>
                </div>
                <span className="mono small">{state?.operator.user ?? '—'}</span>
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Evidence instance</div>
                  <div className="setting-help">Named so a disposable instance can never be mistaken for your own.</div>
                </div>
                <span className="mono small">{state?.app.instance ?? '—'}</span>
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Dismissed insights</div>
                  <div className="setting-help">Restore every suggestion KAVACH Insights can derive from current state.</div>
                </div>
                <Button size="sm" onClick={clearDismissed} disabled={cleared}>
                  {cleared ? 'Cleared' : 'Restore'}
                </Button>
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Reload data</div>
                  <div className="setting-help">Re-read the Core channel and the evidence store. No cache is kept.</div>
                </div>
                <Button size="sm" onClick={() => { refresh(); notify('Reloaded'); }}>Reload</Button>
              </div>
            </>
          ) : null}

          {section === 'appearance' ? (
            <>
              <SectionTitle icon={<MonitorCog size={15} />} title="Appearance" />
              <div className="setting">
                <div>
                  <div className="setting-name">Theme</div>
                  <div className="setting-help">Obsidian is the designed primary mode. Daylight is a separate palette, not an inversion.</div>
                </div>
                <Segmented<Theme>
                  label="Theme"
                  value={settings.theme}
                  onChange={(next) => setSetting('theme', next)}
                  options={[{ value: 'dark', label: 'Obsidian' }, { value: 'light', label: 'Daylight' }]}
                />
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Density</div>
                  <div className="setting-help">Compact reduces row height for long evidence tables.</div>
                </div>
                <Segmented<Density>
                  label="Density"
                  value={settings.density}
                  onChange={(next) => setSetting('density', next)}
                  options={[{ value: 'comfortable', label: 'Comfortable' }, { value: 'compact', label: 'Compact' }]}
                />
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Reduce motion</div>
                  <div className="setting-help">Removes route transitions and shimmer. The OS preference is honoured on first run.</div>
                </div>
                <Switch
                  label="Reduce motion"
                  checked={settings.motion === 'reduced'}
                  onChange={(next) => setSetting('motion', next ? 'reduced' : 'full')}
                />
              </div>
            </>
          ) : null}

          {section === 'connection' ? (
            <>
              <SectionTitle icon={<Plug size={15} />} title="CLI connection" />
              <KV
                rows={[
                  { key: 'Core', value: state?.core.reachable ? `connected · ${state.core.latencyMs ?? 0} ms` : `${state?.core.code ?? '—'} — ${state?.core.detail ?? ''}` },
                  { key: 'Socket', value: state?.paths.socket ?? '—', wrap: true },
                  { key: 'CLI executable', value: state?.paths.cli ?? '—', wrap: true },
                  { key: 'Workspace', value: state?.paths.workspace ?? '—', wrap: true },
                ]}
              />
              <div className="small faint">
                Executable resolution is fixed by the bridge. There is no field here to point the interface at
                another binary, and the renderer cannot pass arguments.
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <Button size="sm" onClick={testConnection}>Test connection</Button>
                <CopyButton value={state?.paths.socket ?? ''} label="Copy socket path" />
              </div>
            </>
          ) : null}

          {section === 'installation' ? (
            <>
              <SectionTitle icon={<Database size={15} />} title="Installation" />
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
                  { key: 'Interface', value: state?.app.version ?? '—' },
                  { key: 'Branch', value: state?.app.git.branch ?? '—' },
                  { key: 'Commit', value: state?.app.git.commit ?? '—' },
                  { key: 'State dir', value: state?.paths.home ?? '—', wrap: true },
                  { key: 'Evidence store', value: state?.paths.db ?? '—', wrap: true },
                  { key: 'Evidence root', value: state?.paths.evidence ?? '—', wrap: true },
                  { key: 'Checkpoint store', value: state?.paths.checkpoints ?? '—', wrap: true },
                  { key: 'Node', value: state?.platform.node ?? '—' },
                ]}
              />
              <div className="small faint">
                Uninstalling KAVACH is a CLI operation and preserves ~/.kavach according to the existing
                uninstall contract. This interface does not ship an uninstaller.
              </div>
            </>
          ) : null}

          {section === 'about' ? (
            <>
              <SectionTitle icon={<Info size={15} />} title="About KAVACH" />
              <div>
                <div className="posture-mode" style={{ fontSize: 18 }}>KAVACH — Security Command Centre</div>
                <p className="small muted" style={{ marginTop: 4, maxWidth: '58ch' }}>
                  Your AI agents. Your rules. Your security.
                </p>
              </div>
              <KV
                rows={[
                  { key: 'Product', value: 'KAVACH OS · experimental research prototype' },
                  { key: 'Published release', value: 'none — working tree only' },
                  { key: 'This checkout', value: `${state?.app.checkoutVersion ?? '—'} on ${state?.app.git.branch ?? '—'}` },
                  {
                    key: 'Selected CLI',
                    value: `${state?.app.cliVersion ?? (state ? 'unreported' : '—')} · ${cliSourceLabel(state?.app.cliSource)}`,
                    title: state?.paths.cli,
                  },
                  { key: 'Claims tracked', value: `${count(CLAIMS.length)} (Evidence → Claims)` },
                  { key: 'Platform support', value: 'macOS Apple Silicon only' },
                ]}
              />
              <Notice tone="warn" title="Research prototype">
                Production readiness is NO-GO. A3 same-UID compromise is demonstrated, A2 and F1 are
                unresolved, and the cross-UID proof has not run. No published release is verified from this
                repository; a separate local v0.2.0 candidate snapshot is not published. Version strings here
                are read from this checkout's package.json and the selected CLI's package manifest, never from
                a signed release manifest.
              </Notice>
            </>
          ) : null}

          {section === 'consequential' ? (
            <>
              <SectionTitle icon={<TriangleAlert size={15} />} title="Consequential operations" />
              <div className="setting">
                <div>
                  <div className="setting-name">Update KAVACH</div>
                  <div className="setting-help">
                    This CLI build exposes no update command. The interface will not download a release in the
                    background, and no pinned-version update path is available to wire.
                  </div>
                </div>
                <Button size="sm" disabled title="No update command exists in this CLI build.">Unavailable</Button>
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Uninstall</div>
                  <div className="setting-help">
                    Uninstall is a CLI operation with its own confirmation and its own data-preservation
                    contract. The interface does not shell out to it.
                  </div>
                </div>
                <Button size="sm" variant="danger" disabled title="The CLI exposes uninstall; the desktop interface deliberately does not proxy a destructive command.">
                  <Trash2 size={12} /> Not wired
                </Button>
              </div>
              <div className="setting">
                <div>
                  <div className="setting-name">Checkpoint restore</div>
                  <div className="setting-help">
                    Available through <span className="mono">kavach checkpoint restore &lt;id&gt; --to &lt;path&gt;</span>.
                    Kept out of the interface until a destination picker and its refusals can be tested end to end.
                  </div>
                </div>
                <Tag kind="declared">CLI only</Tag>
              </div>
              <Notice tone="deny" title="Nothing destructive runs from here">
                No control on this screen writes to the evidence store, moves files, or starts a process. That
                is a deliberate limit of this first interface, not an oversight.
              </Notice>
            </>
          ) : null}
        </div>
      </div>
    </>
  );
}

function SectionTitle({ icon, title }: { icon: ReactNode; title: string }) {
  return (
    <div className="cell-head" style={{ marginBottom: 0 }}>
      <h2 className="cell-title">{icon}{title}</h2>
    </div>
  );
}
