import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from './lib/api';
import type { OverviewPayload } from './lib/api';
import { AppContext, parseRoute } from './lib/app-context';
import type { Route } from './lib/app-context';
import { SettingsProvider } from './lib/settings';
import { useQuery } from './lib/useQuery';
import { Shell } from './components/Shell';
import { Overview } from './screens/Overview';
import { Sessions } from './screens/Sessions';
import { ActivityScreen } from './screens/Activity';
import { Policies } from './screens/Policies';
import { Evidence } from './screens/Evidence';
import { Diagnostics } from './screens/Diagnostics';
import { Settings } from './screens/Settings';

function ScreenRouter({ route }: { route: Route }) {
  switch (route) {
    case 'overview':
      return <Overview />;
    case 'sessions':
      return <Sessions />;
    case 'activity':
      return <ActivityScreen />;
    case 'policies':
      return <Policies />;
    case 'evidence':
      return <Evidence />;
    case 'diagnostics':
      return <Diagnostics />;
    case 'settings':
      return <Settings />;
    default:
      return <Overview />;
  }
}

export default function App() {
  return (
    <SettingsProvider>
      <Console />
    </SettingsProvider>
  );
}

function Console() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  const [refreshToken, setRefreshToken] = useState(0);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    const onHash = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (!toast) return undefined;
    const handle = window.setTimeout(() => setToast(null), 2600);
    return () => window.clearTimeout(handle);
  }, [toast]);

  const navigate = useCallback((next: Route) => {
    window.location.hash = `#/${next}`;
    setRoute(next);
  }, []);

  const overview = useQuery<OverviewPayload>('overview', api.overview);
  const { refetch } = overview;

  const refresh = useCallback(() => {
    refetch();
    setRefreshToken((value) => value + 1);
  }, [refetch]);

  const notify = useCallback((message: string) => setToast(message), []);

  const value = useMemo(
    () => ({
      route,
      navigate,
      state: overview.data?.state ?? null,
      overview: overview.data,
      loading: overview.loading,
      refreshToken,
      refresh,
      notify,
    }),
    [route, navigate, overview.data, overview.loading, refreshToken, refresh, notify],
  );

  return (
    <AppContext.Provider value={value}>
      <div className="skip-link">
        <a href="#canvas">Skip to content</a>
      </div>
      <Shell>
        <div key={route} className="screen">
          <ScreenRouter route={route} />
        </div>
      </Shell>
      <div className="toast" role="status" aria-live="polite" hidden={!toast}>
        {toast}
      </div>
    </AppContext.Provider>
  );
}
