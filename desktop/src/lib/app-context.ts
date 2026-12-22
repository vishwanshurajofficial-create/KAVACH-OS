import { createContext, useContext } from 'react';
import type { OverviewPayload, StatePayload } from './api';

export type Route = 'overview' | 'sessions' | 'activity' | 'policies' | 'evidence' | 'diagnostics' | 'settings';

export const ROUTES: { id: Route; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'sessions', label: 'Agent Sessions' },
  { id: 'activity', label: 'Security Activity' },
  { id: 'policies', label: 'Policies' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'diagnostics', label: 'Diagnostics' },
  { id: 'settings', label: 'Settings' },
];

export function parseRoute(hash: string): Route {
  const value = hash.replace(/^#\/?/, '');
  return ROUTES.some((route) => route.id === value) ? (value as Route) : 'overview';
}

export interface AppContextValue {
  route: Route;
  navigate: (route: Route) => void;
  state: StatePayload | null;
  overview: OverviewPayload | null;
  loading: boolean;
  refreshToken: number;
  refresh: () => void;
  notify: (message: string) => void;
}

export const AppContext = createContext<AppContextValue | null>(null);

export function useApp(): AppContextValue {
  const value = useContext(AppContext);
  if (!value) throw new Error('useApp must be used inside AppContext');
  return value;
}
