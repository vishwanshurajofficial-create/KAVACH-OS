import { useCallback, useEffect, useRef, useState } from 'react';
import type { ApiError } from './api';

interface QueryState<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
}

export interface QueryResult<T> extends QueryState<T> {
  refetch: () => void;
}

/**
 * A single fetch per key, with a stable refetch. Fetchers are held in a ref so an
 * inline arrow function does not restart the request on every render.
 */
export function useQuery<T>(key: string, fetcher: () => Promise<T>): QueryResult<T> {
  const [state, setState] = useState<QueryState<T>>({ data: null, error: null, loading: true });
  const [nonce, setNonce] = useState(0);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    let alive = true;
    setState((previous) => ({ data: previous.data, error: null, loading: true }));
    fetcherRef
      .current()
      .then((data) => {
        if (alive) setState({ data, error: null, loading: false });
      })
      .catch((error: ApiError) => {
        if (alive) setState({ data: null, error, loading: false });
      });
    return () => {
      alive = false;
    };
  }, [key, nonce]);

  const refetch = useCallback(() => setNonce((value) => value + 1), []);

  return { ...state, refetch };
}

/** Debounce a value; used only for the activity search field. */
export function useDebounced<T>(value: T, delay = 250): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const handle = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(handle);
  }, [value, delay]);
  return debounced;
}
