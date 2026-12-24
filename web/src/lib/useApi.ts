import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client';

export interface ApiState<T> {
  data: T | undefined;
  error: unknown;
  /** True until the current path has answered for the first time. */
  loading: boolean;
  reload: () => Promise<void>;
}

interface Options<T> {
  /** Poll interval in milliseconds, or a function of the latest data; 0 stops polling. */
  poll?: number | ((data: T | undefined) => number);
}

/**
 * Loads a GET resource and optionally keeps it fresh. Polling pauses while
 * the tab is hidden and resumes with an immediate refresh. While the path
 * changes, the previous data stays available so filters and paging do not
 * flash.
 */
export function useApi<T>(path: string | null, { poll = 0 }: Options<T> = {}): ApiState<T> {
  const [state, setState] = useState<{ path: string | null; data?: T; error?: unknown }>({ path: null });
  const pollRef = useRef(poll);
  pollRef.current = poll;
  const loadRef = useRef<() => Promise<void>>(async () => {});

  useEffect(() => {
    if (path === null) return;
    const abort = new AbortController();
    let timer: number | undefined;
    let latest: T | undefined;
    let generation = 0;

    const schedule = () => {
      window.clearTimeout(timer);
      const p = pollRef.current;
      const ms = typeof p === 'function' ? p(latest) : p;
      if (ms > 0 && !document.hidden && !abort.signal.aborted) timer = window.setTimeout(load, ms);
    };

    const load = async () => {
      window.clearTimeout(timer);
      const mine = ++generation;
      try {
        const data = await api.get<T>(path, abort.signal);
        if (abort.signal.aborted || mine !== generation) return;
        latest = data;
        setState({ path, data });
      } catch (error) {
        if (abort.signal.aborted || mine !== generation) return;
        // Keep showing what is already on screen when a refresh fails.
        setState((prev) => ({ path, data: prev.path === path ? prev.data : undefined, error }));
      }
      schedule();
    };

    const onVisibility = () => {
      if (document.hidden) window.clearTimeout(timer);
      else if (pollRef.current) void load();
    };

    loadRef.current = load;
    document.addEventListener('visibilitychange', onVisibility);
    void load();
    return () => {
      abort.abort();
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [path]);

  const reload = useCallback(() => loadRef.current(), []);
  return {
    data: state.data,
    error: state.path === path ? state.error : undefined,
    loading: path !== null && state.path !== path,
    reload,
  };
}
