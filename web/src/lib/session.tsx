import { createContext, use, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ApiError, api, errorText, onSessionLost, setCsrfToken } from '../api/client';
import type { Session, SetupState } from '../api/types';

type Status =
  | { state: 'loading' }
  | { state: 'unreachable'; message: string }
  | { state: 'setup' }
  | { state: 'anonymous' }
  | { state: 'active'; session: Session };

interface SessionContext {
  status: Status;
  signedIn: (session: Session) => void;
  signOut: () => Promise<void>;
  refresh: () => Promise<void>;
}

const Context = createContext<SessionContext | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>({ state: 'loading' });

  const signedIn = useCallback((session: Session) => {
    setCsrfToken(session.csrf);
    setStatus({ state: 'active', session });
  }, []);

  const refresh = useCallback(async () => {
    try {
      signedIn(await api.get<Session>('/session'));
      return;
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) {
        setStatus({ state: 'unreachable', message: errorText(err) });
        return;
      }
    }
    try {
      const setup = await api.get<SetupState>('/setup');
      setStatus({ state: setup.needed ? 'setup' : 'anonymous' });
    } catch (err) {
      setStatus({ state: 'unreachable', message: errorText(err) });
    }
  }, [signedIn]);

  const signOut = useCallback(async () => {
    await api.post('/logout');
    setCsrfToken('');
    setStatus({ state: 'anonymous' });
  }, []);

  useEffect(() => {
    onSessionLost(() => {
      setCsrfToken('');
      setStatus((prev) => (prev.state === 'active' ? { state: 'anonymous' } : prev));
    });
    void refresh();
  }, [refresh]);

  const value = useMemo(() => ({ status, signedIn, signOut, refresh }), [status, signedIn, signOut, refresh]);
  return <Context value={value}>{children}</Context>;
}

export function useSessionStatus(): SessionContext {
  const ctx = use(Context);
  if (!ctx) throw new Error('SessionProvider is missing');
  return ctx;
}

/** The signed-in session. Only valid below the authenticated routes. */
export function useSession(): Session {
  const { status } = useSessionStatus();
  if (status.state !== 'active') throw new Error('no active session');
  return status.session;
}

export function useIsAdmin(): boolean {
  return useSession().user.role === 'admin';
}
