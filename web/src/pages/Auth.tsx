import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, api, errorText } from '../api/client';
import type { Session } from '../api/types';
import { Disc } from '../components/Disc';
import { Wordmark } from '../components/Shell';
import { Button, Notice, TextField } from '../components/ui';
import type { Look } from '../lib/rings';
import { useSessionStatus } from '../lib/session';

export const MIN_PASSWORD = 10;

const trunk = Array.from({ length: 18 }, (_, i): Look => (i === 17 ? 'best' : 'clean'));

function AuthPage({ title, intro, children }: { title: string; intro: string; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} – Snaphound`;
  }, [title]);
  return (
    <main className="auth">
      <Disc looks={trunk} churn={trunk.map((_, i) => ((i * 5) % 7) / 40)} seed={3} className="auth-trunk" />
      <div className="auth-box">
        <Wordmark />
        <h1>{title}</h1>
        <p className="muted">{intro}</p>
        {children}
      </div>
    </main>
  );
}

export function Login() {
  const { signedIn } = useSessionStatus();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      signedIn(await api.post<Session>('/login', { username: username.trim(), password }));
    } catch (err) {
      setError(errorText(err));
      setPassword('');
      setBusy(false);
    }
  };

  return (
    <AuthPage title="Sign in" intro="Know which backup is clean.">
      <form className="stack" onSubmit={submit}>
        {error && <Notice tone="error">{error}</Notice>}
        <TextField
          label="User name"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          autoFocus
          required
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
        <TextField
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Button type="submit" variant="primary" busy={busy}>
          Sign in
        </Button>
      </form>
    </AuthPage>
  );
}

export function Setup() {
  const { signedIn, refresh } = useSessionStatus();
  const [code, setCode] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (password !== repeat) {
      setError('The two passwords do not match.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      signedIn(await api.post<Session>('/setup', { code: code.trim(), username: username.trim(), password }));
    } catch (err) {
      // Someone else finished the setup first: continue at the sign-in page.
      if (err instanceof ApiError && err.status === 409) return void refresh();
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <AuthPage
      title="Create the administrator"
      intro="This account manages sources, rules and other users. You can add read-only users later."
    >
      <form className="stack" onSubmit={submit}>
        {error && <Notice tone="error">{error}</Notice>}
        <TextField
          label="Setup code"
          help={
            <>
              Shown by the command <code>snaphound setup-code</code> on the server. With Docker Compose:{' '}
              <code>docker compose exec snaphound snaphound setup-code</code>.
            </>
          }
          mono
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          autoFocus
          required
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
        <TextField
          label="User name"
          help="2 to 64 characters: letters, digits, dot, dash and underscore."
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          required
          minLength={2}
          maxLength={64}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
        <TextField
          label="Password"
          help={`At least ${MIN_PASSWORD} characters.`}
          type="password"
          autoComplete="new-password"
          required
          minLength={MIN_PASSWORD}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <TextField
          label="Repeat password"
          type="password"
          autoComplete="new-password"
          required
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
        />
        <Button type="submit" variant="primary" busy={busy}>
          Create administrator
        </Button>
      </form>
    </AuthPage>
  );
}
