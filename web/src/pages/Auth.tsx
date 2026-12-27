import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, api, errorText } from '../api/client';
import type { Session, SetupState } from '../api/types';
import { Hound } from '../components/Hound';
import { Land } from '../components/Scene';
import { Wordmark } from '../components/Shell';
import { Button, CodeBox, Notice, TextField } from '../components/ui';
import { useSessionStatus } from '../lib/session';
import { useApi } from '../lib/useApi';

export const MIN_PASSWORD = 10;

export function AuthPage({ title, intro, children }: { title: string; intro: string; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} – Snaphound`;
  }, [title]);
  return (
    <main className="auth">
      <div className="auth-box">
        <Wordmark />
        <h1>{title}</h1>
        <p className="muted">{intro}</p>
        {children}
      </div>
      <div className="horizon">
        <Land />
        <div className="hound-ground">
          <Hound className="hound-stage" mood="idle" place={0.25} collar="ok" />
        </div>
      </div>
    </main>
  );
}

export function Login() {
  const { signedIn } = useSessionStatus();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  // The account has a second factor: the password was right, the code is next.
  const [asked, setAsked] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const startOver = () => {
    setAsked(false);
    setPassword('');
    setCode('');
    setError('');
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      signedIn(await api.post<Session>('/login', { username: username.trim(), password, code: asked ? code : '' }));
    } catch (err) {
      const wantsCode = err instanceof ApiError && (err.data as { second_factor?: unknown } | undefined)?.second_factor === true;
      if (wantsCode) {
        if (asked) setError(errorText(err));
        setAsked(true);
        setCode('');
      } else {
        startOver();
        setError(errorText(err));
      }
      setBusy(false);
    }
  };

  if (asked) {
    return (
      <AuthPage title="Enter the code" intro={`Your authenticator app shows a code of six digits for ${username.trim()}.`}>
        <form className="stack" onSubmit={submit}>
          {error && <Notice tone="error">{error}</Notice>}
          <TextField
            label="Code"
            mono
            inputMode="numeric"
            autoComplete="one-time-code"
            autoFocus
            required
            maxLength={12}
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          <div className="button-row">
            <Button type="submit" variant="primary" busy={busy}>
              Sign in
            </Button>
            <Button onClick={startOver}>Start over</Button>
          </div>
        </form>
      </AuthPage>
    );
  }

  return (
    <AuthPage title="Sign in" intro="Notices when your backups go bad.">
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

const containerName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** The command that prints the setup code, as it runs from any directory on the server. */
function SetupCommand() {
  const where = useApi<SetupState>('/setup');
  const [name, setName] = useState('');
  const { in_container: contained, container: id } = where.data ?? {};
  const target = id || (containerName.test(name) ? name : '');
  return (
    <section className="setup-command" aria-labelledby="setup-command-title">
      <h2 id="setup-command-title">First, get the setup code</h2>
      {contained === false ? (
        <>
          <p>Run this on the server Snaphound is installed on:</p>
          <CodeBox text="sudo snaphound setup-code" copyLabel="Copy command" />
        </>
      ) : (
        <>
          {!id && (
            <TextField
              label="Name of the container"
              help={
                <>
                  <code>docker ps</code> on the Docker host lists it.
                </>
              }
              mono
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              value={name}
              onChange={(e) => setName(e.target.value.trim())}
            />
          )}
          {target && (
            <>
              <p>Run this on the Docker host, from any directory:</p>
              <CodeBox text={`docker exec ${target} snaphound setup-code`} copyLabel="Copy command" />
            </>
          )}
          <p className="help">
            Without a terminal on the host: open the shell of the container in Dockhand or Portainer and run{' '}
            <code>snaphound setup-code</code>.
          </p>
        </>
      )}
    </section>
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
        <SetupCommand />
        <TextField
          label="Setup code"
          help="A new code is made every time Snaphound starts."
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
