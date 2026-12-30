import { useState, type FormEvent, type ReactNode } from 'react';
import { api, errorText } from '../api/client';
import type { Folders, SourceKind } from '../api/types';
import { FolderChooser } from './FolderChooser';
import { MoreOptions, SaveProblem, type SourceDraft } from './SourceForm';
import { Button, ButtonLink, CodeBox, Notice, TextArea, TextField } from './ui';

const focus = (e: HTMLElement | null) => e?.focus();

type Step = 'server' | 'confirm' | 'login' | 'folder';

const showHostKeys = 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done';

/**
 * Connects a folder on another machine: which machine, whether it is the
 * right one, the login, then the folder. The login is asked for only after
 * the host key was confirmed, so it never reaches another machine.
 */
export function SFTPSetup({ kind, state, back, children }: { kind: SourceKind; state: SourceDraft; back: string; children: ReactNode }) {
  const { draft, setValue, save, busy } = state;
  const { values } = draft;
  const [step, setStep] = useState<Step>('server');
  const [seen, setSeen] = useState({ host_key: '', fingerprint: '' });
  const [withKey, setWithKey] = useState(false);
  const [list, setList] = useState<Folders>();
  const [error, setError] = useState('');
  const [waiting, setWaiting] = useState(false);
  const host = values.host ?? '';
  const folder = values.path ?? '';

  const ask = async (fn: () => Promise<void>) => {
    if (waiting) return;
    setWaiting(true);
    setError('');
    try {
      await fn();
    } catch (err) {
      setError(errorText(err));
    }
    setWaiting(false);
  };

  const lookUp = () =>
    ask(async () => {
      setSeen(await api.post<typeof seen>('/sources/sftp/hostkey', { host: host.trim(), port: (values.port ?? '').trim() }));
      setStep('confirm');
    });

  const open = (path: string) =>
    ask(async () => {
      const { port, host_key, username, password, ssh_key } = values;
      const login = { host: host.trim(), port: port?.trim(), host_key, username: username?.trim(), password, ssh_key };
      setList(await api.post<Folders>('/sources/sftp/folders', { ...login, path }));
      setStep('folder');
    });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (step === 'server') void lookUp();
    else if (step === 'login') void open('');
    else if (step === 'folder' && folder) void save();
  };

  // What was entered for one machine must not be sent to another.
  const setMachine = (key: 'host' | 'port', value: string) => {
    for (const k of ['host_key', 'username', 'password', 'ssh_key', 'path']) setValue(k, '');
    setValue(key, value);
  };
  const goTo = (next: Step) => {
    setValue('path', '');
    setError('');
    setStep(next);
  };

  return (
    <form className="form" onSubmit={submit}>
      {children}
      {step === 'server' ? (
        <>
          <TextField
            label="Address of the machine"
            required
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="nas.lan or 192.168.1.20"
            help="Snaphound reads over SSH (SFTP), which has to be switched on there."
            value={host}
            onChange={(e) => setMachine('host', e.target.value)}
          />
          <TextField
            label="SSH port"
            optional
            inputMode="numeric"
            autoComplete="off"
            placeholder="22"
            value={values.port ?? ''}
            onChange={(e) => setMachine('port', e.target.value)}
          />
        </>
      ) : (
        <div className="answer-row">
          <TextField label="Address of the machine" readOnly value={values.port ? `${host}, port ${values.port}` : host} />
          <Button onClick={() => goTo('server')}>Change</Button>
        </div>
      )}

      {step === 'confirm' && (
        <section className="confirm" aria-labelledby="confirm-title">
          <h2 id="confirm-title" tabIndex={-1} ref={focus}>
            Is this your machine?
          </h2>
          <p>It shows this fingerprint:</p>
          <code className="fingerprint">{seen.fingerprint}</code>
          <p>Run this in a shell on that machine. One of the lines has to hold the same fingerprint:</p>
          <CodeBox copyLabel="Copy command" text={showHostKeys} />
          <div className="button-row">
            <Button
              variant="primary"
              onClick={() => {
                setValue('host_key', seen.host_key);
                setStep('login');
              }}
            >
              It is the same
            </Button>
            <Button onClick={() => goTo('server')}>It is different</Button>
          </div>
        </section>
      )}

      {step === 'login' && (
        <>
          <TextField
            label="User"
            required
            autoFocus
            autoComplete="off"
            spellCheck={false}
            help="One that may only read the backups is enough and safest."
            value={values.username ?? ''}
            onChange={(e) => setValue('username', e.target.value)}
          />
          <fieldset className="fieldset">
            <legend>Sign in with</legend>
            <div className="segmented">
              {[false, true].map((key) => (
                <label key={String(key)}>
                  <input
                    type="radio"
                    name="login"
                    checked={withKey === key}
                    onChange={() => {
                      setValue(key ? 'password' : 'ssh_key', '');
                      setWithKey(key);
                      setError('');
                    }}
                  />
                  <span>{key ? 'SSH key' : 'Password'}</span>
                </label>
              ))}
            </div>
          </fieldset>
          {withKey ? (
            <TextArea
              label="SSH private key"
              required
              mono
              rows={6}
              autoComplete="off"
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              help="The whole file, without a passphrase. It is stored encrypted."
              value={values.ssh_key ?? ''}
              onChange={(e) => setValue('ssh_key', e.target.value)}
            />
          ) : (
            <TextField
              label="Password"
              required
              type="password"
              autoComplete="new-password"
              help="It is stored encrypted."
              value={values.password ?? ''}
              onChange={(e) => setValue('password', e.target.value)}
            />
          )}
        </>
      )}

      {step === 'folder' && (
        <>
          <div className="answer-row">
            <TextField label="User" readOnly value={values.username ?? ''} />
            <Button onClick={() => goTo('login')}>Change</Button>
          </div>
          {folder ? (
            <>
              <div className="answer-row">
                <TextField label="Folder" readOnly value={folder} />
                <Button onClick={() => setValue('path', '')}>Change</Button>
              </div>
              <MoreOptions kind={kind} state={state} />
              <SaveProblem state={state} />
            </>
          ) : (
            <FolderChooser
              kind={kind}
              pathKey="path"
              machine={host}
              list={list}
              error={error}
              onOpen={(path) => void open(path)}
              onChoose={(chosen) => {
                for (const [k, v] of Object.entries(chosen)) setValue(k, v);
              }}
            />
          )}
        </>
      )}

      {error && step !== 'folder' && (
        <Notice tone="error" title={step === 'login' ? 'The login did not work' : 'The machine did not answer'}>
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      <div className="button-row">
        {(step === 'server' || step === 'login') && (
          <Button type="submit" variant="primary" busy={waiting} disabled={waiting}>
            Continue
          </Button>
        )}
        {step === 'folder' && folder && (
          <Button type="submit" variant="primary" busy={busy} disabled={busy}>
            {busy ? 'Opening the backup' : 'Check and connect'}
          </Button>
        )}
        <ButtonLink to={back} variant="ghost">
          Back
        </ButtonLink>
      </div>
    </form>
  );
}
