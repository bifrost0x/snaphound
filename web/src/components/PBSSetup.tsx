import { useState, type FormEvent } from 'react';
import { api, errorText } from '../api/client';
import type { SourceKind } from '../api/types';
import { storeName, tokenCommands, tokenId } from '../lib/pbs';
import { MoreOptions, SaveProblem, useSourceDraft } from './SourceForm';
import { Button, CodeBox, Notice, SelectField, TextField } from './ui';

const focus = (e: HTMLElement | null) => e?.focus();

type Step = 'server' | 'confirm' | 'token' | 'store';

/**
 * The commands for the shell of the backup server. They are shown only for a
 * datastore name that is valid, so what gets copied runs as it is.
 */
function Commands({ store, onStore, existing }: { store: string; onStore: (name: string) => void; existing?: string }) {
  const text = tokenCommands(store, existing);
  return (
    <div className="stack commands">
      <TextField
        label="Name of the datastore"
        help={
          <>
            It is listed on the left in the web interface of the backup server, and by{' '}
            <code>proxmox-backup-manager datastore list</code>.
          </>
        }
        autoComplete="off"
        spellCheck={false}
        maxLength={32}
        value={store}
        onChange={(e) => onStore(e.target.value.trim())}
      />
      {text ? (
        <>
          <CodeBox copyLabel="Copy commands" text={text} />
          <p className="help">
            Paste them into the shell of the backup server as root.{' '}
            {existing
              ? 'They give the token and its user read access to this datastore and to the list of tasks, and change nothing else.'
              : 'They check the name, create the user and a token that can only read this datastore and the list of tasks, and print the token ID and its secret. Running them again is safe.'}
          </p>
        </>
      ) : (
        <p className="help">
          {store && !storeName.test(store)
            ? 'A datastore name has 3 to 32 letters, digits, dots, dashes or underscores.'
            : 'Enter the name to get the commands.'}
        </p>
      )}
    </div>
  );
}

/**
 * Connects a Proxmox Backup Server in three questions. The token is entered
 * only after the certificate was confirmed, so it never reaches another server.
 */
export function PBSSetup({ kind, preset }: { kind: SourceKind; preset?: Record<string, string> }) {
  const state = useSourceDraft(kind, undefined, preset);
  const { draft, setValue, save, busy } = state;
  const { values } = draft;
  const [step, setStep] = useState<Step>('server');
  const [fingerprint, setFingerprint] = useState('');
  const [stores, setStores] = useState<string[]>([]);
  const [error, setError] = useState('');
  const [waiting, setWaiting] = useState(false);
  const wanted = preset?.datastore;
  const [store, setStore] = useState(wanted && storeName.test(wanted) ? wanted : '');
  // The server took the token, but shares no datastore with it.
  const [noRights, setNoRights] = useState(false);

  const ask = async (fn: () => Promise<void>) => {
    setWaiting(true);
    setError('');
    setNoRights(false);
    try {
      await fn();
    } catch (err) {
      setError(errorText(err));
    }
    setWaiting(false);
  };

  const lookUp = () =>
    ask(async () => {
      const server = (values.server ?? '')
        .trim()
        .replace(/^https?:\/\//i, '')
        .replace(/\/.*$/, '');
      setValue('server', server);
      const cert = await api.post<{ fingerprint: string; trusted: boolean }>('/sources/pbs/certificate', { server });
      setFingerprint(cert.fingerprint);
      setValue('fingerprint', '');
      setStep(cert.trusted ? 'token' : 'confirm');
    });

  const list = () =>
    ask(async () => {
      const { server, token_id, token_secret } = values;
      const { datastores } = await api.post<{ datastores: string[] }>('/sources/pbs/datastores', {
        server,
        token_id,
        token_secret,
        fingerprint: values.fingerprint,
      });
      if (datastores.length === 0) return setNoRights(true);
      setStores(datastores);
      setValue('datastore', wanted && datastores.includes(wanted) ? wanted : (datastores[0] ?? ''));
      setStep('store');
    });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (step === 'server') void lookUp();
    else if (step === 'token') void list();
    else if (step === 'store') void save();
  };

  return (
    <form className="form" onSubmit={submit}>
      <div className="answer-row">
        <TextField
          label="Address of the backup server"
          required
          autoFocus
          autoComplete="off"
          spellCheck={false}
          placeholder="pbs.lan or 192.168.1.20"
          readOnly={step !== 'server'}
          value={values.server ?? ''}
          onChange={(e) => {
            // What was entered for one server must not be sent to another.
            for (const key of ['token_id', 'token_secret', 'fingerprint', 'datastore']) setValue(key, '');
            setValue('server', e.target.value);
          }}
        />
        {step !== 'server' && (
          <Button
            onClick={() => {
              setStep('server');
              setError('');
              setNoRights(false);
            }}
          >
            Change
          </Button>
        )}
      </div>

      {step === 'confirm' && (
        <section className="confirm" aria-labelledby="confirm-title">
          <h2 id="confirm-title" tabIndex={-1} ref={focus}>
            Is this your server?
          </h2>
          <p>
            Open the web interface of the backup server and click <strong>Dashboard → Show Fingerprint</strong>. It has to be the same as
            this:
          </p>
          <code className="fingerprint">{fingerprint}</code>
          <div className="button-row">
            <Button
              variant="primary"
              onClick={() => {
                setValue('fingerprint', fingerprint);
                setStep('token');
              }}
            >
              It is the same
            </Button>
            <Button onClick={() => setStep('server')}>It is different</Button>
          </div>
        </section>
      )}

      {(step === 'token' || step === 'store') && (
        <>
          {step === 'token' && !noRights && (
            <details className="more" open>
              <summary>
                No read-only token yet? <span>create one on the backup server</span>
              </summary>
              <Commands store={store} onStore={setStore} />
            </details>
          )}
          <TextField
            label="Token ID"
            required
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="snaphound@pbs!read"
            readOnly={step === 'store'}
            value={values.token_id ?? ''}
            onChange={(e) => setValue('token_id', e.target.value.trim())}
          />
          <TextField
            label="Token secret"
            required
            type="password"
            autoComplete="new-password"
            readOnly={step === 'store'}
            value={values.token_secret ?? ''}
            onChange={(e) => setValue('token_secret', e.target.value.trim())}
          />
        </>
      )}

      {step === 'store' && (
        <>
          <SelectField
            label="Datastore"
            required
            autoFocus
            value={values.datastore}
            onChange={(e) => setValue('datastore', e.target.value)}
          >
            {stores.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </SelectField>
          <MoreOptions kind={kind} state={state} />
          <SaveProblem state={state} />
        </>
      )}

      {noRights && (
        <Notice tone="warning" title="The token works, but may not read a datastore">
          <div className="stack">
            <p>The backup server accepted the token and shares no datastore with it. Give it read access, then continue.</p>
            {tokenId.test(values.token_id ?? '') ? (
              <Commands store={store} onStore={setStore} existing={values.token_id} />
            ) : (
              <p>
                In the web interface of the backup server: <strong>Configuration → Access Control → Permissions</strong>, path{' '}
                <code>/datastore/NAME</code>, role <code>DatastoreReader</code>, once for the token and once for its user.
              </p>
            )}
          </div>
        </Notice>
      )}
      {error && (
        <Notice tone="error" title={step === 'server' || !/token/i.test(error) ? 'The server did not answer' : 'The token was not accepted'}>
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      {step !== 'confirm' && (
        <div className="button-row">
          <Button type="submit" variant="primary" busy={waiting || busy} disabled={waiting || busy}>
            {step === 'store' ? 'Connect' : 'Continue'}
          </Button>
          {step === 'store' && (
            <Button variant="ghost" onClick={() => setStep('token')}>
              Use another token
            </Button>
          )}
        </div>
      )}
    </form>
  );
}
