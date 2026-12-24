import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Source, SourceInput, SourceKind, SyncResult, TestResult } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { DynamicFields, initialValues } from '../components/DynamicFields';
import { IconPlus, IconSync } from '../components/icons';
import {
  Async,
  Button,
  ButtonLink,
  Checkbox,
  Empty,
  Notice,
  PageHeader,
  Panel,
  RelativeTime,
  SelectField,
  Switch,
  TextField,
} from '../components/ui';
import { formatInterval, humanize, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { PathText, visible } from '../components/text';

/** The PUT endpoint replaces the whole source; empty secrets keep their stored value. */
function toInput(s: Source, change: Partial<SourceInput> = {}): SourceInput {
  return {
    name: s.name,
    kind: s.kind,
    values: { ...s.config },
    interval_sec: s.interval_sec,
    backfill: s.backfill,
    enabled: s.enabled,
    ...change,
  };
}

function SourceCard({
  source: s,
  kind,
  isAdmin,
  onChanged,
}: {
  source: Source;
  kind?: SourceKind;
  isAdmin: boolean;
  onChanged: () => Promise<void>;
}) {
  const { confirm, toast } = useFeedback();
  const [busy, setBusy] = useState<'sync' | 'toggle' | 'delete' | null>(null);
  const [result, setResult] = useState<SyncResult | null>(null);
  const location = s.config.path ?? s.config.repository ?? s.config.server ?? s.config.bucket ?? s.config.host;
  const error = result && !result.ok ? result.error : s.last_error;

  const run = async (what: NonNullable<typeof busy>, fn: () => Promise<void>) => {
    setBusy(what);
    try {
      await fn();
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(null);
  };

  const sync = () =>
    run('sync', async () => {
      setResult(null);
      setResult(await api.post<SyncResult>(`/sources/${s.id}/sync`));
    });

  const toggle = (enabled: boolean) => run('toggle', () => api.put(`/sources/${s.id}`, toInput(s, { enabled })));

  const remove = async () => {
    const ok = await confirm({
      title: 'Delete this source?',
      body: (
        <>
          <p>
            This removes Snaphound’s index and findings for <strong className="name">{visible(s.name)}</strong>, including its scan history.
          </p>
          <p>The backup repository itself is never touched.</p>
        </>
      ),
      action: 'Delete source',
      danger: true,
    });
    if (!ok) return;
    await run('delete', async () => {
      await api.del(`/sources/${s.id}`);
      toast('Source deleted');
    });
  };

  return (
    <article className="source-card">
      <div className="source-head">
        <div>
          <h2 className="name">{visible(s.name)}</h2>
          <p className="muted">
            {kind?.name ?? s.kind}
            {location && (
              <>
                {' '}
                at <PathText>{location}</PathText>
              </>
            )}
          </p>
        </div>
        {isAdmin ? (
          <Switch label={`Scheduled sync of ${s.name}`} checked={s.enabled} disabled={busy !== null} onChange={toggle} />
        ) : (
          <span className="tag">{s.enabled ? 'Enabled' : 'Disabled'}</span>
        )}
      </div>
      <p className="source-state">
        {s.last_sync_at ? (
          <>
            Last synced <RelativeTime value={s.last_sync_at} />
          </>
        ) : (
          'Not synced yet'
        )}
        {s.enabled ? `, ${formatInterval(s.interval_sec)}` : '. Disabled: not synced or scanned on schedule'}
      </p>
      {s.last_sync_at && !s.last_error && (
        <>
          {s.can_delete === 'yes' ? (
            <Notice tone="warning" title="This access could delete backups">
              Snaphound never does, but whoever takes over this server could. Use a token or a mount that can only read.
            </Notice>
          ) : (
            <p className="muted">
              {s.can_delete === 'no'
                ? 'This access cannot delete backups.'
                : 'Whether this access could delete backups cannot be told without trying. Check it in the storage.'}
            </p>
          )}
        </>
      )}
      {kind && !kind.available && (
        <Notice tone="warning">
          The program this source needs is {kind.note || 'not installed'}. It cannot be synced until it is available on the server.
        </Notice>
      )}
      {error ? (
        <Notice tone="error" title="The last sync failed">
          <span className="verbatim">{error}</span>
        </Notice>
      ) : (
        result?.ok && (
          <Notice tone="success">
            {result.new > 0 ? `${plural(result.new, 'new snapshot')} queued for scanning` : 'No new snapshots'}
            {result.gone > 0 && `, ${plural(result.gone, 'snapshot')} no longer in the repository`}
          </Notice>
        )
      )}
      {isAdmin && (
        <div className="button-row">
          <Button small busy={busy === 'sync'} disabled={busy !== null} onClick={sync}>
            {busy !== 'sync' && <IconSync size={14} />}
            {busy === 'sync' ? 'Syncing' : 'Sync now'}
          </Button>
          <ButtonLink small to={`/sources/${s.id}`}>
            Edit
          </ButtonLink>
          <Button small variant="danger" busy={busy === 'delete'} disabled={busy !== null} onClick={remove}>
            Delete
          </Button>
        </div>
      )}
    </article>
  );
}

export function Sources() {
  const isAdmin = useIsAdmin();
  const sources = useApi<Source[]>('/sources', { poll: 15_000 });
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const add = isAdmin && (
    <ButtonLink to="/sources/new" variant="primary">
      <IconPlus />
      Add source
    </ButtonLink>
  );
  return (
    <>
      <PageHeader
        title="Sources"
        description="Backup repositories Snaphound reads. They are only ever opened read-only."
        actions={sources.data && sources.data.length > 0 && add}
      />
      <Async state={sources}>
        {(list) =>
          list.length === 0 ? (
            <Empty title="No sources yet" action={add}>
              Connect a backup repository or a directory of snapshots to start scanning.
            </Empty>
          ) : (
            <div className="source-list">
              {list.map((s) => (
                <SourceCard
                  key={s.id}
                  source={s}
                  kind={kinds.data?.find((k) => k.id === s.kind)}
                  isAdmin={isAdmin}
                  onChanged={sources.reload}
                />
              ))}
            </div>
          )
        }
      </Async>
    </>
  );
}

const intervals = [900, 1800, 3600, 7200, 21600, 43200, 86400];

function SourceForm({ kind, source }: { kind: SourceKind; source?: Source }) {
  const navigate = useNavigate();
  const { toast } = useFeedback();
  const [name, setName] = useState(source?.name ?? '');
  const [values, setValues] = useState(() => initialValues(kind.fields, source?.config));
  const [interval, setInterval] = useState(source?.interval_sec ?? 3600);
  const [backfill, setBackfill] = useState(String(source?.backfill ?? 30));
  const [enabled, setEnabled] = useState(source?.enabled ?? true);
  const [test, setTest] = useState<TestResult | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState<'test' | 'save' | null>(null);
  const options = intervals.includes(interval) ? intervals : [...intervals, interval].sort((a, b) => a - b);

  const input = (): SourceInput => ({
    name: name.trim(),
    kind: kind.id,
    values,
    interval_sec: interval,
    backfill: Number(backfill),
    enabled,
  });

  const runTest = async () => {
    setBusy('test');
    setTest(null);
    setError('');
    try {
      setTest(await api.post<TestResult>('/sources/test', source ? { ...input(), id: source.id } : input()));
    } catch (err) {
      setTest({ ok: false, error: errorText(err) });
    }
    setBusy(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy('save');
    setError('');
    try {
      if (source) {
        await api.put(`/sources/${source.id}`, input());
        toast('Source saved');
      } else {
        await api.post('/sources', input());
        toast('Source added. Its first sync starts shortly.');
      }
      navigate('/sources');
    } catch (err) {
      setError(errorText(err));
      setBusy(null);
    }
  };

  return (
    <form className="form" onSubmit={submit}>
      {!kind.available && (
        <Notice tone="warning" title={`${kind.name} is not available on this server`}>
          {kind.note ? `${kind.note.charAt(0).toUpperCase()}${kind.note.slice(1)}. ` : ''}Install the program where Snaphound runs, or use
          the container image, which includes it.
        </Notice>
      )}
      <TextField
        label="Name"
        help="Shown wherever this source is mentioned."
        required
        maxLength={80}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <Panel title="Connection">
        <div className="form-fields">
          <DynamicFields
            fields={kind.fields}
            values={values}
            secretSet={source?.secret_set ?? []}
            onChange={(key, value) => {
              setValues((prev) => ({ ...prev, [key]: value }));
              setTest(null);
            }}
          />
          <div className="test-row">
            <Button busy={busy === 'test'} disabled={busy !== null || !kind.available} onClick={runTest}>
              Test connection
            </Button>
            <div aria-live="polite">
              {test?.ok && <Notice tone="success">The repository can be opened.</Notice>}
              {test && !test.ok && (
                <Notice tone="error" title="The connection test failed">
                  <span className="verbatim">{test.error}</span>
                </Notice>
              )}
            </div>
          </div>
        </div>
      </Panel>
      <Panel title="Schedule">
        <div className="form-fields">
          <div className="field-row">
            <SelectField label="Look for new snapshots" value={interval} onChange={(e) => setInterval(Number(e.target.value))}>
              {options.map((sec) => (
                <option key={sec} value={sec}>
                  {humanize(formatInterval(sec))}
                </option>
              ))}
            </SelectField>
            <TextField
              label="Backfill"
              type="number"
              min={1}
              max={10000}
              required
              help="How many existing snapshots per workload to scan on the first sync."
              value={backfill}
              onChange={(e) => setBackfill(e.target.value)}
            />
          </div>
          <Checkbox label="Enabled" help="Sync and scan this source on schedule." checked={enabled} onChange={setEnabled} />
        </div>
      </Panel>
      {error && (
        <Notice tone="error" title="The source was not saved">
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      <div className="button-row">
        <Button type="submit" variant="primary" busy={busy === 'save'} disabled={busy !== null || (!source && !kind.available)}>
          {source ? 'Save changes' : 'Add source'}
        </Button>
        <ButtonLink to="/sources" variant="ghost">
          Cancel
        </ButtonLink>
      </div>
    </form>
  );
}

export function SourceNew() {
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const [params, setParams] = useSearchParams();
  const selected = params.get('kind');
  return (
    <>
      <PageHeader breadcrumb={<Link to="/sources">Sources</Link>} title="Add source" />
      <Async state={kinds}>
        {(list) => {
          const kind = list.find((k) => k.id === selected);
          return (
            <div className="stack-lg">
              <fieldset className="fieldset kind-picker">
                <legend>What kind of backup is it?</legend>
                <div className="kind-options">
                  {list.map((k) => (
                    <label key={k.id} className="kind-option">
                      <input
                        type="radio"
                        name="kind"
                        value={k.id}
                        checked={k.id === selected}
                        onChange={() => setParams({ kind: k.id }, { replace: true })}
                      />
                      <span>
                        <strong>{k.name}</strong>
                        {!k.available && <span className="text-warning">{k.note || 'not available'}</span>}
                      </span>
                    </label>
                  ))}
                </div>
                {kind && <p className="prose muted">{kind.description}</p>}
              </fieldset>
              {kind && <SourceForm key={kind.id} kind={kind} />}
            </div>
          );
        }}
      </Async>
    </>
  );
}

export function SourceEdit() {
  const { id } = useParams();
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const sources = useApi<Source[]>('/sources');
  const source = sources.data?.find((s) => String(s.id) === id);
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/sources">Sources</Link>}
        title={source ? <span className="path-title">{visible(source.name)}</span> : 'Edit source'}
        documentTitle={source ? `Edit ${source.name}` : 'Edit source'}
      />
      <Async state={sources}>
        {() => (
          <Async state={kinds}>
            {(list) => {
              const kind = list.find((k) => k.id === source?.kind);
              if (!source || !kind) {
                return (
                  <Empty title="This source does not exist" action={<ButtonLink to="/sources">Back to sources</ButtonLink>}>
                    It may have been deleted.
                  </Empty>
                );
              }
              return <SourceForm kind={kind} source={source} />;
            }}
          </Async>
        )}
      </Async>
    </>
  );
}
