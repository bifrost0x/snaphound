import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Source, SourceInput, SourceKind, SyncResult } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconPlus, IconSync } from '../components/icons';
import { Async, Button, ButtonLink, CodeBox, DateTime, Empty, Notice, PageHeader, RelativeTime, Switch } from '../components/ui';
import { formatBytes, formatInterval, plural } from '../lib/format';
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

/** curl repeats the request after a 503, which means that a scan is not finished. */
const gateCommand = (id: number) =>
  [
    'curl -sS --fail-with-body -X POST --retry 90 --retry-delay 60 --retry-connrefused \\',
    '  -H "Authorization: Bearer $(cat /root/snaphound.token)" \\',
    `  ${window.location.origin}/api/v1/sources/${id}/gate`,
  ].join('\n');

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
  const [copying, setCopying] = useState(false);
  const location =
    (s.config.storage === 'sftp' && s.config.host ? `${s.config.host}:${s.config.path ?? ''}` : s.config.path) ?? s.config.repository ?? s.config.server ?? s.config.bucket ?? s.config.host;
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
      {s.usage && (
        <div className="source-usage">
          <progress className={s.usage.low ? 'low' : undefined} max={s.usage.total} value={s.usage.used} aria-label={`Storage of ${s.name}`} />
          <p className={s.usage.low ? undefined : 'muted'}>
            {formatBytes(s.usage.used)} of {formatBytes(s.usage.total)} in use
            {s.usage.full_in_days !== null && `, full in about ${plural(s.usage.full_in_days, 'day')} at the pace of the last two weeks`}.
            {s.usage.low && ' A backup that finds no room fails or is cut short.'}
          </p>
        </div>
      )}
      {s.checks && (s.checks.failed ?? 0) > 0 && (
        <Notice tone="error" title={`The backup server found damaged data in ${plural(s.checks.failed ?? 0, 'backup')}`}>
          Its own check failed for them, so a restore may not work. They are listed as incomplete.
        </Notice>
      )}
      {s.checks && !s.checks.failed && (
        <p className="muted">
          {(s.checks.none ?? 0) === 0
            ? `The backup server checked all ${plural(s.checks.ok ?? 0, 'backup')} and found them intact.`
            : (s.checks.ok ?? 0) === 0
              ? 'The backup server has not checked any of these backups. Set up a verify job there to learn about damaged data.'
              : `The backup server checked ${s.checks.ok} of ${plural((s.checks.ok ?? 0) + (s.checks.none ?? 0), 'backup')} and found them intact.`}
        </p>
      )}
      {s.stale > 0 && (
        <Notice tone="warning" title={`${plural(s.stale, 'backup')} ${s.stale === 1 ? 'waits' : 'wait'} for the check of the backup server for more than two weeks`}>
          Look whether the verify job there still runs and covers them.
        </Notice>
      )}
      {s.tasks.length > 0 && (
        <Notice tone="warning" title={`${plural(s.tasks.length, 'task')} failed on the backup server in the last 7 days`}>
          <ul className="incident-files">
            {s.tasks.slice(0, 5).map((t) => (
              <li key={`${t.kind} ${t.target} ${t.at}`}>
                <DateTime value={t.at} /> <span className="name">{visible(`${t.kind} ${t.target}`)}</span>: {visible(t.status)}
              </li>
            ))}
          </ul>
          {s.tasks.length > 5 && <p className="muted">and {s.tasks.length - 5} more</p>}
        </Notice>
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
            {result.new > 0 ? `${plural(result.new, 'new backup')} queued for scanning` : 'No new backups'}
            {result.gone > 0 && `, ${plural(result.gone, 'backup')} no longer in the repository`}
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
          <Button small aria-expanded={copying} onClick={() => setCopying(!copying)}>
            Copy only clean backups
          </Button>
          <Button small variant="danger" busy={busy === 'delete'} disabled={busy !== null} onClick={remove}>
            Delete
          </Button>
        </div>
      )}
      {copying && (
        <div className="stack">
          <p className="help">
            If you copy these backups to another place, run this before the copy. It waits up to 90 minutes for the scan of the newest
            backups and succeeds only if all of them are clean, so the copy elsewhere stays usable.
          </p>
          <CodeBox text={gateCommand(s.id)} copyLabel="Copy command" />
          <p className="help">
            In a script, join your copy command to it with <code>&amp;&amp;</code>, or stop when it fails. The token needs the role Viewer; <Link to="/settings/tokens">create one</Link> and
            store it in a file that only the user of the script can read.
          </p>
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
      Connect a backup
    </ButtonLink>
  );
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/workloads">Machines</Link>}
        title="Connected backups"
        description="Where Snaphound reads from. It never writes there."
        actions={sources.data && sources.data.length > 0 && add}
      />
      <Async state={sources}>
        {(list) =>
          list.length === 0 ? (
            <Empty title="No backup connected yet" action={add}>
              Snaphound looks for backups on this server first, so this usually takes a click or two.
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
