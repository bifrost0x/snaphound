import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Source, SourceInput, SourceKind, SyncResult } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconPlus, IconSync } from '../components/icons';
import { Async, Button, ButtonLink, Empty, Notice, PageHeader, RelativeTime, Switch } from '../components/ui';
import { formatInterval, plural } from '../lib/format';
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
      Connect a backup
    </ButtonLink>
  );
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/workloads">Machines</Link>}
        title="Connected backups"
        hound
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
