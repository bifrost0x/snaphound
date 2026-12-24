import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Snapshot, Workload, WorkloadDetail } from '../api/types';
import { ChurnChart } from '../components/ChurnChart';
import { Dialog, useFeedback } from '../components/Dialog';
import { DrillPanel, IncidentPanel, SchedulePanel } from '../components/Protection';
import { RestoreCommand } from '../components/RestoreCommand';
import { TimelineStrip } from '../components/Timeline';
import {
  Async,
  Button,
  ButtonLink,
  DateTime,
  Notice,
  Empty,
  PageHeader,
  Pagination,
  Panel,
  RelativeTime,
  Skeleton,
  SnapshotBadge,
  ImageScopeNote,
  WorkloadBadge,
} from '../components/ui';
import { formatDuration, formatNumber, formatShare, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { LastClean } from './Overview';
import { visible } from '../components/text';

export function Workloads() {
  const workloads = useApi<Workload[]>('/workloads', { poll: 15_000 });
  const isAdmin = useIsAdmin();
  const [filter, setFilter] = useState('');
  const needle = filter.trim().toLowerCase();

  return (
    <>
      <PageHeader
        title="Workloads"
        description="Everything that has snapshots in a connected backup repository: hosts, archives, virtual machines, directories."
      />
      <Async state={workloads}>
        {(list) => {
          if (list.length === 0) {
            return (
              <Empty
                title="No workloads yet"
                action={
                  isAdmin && (
                    <ButtonLink to="/sources" variant="primary">
                      Go to sources
                    </ButtonLink>
                  )
                }
              >
                Workloads appear after the first sync of a source.
              </Empty>
            );
          }
          const shown = list.filter((w) => `${w.name}\n${w.source_name}`.toLowerCase().includes(needle));
          return (
            <div className="stack">
              {list.length > 8 && (
                <input
                  className="input filter-input"
                  type="search"
                  aria-label="Filter workloads"
                  placeholder="Filter by name or source"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              )}
              <div className="table-wrap">
                <table className="table stackable">
                  <thead>
                    <tr>
                      <th>Workload</th>
                      <th>Verdict</th>
                      <th>Last clean snapshot</th>
                      <th>Recent scans</th>
                      <th className="right">Open findings</th>
                      <th className="right">Snapshots</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((w) => (
                      <tr key={w.id}>
                        <td data-label="Workload">
                          <Link to={`/workloads/${w.id}`} className="path strong-link">
                            {visible(w.name)}
                          </Link>
                          {w.source_name !== w.name && <span className="sub path">{visible(w.source_name)}</span>}
                        </td>
                        <td data-label="Verdict">
                          <WorkloadBadge workload={w} />
                        </td>
                        <td data-label="Last clean">
                          <span className="two-line">
                            <LastClean workload={w} />
                          </span>
                        </td>
                        <td data-label="Recent scans">
                          <TimelineStrip verdicts={w.recent} />
                        </td>
                        <td data-label="Open findings" className="right num">
                          {w.open_findings > 0 ? <Link to={`/findings?workload=${w.id}`}>{formatNumber(w.open_findings)}</Link> : '0'}
                        </td>
                        <td data-label="Snapshots" className="right num">
                          {formatNumber(w.snapshots)}
                          {w.pending > 0 && <span className="sub">{formatNumber(w.pending)} pending</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {shown.length === 0 && <p className="muted">No workload matches “{filter}”.</p>}
            </div>
          );
        }}
      </Async>
    </>
  );
}

const PAGE = 100;

function CleanCallout({ workload: w, onRestore }: { workload: Workload; onRestore: () => void }) {
  if (!w.last_clean_id || !w.last_clean_at) {
    const waiting = w.latest_id === null;
    return (
      <section className="callout">
        <div>
          <h2>Last clean snapshot</h2>
          <p className="callout-value">{waiting ? 'Not known yet' : 'None found'}</p>
          <p className="muted">
            {waiting
              ? 'No snapshot has been scanned so far.'
              : 'Every scanned snapshot has an open finding or could not be read completely. Older snapshots outside the backfill window have not been checked.'}
          </p>
        </div>
      </section>
    );
  }
  const newest = w.last_clean_id === w.latest_id;
  return (
    <section className="callout">
      <div>
        <h2>Last clean snapshot</h2>
        <p className="callout-value">
          <Link to={`/snapshots/${w.last_clean_id}`}>
            <DateTime value={w.last_clean_at} />
          </Link>
        </p>
        <p className="muted">
          <RelativeTime value={w.last_clean_at} />
          {newest ? ', the newest scanned snapshot' : '. Newer scanned snapshots have open findings or could not be read completely.'}
        </p>
      </div>
      <Button variant="primary" onClick={onRestore}>
        Show restore command
      </Button>
    </section>
  );
}

function SnapshotRow({
  snapshot: sn,
  isAdmin,
  onRetry,
}: {
  snapshot: Snapshot;
  isAdmin: boolean;
  onRetry: (sn: Snapshot) => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const s = sn.stats;
  const scanned = sn.state === 'scanned';
  const changed = (s.added ?? 0) + (s.modified ?? 0) + (s.renamed ?? 0) + (s.removed ?? 0);

  const retry = async () => {
    setBusy(true);
    await onRetry(sn);
    setBusy(false);
  };

  return (
    <tr>
      <td data-label="Taken">
        <Link to={`/snapshots/${sn.id}`} className="strong-link">
          <DateTime value={sn.taken_at} />
        </Link>
        {sn.label && <span className="sub path">{visible(sn.label)}</span>}
        {sn.gone && <span className="sub">no longer in the repository</span>}
      </td>
      <td data-label="Verdict">
        <SnapshotBadge state={sn.state} verdict={sn.verdict} />
      </td>
      {scanned ? (
        <>
          <td data-label="Score" className="right num">
            {sn.score}
          </td>
          <td data-label="Files" className="right num">
            {formatNumber(s.files)}
          </td>
          <td data-label="Changed" className="right num">
            {s.first ? (
              <span className="muted">first index</span>
            ) : (
              <>
                {formatNumber(changed)} <span className="muted">({formatShare(s.churn)} churn)</span>
              </>
            )}
          </td>
          <td data-label="Look encrypted" className="right num">
            {s.encrypted ? <strong>{formatNumber(s.encrypted)}</strong> : '0'}
          </td>
          <td data-label="Scan time" className="right num">
            {formatDuration(s.duration_ms)}
          </td>
        </>
      ) : (
        <td colSpan={5} className="row-note">
          <span className="verbatim muted">
            {sn.error ||
              (sn.state === 'pending' ? 'Waiting in the scan queue' : sn.state === 'scanning' ? 'Scan in progress' : 'No details recorded')}
          </span>
          {isAdmin && sn.state === 'failed' && !sn.gone && (
            <Button small busy={busy} onClick={retry}>
              Retry
            </Button>
          )}
        </td>
      )}
    </tr>
  );
}

export function WorkloadPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [offset, setOffset] = useState(0);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const workload = useApi<WorkloadDetail>(`/workloads/${id}`, { poll: 12_000 });
  const base = `/workloads/${id}/snapshots?limit=${PAGE}`;
  const snapshots = useApi<Snapshot[]>(offset ? `${base}&offset=${offset}` : base, { poll: 12_000 });

  const retry = async (sn: Snapshot) => {
    try {
      await api.post(`/snapshots/${sn.id}/retry`);
      toast('Snapshot queued for scanning');
      await Promise.all([snapshots.reload(), workload.reload()]);
    } catch (err) {
      toast(errorText(err), 'error');
    }
  };

  const w = workload.data;
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/workloads">Workloads</Link>}
        title={w ? <span className="path-title">{visible(w.name)}</span> : 'Workload'}
        documentTitle={w?.name ?? 'Workload'}
        badge={w && <WorkloadBadge workload={w} large />}
        description={
          w && (
            <>
              {w.kind === 'image' ? 'Disk image' : 'Files'} from source <span className="path">{visible(w.source_name)}</span>,{' '}
              {plural(w.snapshots, 'snapshot')}
              {w.pending > 0 && `, ${formatNumber(w.pending)} waiting for a scan`}
            </>
          )
        }
        actions={
          w &&
          w.open_findings > 0 && (
            <Button onClick={() => navigate(`/findings?workload=${w.id}`)}>{plural(w.open_findings, 'open finding')}</Button>
          )
        }
      />
      <div className="stack-lg">
        <Async state={workload} skeleton={<Skeleton rows={1} tall />}>
          {(wl) => (
            <div className="stack">
              {wl.unscanned && (
                <Notice tone="warning" title="The newest snapshot has no verdict">
                  <p>
                    <Link to={`/snapshots/${wl.unscanned.id}`}>
                      <DateTime value={wl.unscanned.taken_at} />
                    </Link>
                    : {visible(wl.unscanned.error)}. The verdict shown here is that of an older one.
                  </p>
                </Notice>
              )}
              <IncidentPanel workload={wl} onRestore={() => setRestoreOpen(true)} />
              {!wl.incident && <CleanCallout workload={wl} onRestore={() => setRestoreOpen(true)} />}
              {wl.kind === 'image' && <ImageScopeNote />}
              <div className="panel-pair">
                <DrillPanel workload={wl} onChanged={workload.reload} />
                <SchedulePanel workload={wl} onChanged={workload.reload} />
              </div>
            </div>
          )}
        </Async>
        {workload.data && (
          <Async state={snapshots}>
            {(list) => (
              <div className="stack-lg">
                <Panel title="Churn per snapshot">
                  <p className="help chart-help">
                    Share of the previous snapshot’s {w?.kind === 'image' ? 'blocks' : 'files'} that were modified, renamed or removed. New
                    ones do not count.
                  </p>
                  <ChurnChart snapshots={list} />
                </Panel>
                <section>
                  <h2 className="section-title">Snapshots</h2>
                  {list.length === 0 ? (
                    <p className="muted">No snapshots recorded.</p>
                  ) : (
                    <div className="table-wrap">
                      <table className="table stackable">
                        <thead>
                          <tr>
                            <th>Taken</th>
                            <th>Verdict</th>
                            <th className="right">Score</th>
                            <th className="right">{w?.kind === 'image' ? 'Blocks' : 'Files'}</th>
                            <th className="right">Changed</th>
                            <th className="right">Look encrypted</th>
                            <th className="right">Scan time</th>
                          </tr>
                        </thead>
                        <tbody>
                          {list.map((sn) => (
                            <SnapshotRow key={sn.id} snapshot={sn} isAdmin={isAdmin} onRetry={retry} />
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <Pagination offset={offset} limit={PAGE} count={list.length} total={w?.snapshots} onChange={setOffset} />
                </section>
              </div>
            )}
          </Async>
        )}
      </div>
      {restoreOpen && w?.last_clean_id && w.last_clean_at && (
        <Dialog title="Restore the last clean snapshot" onClose={() => setRestoreOpen(false)}>
          <RestoreCommand snapshotId={w.last_clean_id} />
        </Dialog>
      )}
    </>
  );
}
