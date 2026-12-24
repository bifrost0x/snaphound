import { Link } from 'react-router-dom';
import type { Activity, Overview as OverviewData, Workload } from '../api/types';
import { EngineList, EngineNotice } from '../components/EngineStatus';
import { IconPlus } from '../components/icons';
import { ProtectionPanel } from '../components/Protection';
import { TimelineStrip } from '../components/Timeline';
import {
  Async,
  ButtonLink,
  DateTime,
  Empty,
  Notice,
  PageHeader,
  Panel,
  RelativeTime,
  SeverityBadge,
  Skeleton,
  SnapshotBadge,
  WorkloadBadge,
} from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { severities } from '../lib/labels';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible } from '../components/text';

function headline(o: OverviewData): string {
  const { workloads, verdicts } = o.summary;
  const alarming = (verdicts.infected ?? 0) + (verdicts.suspicious ?? 0);
  const waiting = o.workloads.filter((w) => w.latest_id === null).length;
  const incomplete = (verdicts.unknown ?? 0) - waiting;
  if (o.summary.sources === 0) return 'No backups connected yet';
  if (workloads === 0) return 'No workloads found yet';
  if (waiting === workloads) return 'Waiting for the first scan results';
  if (incomplete === workloads)
    return workloads === 1 ? 'Your workload could not be read completely' : 'No workload could be read completely';
  const late = o.workloads.filter((w) => w.overdue).length;
  const rest = [
    incomplete > 0 && `, ${incomplete} incomplete`,
    waiting > 0 && `, ${waiting} not scanned yet`,
    late > 0 && `, ${late} without a new backup`,
  ]
    .filter(Boolean)
    .join('');
  if (alarming > 0) {
    return workloads === 1
      ? 'Your workload needs attention'
      : `${alarming} of ${workloads} workloads need${alarming === 1 ? 's' : ''} attention${rest}`;
  }
  if (rest) return `${workloads - incomplete - waiting} of ${workloads} workloads are clean${rest}`;
  return workloads === 1 ? 'Your workload is clean' : `All ${workloads} workloads are clean`;
}

export function LastClean({ workload: w }: { workload: Workload }) {
  if (!w.last_clean_id || !w.last_clean_at) {
    return <span className="muted">{w.latest_id === null ? 'Not known yet' : 'None among the scanned snapshots'}</span>;
  }
  return (
    <>
      <Link to={`/snapshots/${w.last_clean_id}`} className="strong-link">
        <RelativeTime value={w.last_clean_at} />
      </Link>
      <span className="muted">
        <DateTime value={w.last_clean_at} />
      </span>
    </>
  );
}

export function WorkloadCard({ workload: w }: { workload: Workload }) {
  return (
    <article className="workload-card">
      <div className="wc-name">
        <h3>
          <Link to={`/workloads/${w.id}`} className="path">
            {visible(w.name)}
          </Link>
        </h3>
        <WorkloadBadge workload={w} />
      </div>
      <div className="wc-clean">
        <span className="wc-label">Last clean snapshot</span>
        <LastClean workload={w} />
      </div>
      <div className="wc-strip">
        <span className="wc-label">{w.recent.length > 1 ? `Last ${w.recent.length} scans` : 'Scans'}</span>
        <TimelineStrip verdicts={w.recent} />
      </div>
      <div className="wc-counts">
        {w.open_findings > 0 ? (
          <Link to={`/findings?workload=${w.id}`}>{plural(w.open_findings, 'open finding')}</Link>
        ) : (
          <span className="muted">No open findings</span>
        )}
        {w.pending > 0 && <span className="muted">{plural(w.pending, 'scan')} pending</span>}
        {w.overdue && (
          <Link to={`/workloads/${w.id}`} className="text-warning">
            No backup since <RelativeTime value={w.newest_at} />
          </Link>
        )}
        {w.unscanned && (
          <Link to={`/snapshots/${w.unscanned.id}`} className="text-warning">
            Newest snapshot not scanned
          </Link>
        )}
      </div>
    </article>
  );
}

function ActivityItem({ item: a }: { item: Activity }) {
  const s = a.stats;
  const changed = (s.added ?? 0) + (s.modified ?? 0) + (s.renamed ?? 0) + (s.removed ?? 0);
  let summary = '';
  if (a.state === 'failed') summary = a.error || 'The scan failed';
  else if (a.state === 'scanning') summary = 'Scan in progress';
  else if (s.first) summary = `First index, ${plural(s.files ?? 0, 'file')}`;
  else summary = `${plural(changed, 'change')}${s.encrypted ? `, ${formatNumber(s.encrypted)} look encrypted` : ''}`;
  return (
    <li>
      <SnapshotBadge state={a.state} verdict={a.verdict} />
      <span className="activity-text">
        <Link to={`/snapshots/${a.snapshot_id}`}>
          <span className="path">{visible(a.workload_name)}</span> <DateTime value={a.taken_at} />
        </Link>
        <span className="muted verbatim">{summary}</span>
      </span>
      <span className="muted activity-when">
        <RelativeTime value={a.scanned_at} fallback="running" />
      </span>
    </li>
  );
}

export function Overview() {
  const overview = useApi<OverviewData>('/overview', { poll: 12_000 });
  const isAdmin = useIsAdmin();

  if (!overview.data) {
    return (
      <>
        <PageHeader title="Overview" />
        <Async state={overview} skeleton={<Skeleton rows={4} tall />}>
          {() => null}
        </Async>
      </>
    );
  }

  const { summary, workloads, activity, engines } = overview.data;
  const openFindings = severities.reduce((n, s) => n + (summary.open_findings[s] ?? 0), 0);

  return (
    <>
      <PageHeader
        title={headline(overview.data)}
        documentTitle="Overview"
        description={
          summary.sources > 0 && (
            <>
              {formatNumber(summary.scanned)} snapshots scanned, {formatNumber(summary.files_indexed)} files in the newest ones. Last scan{' '}
              <RelativeTime value={summary.last_scan_at} fallback="has not run yet" />.
            </>
          )
        }
      />
      {summary.sources > 0 && engines.problem && <EngineNotice engines={engines} />}
      <Async state={overview}>
        {() =>
          summary.sources === 0 ? (
            <Empty
              title="Connect a backup repository"
              action={
                isAdmin && (
                  <ButtonLink to="/sources/new" variant="primary">
                    <IconPlus />
                    Add your first source
                  </ButtonLink>
                )
              }
            >
              Snaphound opens restic, Borg, Kopia and Proxmox Backup Server repositories or plain snapshot directories read-only, scans each
              snapshot and shows which one was the last clean one.
              {!isAdmin && ' An administrator has to add the first source.'}
            </Empty>
          ) : (
            <div className="stack-lg">
              {summary.source_errors > 0 && (
                <Notice
                  tone="warning"
                  title={`${plural(summary.source_errors, 'source')} could not be synced`}
                  action={
                    <ButtonLink small to="/sources">
                      Show sources
                    </ButtonLink>
                  }
                >
                  New snapshots from there are not being checked.
                </Notice>
              )}
              <ProtectionPanel overview={overview.data!} />
              <section>
                <h2 className="section-title">Workloads</h2>
                {workloads.length > 0 ? (
                  <div className="workload-list">
                    {workloads.map((w) => (
                      <WorkloadCard key={w.id} workload={w} />
                    ))}
                  </div>
                ) : (
                  <Empty title="No snapshots found so far">
                    The configured sources have not reported any snapshots. Sync a source to look again.
                  </Empty>
                )}
              </section>
              <div className="overview-columns">
                <Panel title="Recent scans" flush>
                  {activity.length > 0 ? (
                    <ul className="activity">
                      {activity.map((a) => (
                        <ActivityItem key={a.snapshot_id} item={a} />
                      ))}
                    </ul>
                  ) : (
                    <p className="panel-body muted">Finished scans are listed here.</p>
                  )}
                </Panel>
                <div className="stack-lg">
                  <Panel title="Open findings">
                    {openFindings === 0 ? (
                      <p className="muted">Nothing to triage.</p>
                    ) : (
                      <ul className="count-list">
                        {severities
                          .filter((s) => summary.open_findings[s])
                          .map((s) => (
                            <li key={s}>
                              <Link to={`/findings?severity=${s}`}>
                                <SeverityBadge severity={s} />
                              </Link>
                              <span className="num">{formatNumber(summary.open_findings[s])}</span>
                            </li>
                          ))}
                      </ul>
                    )}
                    {summary.sensitive_files > 0 && (
                      <p className="help">
                        <Link to="/findings?view=sensitive">{plural(summary.sensitive_files, 'file')} with sensitive data</Link> in the
                        backups.
                      </p>
                    )}
                  </Panel>
                  <Panel title="Scan queue">
                    <ul className="count-list">
                      <li>
                        <span>Scanning now</span>
                        <span className="num">{formatNumber(summary.scanning)}</span>
                      </li>
                      <li>
                        <span>Waiting</span>
                        <span className="num">{formatNumber(summary.pending)}</span>
                      </li>
                      <li>
                        <span>Failed</span>
                        <span className={summary.failed ? 'num text-warning' : 'num'}>{formatNumber(summary.failed)}</span>
                      </li>
                    </ul>
                  </Panel>
                  <Panel title="Detection">
                    <EngineList engines={engines} />
                  </Panel>
                </div>
              </div>
            </div>
          )
        }
      </Async>
    </>
  );
}
