import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { Activity, Overview as OverviewData, Workload } from '../api/types';
import { EngineNotice } from '../components/EngineStatus';
import { IconPlus } from '../components/icons';
import { Hound } from '../components/Hound';
import { Stage } from '../components/Stage';
import { Duties } from '../components/Protection';
import {
  Async,
  Button,
  ButtonLink,
  DateTime,
  Empty,
  Notice,
  PageHeader,
  PageTitle,
  Panel,
  RelativeTime,
  SeverityBadge,
  Skeleton,
  SnapshotBadge,
} from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { severities, verdictLabel } from '../lib/labels';
import { stripesOf, timezone, type Stripe } from '../lib/hound';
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
          <span className="name">{visible(a.workload_name)}</span> <DateTime value={a.taken_at} />
        </Link>
        <span className="muted verbatim">{summary}</span>
      </span>
      <span className="muted activity-when">
        <RelativeTime value={a.scanned_at} fallback="running" />
      </span>
    </li>
  );
}

const SHOWN = 12;
const urgency = (w: Workload) =>
  w.verdict === 'infected' ? 0 : w.verdict === 'suspicious' ? 1 : w.overdue || w.unscanned ? 2 : w.latest_id === null ? 4 : w.verdict === 'unknown' ? 3 : 5;

function Tile({ workload: w, stripes, active, onClick }: { workload: Workload; stripes: Stripe[]; active: boolean; onClick: () => void }) {
  const bad = w.verdict === 'infected' || w.verdict === 'suspicious';
  return (
    <button type="button" className="tile" aria-pressed={active} onClick={onClick}>
      <Hound looks={stripes.map((r) => r.look)} churn={stripes.map((r) => r.churn)} />
      <span className="tile-text">
        <strong>{visible(w.name)}</strong>
        <span className={bad ? 'tone-bad' : undefined}>{w.latest_id === null ? 'Not scanned yet' : verdictLabel[w.verdict]}</span>
        {w.overdue ? (
          <span className="tone-bad">backup overdue</span>
        ) : w.last_clean_at ? (
          <span>
            last clean <RelativeTime value={w.last_clean_at} />
          </span>
        ) : (
          <span>no clean backup known</span>
        )}
      </span>
    </button>
  );
}

function Machines({ overview: o }: { overview: OverviewData }) {
  const [chosen, setChosen] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  const list = [...o.workloads].sort((a, b) => urgency(a) - urgency(b));
  const current = list.find((w) => w.id === chosen) ?? list[0]!;
  const shown = all ? list : list.slice(0, SHOWN);
  return (
    <>
      <Stage workload={current} nights={o.nights[current.id] ?? []} heading="h1" named />
      <section className="machines" aria-labelledby="machines-title">
        <div className="machines-head">
          <h2 id="machines-title">{headline(o)}</h2>
          <p className="muted">
            {formatNumber(o.summary.scanned)} snapshots scanned, last <RelativeTime value={o.summary.last_scan_at} fallback="never" />
            {o.summary.scanning > 0 && `, ${formatNumber(o.summary.scanning)} running now`}
            {o.summary.pending > 0 && `, ${formatNumber(o.summary.pending)} waiting`}
            {o.summary.failed > 0 && `, ${formatNumber(o.summary.failed)} failed`}
          </p>
        </div>
        <div className="tiles">
          {shown.map((w) => (
            <Tile
              key={w.id}
              workload={w}
              stripes={stripesOf(w, o.nights[w.id] ?? [])}
              active={w.id === current.id}
              onClick={() => setChosen(w.id)}
            />
          ))}
        </div>
        {list.length > SHOWN && (
          <Button onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${plural(list.length, 'workload')}`}</Button>
        )}
      </section>
    </>
  );
}

export function Overview() {
  const overview = useApi<OverviewData>(`/overview?tz=${timezone()}`, { poll: 12_000 });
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
      {workloads.length === 0 ? <PageHeader title={headline(overview.data)} documentTitle="Overview" /> : <PageTitle>Overview</PageTitle>}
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
              {isAdmin && !overview.data!.engines.clamav_available && overview.data!.engines.yara_rules === 0 && (
                <>
                  {' '}
                  To look for known malware from the first scan on, <Link to="/rules">choose signatures</Link> before that.
                </>
              )}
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
              {workloads.length > 0 ? (
                <Machines overview={overview.data!} />
              ) : (
                <Empty title="No snapshots found so far">
                  The configured sources have not reported any snapshots. Sync a source to look again.
                </Empty>
              )}
              <Duties overview={overview.data!} />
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
                </Panel>
              </div>
            </div>
          )
        }
      </Async>
    </>
  );
}
