import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { Activity, Overview as OverviewData, RuleItem, Workload } from '../api/types';
import { EngineNotice } from '../components/EngineStatus';
import { IconCheck, IconPlus, IconUnknown, IconWarning } from '../components/icons';
import { Hound } from '../components/Hound';
import { Dots } from '../components/Trail';
import { Stage } from '../components/Stage';
import { Scene } from '../components/Scene';
import { guards } from '../lib/guards';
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
  Skeleton,
  SnapshotBadge,
} from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { verdictLabel } from '../lib/labels';
import { trailOf, timezone, type Step } from '../lib/hound';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible } from '../components/text';

function headline(o: OverviewData): string {
  const { workloads, verdicts } = o.summary;
  const alarming = (verdicts.infected ?? 0) + (verdicts.suspicious ?? 0);
  const waiting = o.workloads.filter((w) => w.latest_id === null).length;
  const incomplete = (verdicts.unknown ?? 0) - waiting;
  if (o.summary.sources === 0) return 'No backups connected yet';
  if (workloads === 0) return 'No machines found yet';
  if (waiting === workloads) return 'Waiting for the first scan results';
  if (incomplete === workloads)
    return workloads === 1 ? 'Your machine could not be read completely' : 'No machine could be read completely';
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
      ? 'Your machine needs attention'
      : `${alarming} of ${workloads} machines need${alarming === 1 ? 's' : ''} attention${rest}`;
  }
  if (rest) return `${workloads - incomplete - waiting} of ${workloads} machines are clean${rest}`;
  return workloads === 1 ? 'Your backups are clean' : `${workloads === 2 ? 'Both' : `All ${workloads}`} machines are clean`;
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
/** What needs a look comes first; what is not scanned yet has nothing to show. */
function urgency(w: Workload): number {
  if (w.latest_id === null) return 5;
  if (w.verdict === 'infected') return 0;
  if (w.verdict === 'suspicious') return 1;
  if (w.overdue || w.unscanned) return 2;
  return w.verdict === 'unknown' ? 3 : 4;
}

function Tile({ workload: w, steps, active, onClick }: { workload: Workload; steps: Step[]; active: boolean; onClick: () => void }) {
  const bad = w.verdict === 'infected' || w.verdict === 'suspicious';
  return (
    <button type="button" className={bad ? 'tile tile-bad' : 'tile'} aria-pressed={active} onClick={onClick}>
      <Hound pointing={bad} collar={bad ? 'bad' : w.verdict === 'clean' ? 'ok' : 'none'} />
      <span className="tile-text">
        <strong>{visible(w.name)}</strong>
        <span>{w.latest_id === null ? 'Not scanned yet' : verdictLabel[w.verdict]}</span>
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
      <Dots looks={steps.map((r) => r.look)} />
    </button>
  );
}

function Machines({ overview: o }: { overview: OverviewData }) {
  const [chosen, setChosen] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  const list = [...o.workloads].sort((a, b) => urgency(a) - urgency(b));
  const current = list.find((w) => w.id === chosen) ?? list[0]!;
  const calm = list.every((w) => w.verdict === 'clean' && w.latest_id !== null && !w.overdue && !w.unscanned);
  const shown = all ? list : list.slice(0, SHOWN);
  return (
    <>
      <Stage
        workload={current}
        nights={o.nights[current.id] ?? []}
        overall={chosen === null ? { title: headline(o), clean: calm } : undefined}
      />
      <section className="machines" aria-labelledby="machines-title">
        <div className="machines-head">
          <h2 id="machines-title">{urgency(list[0]!) < 2 || chosen !== null ? headline(o) : 'Your machines'}</h2>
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
              steps={trailOf(w, o.nights[w.id] ?? [])}
              active={w.id === current.id}
              onClick={() => setChosen(w.id)}
            />
          ))}
        </div>
        {list.length > SHOWN && (
          <Button onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${plural(list.length, 'machine')}`}</Button>
        )}
      </section>
    </>
  );
}

export function Overview() {
  const overview = useApi<OverviewData>(`/overview?tz=${timezone()}`, { poll: 12_000 });
  const rules = useApi<RuleItem[]>('/rules', { poll: 20_000 });
  const isAdmin = useIsAdmin();

  if (!overview.data) {
    return (
      <>
        <PageHeader title="Home" />
        <Async state={overview} skeleton={<Skeleton rows={4} tall />}>
          {() => null}
        </Async>
      </>
    );
  }

  const { summary, workloads, activity, engines } = overview.data;
  const watch = guards(overview.data, rules.data ?? []);
  const on = watch.filter((g) => g.state === 'on').length;

  return (
    <>
      {summary.sources > 0 && workloads.length === 0 ? (
        <PageHeader title={headline(overview.data)} documentTitle="Home" />
      ) : (
        <PageTitle>Home</PageTitle>
      )}
      {summary.sources > 0 && engines.problem && <EngineNotice engines={engines} />}
      <Async state={overview}>
        {() =>
          summary.sources === 0 ? (
            <section className="stage">
              <Scene tone="none">
                <div className="stage-head">
                  <div className="stage-text">
                    <h1 className="stage-title">Show me your backups</h1>
                    <p className="stage-lead">
                      Snaphound reads each one, without changing it, and tells you which was the last clean one.
                      {!isAdmin && ' An administrator has to connect them first.'}
                    </p>
                  </div>
                  {isAdmin && (
                    <div className="button-row">
                      <ButtonLink to="/sources/new" variant="primary">
                        <IconPlus />
                        Connect a backup
                      </ButtonLink>
                    </div>
                  )}
                </div>
                <div className="hound-ground">
                  <Hound className="hound-stage" />
                </div>
              </Scene>
            </section>
          ) : (
            <div className="stack-lg">
              {summary.source_errors > 0 && (
                <Notice
                  tone="warning"
                  title={`${plural(summary.source_errors, 'connected backup')} did not answer`}
                  action={
                    <ButtonLink small to="/sources">
                      Show
                    </ButtonLink>
                  }
                >
                  New backups from there are not being checked.
                </Notice>
              )}
              {workloads.length > 0 ? (
                <Machines overview={overview.data!} />
              ) : (
                <Empty title="No backups found so far">
                  Nothing has been found in the <Link to="/sources">connected backups</Link> yet. Snaphound keeps looking.
                </Empty>
              )}
              <div className="overview-columns">
                <Panel title="Recent scans" flush>
                  {activity.length > 0 ? (
                    <ul className="activity">
                      {activity.slice(0, 6).map((a) => (
                        <ActivityItem key={a.snapshot_id} item={a} />
                      ))}
                    </ul>
                  ) : (
                    <p className="panel-body muted">Finished scans are listed here.</p>
                  )}
                </Panel>
                <Panel title={`${on} of ${watch.length} guards are on`}>
                  <ul className="guard-list">
                    {watch.map((g) => (
                      <li key={g.name}>
                        {g.state === 'on' ? (
                          <IconCheck size={18} />
                        ) : g.state === 'warn' ? (
                          <IconWarning size={18} />
                        ) : (
                          <IconUnknown size={18} />
                        )}
                        {g.name}
                        <span className="muted">{g.text}</span>
                      </li>
                    ))}
                  </ul>
                  <ButtonLink to="/protection">
                    {isAdmin && watch.some((g) => g.state === 'off') ? 'Turn on the rest' : 'Show protection'}
                  </ButtonLink>
                </Panel>
              </div>
            </div>
          )
        }
      </Async>
    </>
  );
}
