import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Activity, Overview as OverviewData, RuleItem, Workload } from '../api/types';
import { EngineNotice } from '../components/EngineStatus';
import { FirstSteps } from '../components/FirstSteps';
import { Working } from '../components/Working';
import { IconCheck, IconUnknown, IconWarning } from '../components/icons';
import { Hound, useMood } from '../components/Hound';
import { Dots } from '../components/Trail';
import { Scene } from '../components/Scene';
import { guards } from '../lib/guards';
import {
  Async,
  Button,
  ButtonLink,
  DateTime,
  Notice,
  PageHeader,
  PageTitle,
  Panel,
  RelativeTime,
  Skeleton,
  SnapshotBadge,
} from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { headline } from '../lib/headline';
import { verdictLabel } from '../lib/labels';
import { looksOf, timezone } from '../lib/hound';
import { alarms, isBad, machinesOf, type Machine } from '../lib/machines';
import { doingNow } from '../lib/work';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible, visibleText } from '../components/text';

export function LastClean({ workload: w }: { workload: Workload }) {
  if (!w.last_clean_id || !w.last_clean_at) {
    return <span className="muted">{w.latest_id === null ? 'Not known yet' : 'None among the scanned backups'}</span>;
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
  else if (s.first) summary = `First backup read, ${plural(s.files ?? 0, 'file')}`;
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
function urgency(w: Machine): number {
  if (w.latest_id === null) return 6;
  if (alarms(w)) return w.verdict === 'infected' ? 0 : 1;
  if (isBad(w)) return 2;
  if (w.overdue || w.unscanned) return 3;
  return w.verdict === 'unknown' ? 4 : 5;
}

function Tile({ machine: w, reading }: { machine: Machine; reading: boolean }) {
  return (
    <Link to={`/workloads/${w.id}`} className={alarms(w) ? 'tile tile-bad' : 'tile'}>
      <strong>{visible(w.name)}</strong>
      <span className="tile-state">
        {w.latest_id === null
          ? reading
            ? 'Being read now'
            : 'Waiting to be read'
          : `${verdictLabel[w.verdict]}${isBad(w) && !alarms(w) ? ', seen' : ''}`}
      </span>
      <span className="tile-clean">
        {w.overdue ? (
          <span className="tone-bad">backup overdue</span>
        ) : w.last_clean_at ? (
          <>
            last clean <RelativeTime value={w.last_clean_at} />
          </>
        ) : (
          'no clean backup known'
        )}
      </span>
      <Dots looks={looksOf(w.recent.slice(-8))} />
    </Link>
  );
}

/** All machines in one picture; each of them has a page of its own. The scene reaches up to the header, so notices go below it. */
function Machines({ overview: o, children }: { overview: OverviewData; children: ReactNode }) {
  const [all, setAll] = useState(false);
  const list = machinesOf(o.workloads).sort((a, b) => urgency(a) - urgency(b));
  const loud = list.filter(alarms);
  const seen = list.filter((w) => isBad(w) && !alarms(w));
  const calm =
    o.guide.missing.length === 0 &&
    list.every((w) => w.verdict === 'clean' && w.latest_id !== null && !w.overdue && !w.unscanned);
  const working = o.working.length > 0 || o.summary.scanning > 0;
  const tone = loud.length > 0 ? 'bad' : calm ? 'ok' : 'none';
  const shown = all ? list : list.slice(0, SHOWN);
  const open = loud.reduce((n, w) => n + w.open_findings, 0);
  const mood = useMood(working, tone, open);
  const now = doingNow(o.working);
  const names = loud.slice(0, 3).map((w) => w.name);
  const lead =
    loud.length > 0 ? (
      <>
        {loud.length === 1 && 'It is '}
        <span className="name">{visible(names.join(', '))}</span>
        {loud.length > names.length && ` and ${loud.length - names.length} more`}. Open {loud.length === 1 ? 'it' : 'one'} to see which backup to
        go back to.
      </>
    ) : seen.length > 0 ? (
      `You have seen the findings of ${plural(seen.length, 'machine')}. ${seen.length === 1 ? 'Its' : 'Their'} backups still hold those files, so take care when you restore one.`
    ) : calm ? (
      'Nothing was found in the newest backups.'
    ) : (
      'Open a machine to see its backups.'
    );
  return (
    <>
      <section className="stage">
        <Scene tone={tone}>
          <div className="stage-head">
            <div className="stage-text">
              <h1 className="stage-title">{headline(o)}</h1>
              <p className="stage-lead">{lead}</p>
              {now && <p className="stage-note">{now}.</p>}
            </div>
            <div className="button-row">
              {loud.length === 1 && (
                <ButtonLink to={`/workloads/${loud[0]!.id}`} variant="primary">
                  Open it
                </ButtonLink>
              )}
              {open > 0 && (
                <ButtonLink to="/findings" variant={loud.length === 1 ? 'default' : 'primary'}>
                  {plural(open, 'open finding')}
                </ButtonLink>
              )}
            </div>
          </div>
          <div className="hound-ground">
            <Hound className="hound-stage" mood={mood} place={0.94} collar={tone} />
          </div>
        </Scene>
      </section>
      {children}
      <Working overview={o} />
      <section className="machines" aria-labelledby="machines-title">
        <div className="machines-head">
          <h2 id="machines-title">Your machines</h2>
          <p className="muted">
            {formatNumber(o.summary.scanned)} backups scanned, last <RelativeTime value={o.summary.last_scan_at} fallback="never" />
            {o.summary.failed > 0 && `, ${formatNumber(o.summary.failed)} failed`}
          </p>
        </div>
        <div className="tiles">
          {shown.map((w) => (
            <Tile key={w.id} machine={w} reading={(o.nights[w.id] ?? []).some((n) => n.state === 'scanning')} />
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
  const overview = useApi<OverviewData>(`/overview?tz=${timezone()}`, { poll: (o) => (o?.working.length ? 4_000 : 10_000) });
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

  const { summary, workloads, activity, engines, guide } = overview.data;
  const watch = guards(overview.data, rules.data ?? []);
  const on = watch.filter((g) => g.state === 'on').length;
  const notices = (
    <>
      {engines.problem && <EngineNotice engines={engines} />}
      {guide.missing.length > 0 && (
        <Notice
          tone="warning"
          title={guide.missing.length === 1 ? `${visibleText(guide.missing[0]!)} has no backup` : `${guide.missing.length} machines have no backup`}
          action={
            <ButtonLink small to="/workloads">
              Show
            </ButtonLink>
          }
        >
          {guide.missing.length === 1 ? 'It is' : 'They are'} on your list of machines that should have one, but no connected backup holds{' '}
          {guide.missing.length === 1 ? 'it' : 'them'}.
        </Notice>
      )}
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
    </>
  );

  return (
    <>
      <PageTitle>Home</PageTitle>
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
                      {isAdmin ? ' A few questions get you there.' : ' An administrator has to connect them first.'}
                    </p>
                  </div>
                  {isAdmin && (
                    <div className="button-row">
                      <ButtonLink to="/start" variant="primary">
                        Start
                      </ButtonLink>
                    </div>
                  )}
                </div>
                <div className="hound-ground">
                  <Hound className="hound-stage" mood="wait" place={0.5} />
                </div>
              </Scene>
              {isAdmin && <FirstSteps overview={overview.data!} onChanged={overview.reload} />}
            </section>
          ) : (
            <div className="stack-lg">
              {workloads.length > 0 ? (
                <Machines overview={overview.data!}>{notices}</Machines>
              ) : (
                <>
                  <section className="stage">
                    <Scene tone="none">
                      <div className="stage-head">
                        <div className="stage-text">
                          <h1 className="stage-title">{headline(overview.data!)}</h1>
                          <p className="stage-lead">
                            Nothing has been found in the <Link to="/sources">connected backups</Link> yet. Snaphound keeps looking.
                          </p>
                        </div>
                      </div>
                      <div className="hound-ground">
                        <Hound className="hound-stage" mood={summary.source_errors > 0 ? 'idle' : 'sniff'} place={0.5} />
                      </div>
                    </Scene>
                  </section>
                  {notices}
                </>
              )}
              {isAdmin && <FirstSteps overview={overview.data!} onChanged={overview.reload} />}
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
