import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Drill, Overview, Record90, WorkloadDetail } from '../api/types';
import { formatNumber, formatRhythm, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useFeedback } from './Dialog';
import { IconCheck, IconUnknown, IconWarning } from './icons';
import { visible } from './text';
import { Button, DateTime, Panel, RelativeTime, Switch } from './ui';

type State = 'ok' | 'warn' | 'wait';

function Check({ state, title, children, to, action }: { state: State; title: string; children: ReactNode; to?: string; action?: string }) {
  return (
    <li className={`check check-${state}`}>
      {state === 'ok' ? <IconCheck /> : state === 'warn' ? <IconWarning /> : <IconUnknown />}
      <div>
        <strong>{title}</strong>
        <p className="muted">{children}</p>
      </div>
      {to && action && <Link to={to}>{action}</Link>}
    </li>
  );
}

const finished = (d: Drill | null) => !!d && !d.error && (d.result.cases?.length ?? 0) > 0;

/** Answers whether the user would really hear about a problem. */
export function ProtectionPanel({ overview: o }: { overview: Overview }) {
  const { workloads, alerts, engines, record, summary } = o;
  const watched = workloads.filter((w) => w.watch);
  const late = watched.filter((w) => w.overdue);
  const known = watched.filter((w) => w.every_sec > 0 && w.judged);
  const drilled = workloads.filter((w) => finished(w.drill));
  const blind = drilled.filter((w) => !w.drill?.result.smallest);
  const signatures = engines.clamav_available || engines.yara_rules > 0;

  return (
    <Panel title="Would you find out?">
      <ul className="checks">
        {alerts.channels === 0 ? (
          <Check state="warn" title="Nobody is notified" to="/settings/notifications" action="Set up alerts">
            {alerts.partial > 0
              ? 'The channels take only critical alerts. Encryption and missing backups are reported as high.'
              : 'No channel is switched on. A finding shows up only here.'}
          </Check>
        ) : alerts.failing > 0 ? (
          <Check state="warn" title="Alerts do not get through" to="/settings/notifications" action="Show channels">
            {alerts.failing} of {plural(alerts.channels, 'channel')} refused the last message.
          </Check>
        ) : alerts.proven === 0 ? (
          <Check state="wait" title="Alerts are not tested" to="/settings/notifications" action="Send a test">
            {plural(alerts.channels, 'channel')} set up, but no message has been sent yet.
          </Check>
        ) : (
          <Check state="ok" title="Alerts reach you">
            {alerts.proven} of {plural(alerts.channels, 'channel')} accepted the last message.
          </Check>
        )}
        {summary.source_errors > 0 ? (
          <Check state="warn" title="Backups cannot be read" to="/sources" action="Show sources">
            {plural(summary.source_errors, 'source')} did not answer. Whether backups are missing there is not known.
          </Check>
        ) : late.length > 0 ? (
          <Check state="warn" title="Backups are missing" to={late.length === 1 ? `/workloads/${late[0]?.id}` : '/workloads'} action="Show">
            {late.length === 1 ? visible(late[0]?.name ?? '') : plural(late.length, 'workload')} should have had a new backup by now.
          </Check>
        ) : known.length === 0 ? (
          <Check state="wait" title="Backup schedule not known yet">
            After four backups Snaphound knows how often they run and reports when one is missing.
          </Check>
        ) : (
          <Check state="ok" title="Backups keep coming">
            {known.length === workloads.length
              ? 'Every workload got its latest backup on time.'
              : `On time for ${known.length} of ${plural(workloads.length, 'workload')}; the rest have too few backups, are not watched or belong to a source that is off.`}
          </Check>
        )}
        {drilled.length === 0 ? (
          <Check state="wait" title="Attack test has not run yet">
            Once a workload is scanned and clean, Snaphound simulates an attack on its index.
          </Check>
        ) : blind.length > 0 ? (
          <Check state="wait" title="Some attacks would go unnoticed" to={`/workloads/${blind[0]?.id}`} action="Show">
            {blind.length === 1 ? visible(blind[0]?.name ?? '') : plural(blind.length, 'workload')} did not raise an alarm in every simulated attack.
          </Check>
        ) : (
          <Check state="ok" title="Encryption would be noticed">
            The simulated attack raised an alarm in {drilled.length} of {plural(workloads.length, 'workload')}.
          </Check>
        )}
        {signatures ? (
          <Check state="ok" title="Known malware is looked for">
            {[engines.clamav_available && 'ClamAV', engines.yara_rules > 0 && plural(engines.yara_rules, 'YARA rule file')]
              .filter(Boolean)
              .join(' and ')}{' '}
            check every changed file.
          </Check>
        ) : (
          <Check state="warn" title="No malware signatures" to="/rules" action="Add rules">
            Neither ClamAV nor YARA rules are active. Encryption and your own hash lists are still checked.
          </Check>
        )}
      </ul>
      <RecordLine record={record} />
    </Panel>
  );
}

function RecordLine({ record: r }: { record: Record90 }) {
  if (r.checked === 0) return null;
  const real = r.alarms - r.false_alarms;
  return (
    <p className="record">
      In the last {r.days} days: <strong>{plural(r.checked, 'snapshot')}</strong> checked, {plural(r.files, 'file')} compared and{' '}
      {formatNumber(r.read)} read.{' '}
      {r.alarms === 0
        ? 'No alarm.'
        : `${plural(r.alarms, 'snapshot')} raised an alarm${r.false_alarms > 0 ? `, ${formatNumber(r.false_alarms)} of them false, ${formatNumber(real)} not` : ''}.`}
    </p>
  );
}

function DrillResult({ drill, image }: { drill: Drill; image: boolean }) {
  const { cases, files = 0, smallest = 0 } = drill.result;
  const unit = image ? 'block' : 'file';
  if (drill.error) return <p className="text-warning">{drill.error}.</p>;
  if (!cases?.length) return <p className="muted">The newest snapshot is empty.</p>;
  const every = files === 1 ? `The only ${unit}` : `All ${plural(files, unit)}`;
  const label = {
    in_place: `${every} encrypted`,
    renamed: `${every} encrypted and renamed`,
    smallest: `${plural(smallest, unit)} encrypted`,
  };
  return (
    <>
      <ul className="checks">
        {cases.map((c) => (
          <Check key={c.name} state={c.detected ? 'ok' : 'warn'} title={label[c.name]}>
            {c.detected ? `Alarm: ${c.reasons?.join('; ') ?? ''}` : 'No alarm. This attack would go unnoticed.'}
          </Check>
        ))}
      </ul>
      <p className="help">
        {smallest > 0
          ? `An attack is noticed from about ${plural(smallest, unit)} in one night. On a night with many other changes it takes more, and an attacker who takes fewer per night stays below the limit.`
          : image
            ? 'The image is too small, or usually changes too much, to tell encryption from ordinary writes.'
            : 'If the files keep their names, too few of them have content that tells whether it was encrypted. Signatures still work.'}
      </p>
    </>
  );
}

export function DrillPanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      await api.post(`/workloads/${w.id}/drill`);
      toast('The test starts in a moment');
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <Panel
      title="Simulated attack"
      actions={
        isAdmin &&
        w.verdict === 'clean' &&
        w.drill && (
          <Button small busy={busy} onClick={run}>
            Run again
          </Button>
        )
      }
    >
      <div className="stack">
        <p className="help">
          Snaphound pretends that the {w.kind === 'image' ? 'blocks' : 'files'} of the newest snapshot were encrypted and lets the real
          detection judge the result. The backup itself is not touched.
        </p>
        {w.drill ? (
          <>
            <DrillResult drill={w.drill} image={w.kind === 'image'} />
            <p className="muted">
              Tested <RelativeTime value={w.drill.ran_at} />, repeated every week while the workload is clean.
            </p>
          </>
        ) : (
          <p className="muted">
            {w.verdict === 'clean' ? 'The test is waiting or running.' : 'The test needs a clean newest snapshot to start from.'}
          </p>
        )}
      </div>
    </Panel>
  );
}

export function SchedulePanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const watch = async (on: boolean) => {
    setBusy(true);
    try {
      await api.put(`/workloads/${w.id}`, { watch: on });
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <Panel
      title="Backup schedule"
      actions={
        isAdmin && (
          <div className="switch-row">
            <span className="muted">Report missing backups</span>
            <Switch label="Report missing backups" checked={w.watch} disabled={busy} onChange={watch} />
          </div>
        )
      }
    >
      {w.newest_at && (
        <p>
          Newest backup <RelativeTime value={w.newest_at} /> (<DateTime value={w.newest_at} />)
        </p>
      )}
      {!w.watch ? (
        <p className="muted">Missing backups of this workload are not reported.</p>
      ) : w.every_sec === 0 ? (
        <p className="muted">There are too few backups to know the schedule. Snaphound needs four at different times.</p>
      ) : w.overdue ? (
        <p className="text-warning">
          Usually there is a backup {formatRhythm(w.every_sec)}. The next one should have arrived by {w.due_at && <DateTime value={w.due_at} />}.
          Check the backup job, or switch the report off if this workload is no longer backed up.
        </p>
      ) : (
        <p className="muted">
          Usually {formatRhythm(w.every_sec)}. You are told when none has arrived by {w.due_at && <DateTime value={w.due_at} />}.
        </p>
      )}
      <RecordLine record={w.record} />
    </Panel>
  );
}

/** Leads through the hours after a finding. */
export function IncidentPanel({ workload: w, onRestore }: { workload: WorkloadDetail; onRestore: () => void }) {
  const [all, setAll] = useState(false);
  const i = w.incident;
  if (!i) return null;
  const shown = all ? i.newer_paths : i.newer_paths.slice(0, 5);
  const what = w.verdict === 'infected' ? 'malware' : 'signs of encryption';
  return (
    <section className="incident">
      <h2>What to do now</h2>
      <p>
        The backup of{' '}
        <Link to={`/snapshots/${i.first_id}`}>
          <DateTime value={i.first_at} />
        </Link>{' '}
        is the first with {i.first_verdict === 'infected' ? 'malware' : 'signs of encryption'}
        {i.affected > 0 && <>, and {plural(i.affected, w.kind === 'image' ? 'block' : 'file')} in the newest one {i.affected === 1 ? 'is' : 'are'} affected</>}.
      </p>
      <ol>
        <li>
          <strong>Check the finding.</strong> <Link to={`/findings?workload=${w.id}`}>Look at the files</Link> and mark it as a false positive
          if you know why they changed. The verdict then turns clean again.
        </li>
        <li>
          <strong>Take the machine off the network</strong> if you find {what} you cannot explain. Restoring onto it while the attacker still
          has access does not help.
        </li>
        <li>
          <strong>Stop the clean-up of old backups.</strong> Otherwise retention may delete the last clean snapshot while you are busy.
        </li>
        {i.clean_id && w.last_clean_at ? (
          <>
            {w.kind === 'files' && i.newer > 0 && (
              <li>
                <strong>
                  Save {plural(i.newer, 'file')} from after <DateTime value={w.last_clean_at} />.
                </strong>{' '}
                {i.newer === 1 ? 'It is' : 'They are'} new or changed since the last clean snapshot, not flagged, and missing from a restore.
                <ul className="incident-files">
                  {shown.map((p) => (
                    <li key={p} className="path">
                      {visible(p)}
                    </li>
                  ))}
                </ul>
                {i.newer_paths.length > 5 && (
                  <Button small onClick={() => setAll(!all)}>
                    {all ? 'Show fewer' : `Show ${i.newer > i.newer_paths.length ? `the first ${i.newer_paths.length}` : `all ${i.newer}`}`}
                  </Button>
                )}
              </li>
            )}
            <li>
              <strong>
                Restore the snapshot of <DateTime value={w.last_clean_at} />
              </strong>{' '}
              into an empty directory and look at it before you replace anything.
              <div className="button-row">
                <Button variant="primary" onClick={onRestore}>
                  Show restore command
                </Button>
              </div>
            </li>
          </>
        ) : (
          <li>
            <strong>There is no clean snapshot among those scanned.</strong> If the repository holds older ones, add it as a{' '}
            <Link to="/sources/new">second source</Link> that scans more old snapshots, or look for another copy of the backup.
          </li>
        )}
      </ol>
    </section>
  );
}
