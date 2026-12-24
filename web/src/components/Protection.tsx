import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Drill, Overview, Record90, WorkloadDetail } from '../api/types';
import { formatBytes, formatNumber, formatRhythm, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useFeedback } from './Dialog';
import { IconCheck, IconUnknown, IconWarning } from './icons';
import { visible } from './text';
import { Button, DateTime, Panel, RelativeTime, Switch } from './ui';

type State = 'ok' | 'warn' | 'wait';

function Check({ state, title, children }: { state: State; title: string; children: ReactNode }) {
  return (
    <li className={`proof proof-${state}`}>
      {state === 'ok' ? <IconCheck /> : state === 'warn' ? <IconWarning /> : <IconUnknown />}
      <div>
        <strong>{title}</strong>
        <p className="muted">{children}</p>
      </div>
    </li>
  );
}

const finished = (d: Drill | null) => !!d && !d.error && (d.result.cases?.length ?? 0) > 0;

function Duty({ state, title, children, to, action }: { state: State; title: string; children: ReactNode; to: string; action: string }) {
  return (
    <li className={`duty duty-${state}`}>
      <h3>
        {state === 'warn' && <IconWarning size={18} />}
        {title}
      </h3>
      <p>{children}</p>
      <Link to={to}>{action}</Link>
    </li>
  );
}

/** Every function with what it is doing right now and the way to it. */
export function Duties({ overview: o }: { overview: Overview }) {
  const isAdmin = useIsAdmin();
  const { workloads, alerts, engines, summary } = o;
  const total = workloads.length;
  const late = workloads.filter((w) => w.overdue);
  const known = workloads.filter((w) => w.watch && w.every_sec > 0 && w.judged);
  const drilled = workloads.filter((w) => finished(w.drill));
  const blind = drilled.filter((w) => !w.drill?.result.smallest);
  const smallest = Math.min(...drilled.map((w) => w.drill?.result.smallest || Infinity));
  const engineNames = [engines.clamav_available && 'ClamAV', engines.yara_rules > 0 && plural(engines.yara_rules, 'YARA rule file')]
    .filter(Boolean)
    .join(' and ');
  const test = blind[0] ?? drilled[0] ?? workloads[0];
  const lateOne = late[0];

  return (
    <section className="duties" aria-labelledby="duties-title">
      <h2 id="duties-title">What else Snaphound does</h2>
      <ul>
        <Duty
          state={drilled.length === 0 ? 'wait' : blind.length > 0 ? 'wait' : 'ok'}
          title="Attack test"
          to={test ? `/workloads/${test.id}` : '/workloads'}
          action={drilled.length > 0 ? 'See the test' : 'Show workloads'}
        >
          {drilled.length === 0
            ? 'Compares each backup with the one before. The simulated attack runs once a workload is scanned and clean.'
            : blind.length > 0
              ? `${blind.length === 1 ? visible(blind[0]?.name ?? '') : plural(blind.length, 'workload')} did not raise an alarm in every simulated attack.`
              : `A simulated attack raised an alarm on ${plural(drilled.length, 'workload')}, from ${plural(smallest, 'file')} on.`}
        </Duty>
        <Duty
          state={engineNames ? 'ok' : 'warn'}
          title="Malware rules"
          to="/rules"
          action={engineNames ? 'Show rules' : 'Add rules'}
        >
          {engineNames
            ? `${engineNames} check new and changed files, next to your hash lists.`
            : 'No ClamAV and no YARA rules. Only your hash lists are checked.'}
        </Duty>
        <Duty
          state={summary.source_errors > 0 || late.length > 0 ? 'warn' : known.length === 0 ? 'wait' : 'ok'}
          title="Missing backups"
          to={summary.source_errors > 0 ? '/sources' : lateOne && late.length === 1 ? `/workloads/${lateOne.id}` : '/workloads'}
          action={summary.source_errors > 0 ? 'Show sources' : 'Show workloads'}
        >
          {summary.source_errors > 0
            ? `${plural(summary.source_errors, 'source')} did not answer. Backups may be missing there.`
            : late.length > 0
              ? `${late.length === 1 ? visible(lateOne?.name ?? '') : plural(late.length, 'workload')} should have had a new backup by now.`
              : known.length === 0
                ? 'After four backups the schedule is known and gaps are reported.'
                : `Knows the schedule of ${known.length} of ${plural(total, 'workload')}. All of them are on time.`}
        </Duty>
        <Duty
          state={alerts.channels === 0 || alerts.failing > 0 ? 'warn' : alerts.proven === 0 ? 'wait' : 'ok'}
          title="Alerts"
          to="/settings/notifications"
          action={alerts.channels === 0 ? 'Set up alerts' : 'Show channels'}
        >
          {alerts.channels === 0
            ? alerts.partial > 0
              ? 'The channels take only critical alerts. Encryption and missing backups are reported as high.'
              : 'Nobody is notified. Connect ntfy, Gotify, Telegram, WhatsApp or e-mail.'
            : alerts.failing > 0
              ? `${alerts.failing} of ${plural(alerts.channels, 'channel')} refused the last message.`
              : alerts.proven === 0
                ? 'Set up, but no message has been sent yet.'
                : `${alerts.proven} of ${plural(alerts.channels, 'channel')} accepted the last message.${alerts.reports > 0 ? ' A regular report is on.' : ''}`}
        </Duty>
        <Duty state="ok" title="Hunt" to={isAdmin ? '/hunts/new' : '/hunts'} action={isAdmin ? 'Start a hunt' : 'Show hunts'}>
          Search every scanned snapshot for a hash, a path or, inside the files, with a YARA rule.
        </Duty>
        <Duty state="ok" title="Sensitive files" to="/findings?view=sensitive" action="Show files">
          {summary.sensitive_files === 0
            ? 'No keys, tokens, IBANs or card numbers in the newest backups.'
            : `${plural(summary.sensitive_files, 'file')} with keys, tokens, IBANs or card numbers.`}
        </Duty>
      </ul>
      <RecordLine record={o.record} />
    </section>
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

export function ReadTestPanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      await api.post(`/workloads/${w.id}/read-test`);
      toast('The test starts in a moment');
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  const t = w.read_test;
  const { files = 0, bytes = 0, bad = 0, bad_paths } = t?.result ?? {};
  return (
    <Panel
      title="Read test"
      actions={
        isAdmin &&
        t && (
          <Button small busy={busy} onClick={run}>
            Run again
          </Button>
        )
      }
    >
      <div className="stack">
        <p className="help">
          Snaphound reads random files of the newest backup again and compares them with what the scan saw. It does not start the machine or
          the programs in it.
        </p>
        {!t ? (
          <p className="muted">{w.latest_id ? 'The test is waiting or running.' : 'The test needs a scanned snapshot.'}</p>
        ) : t.error ? (
          <p className="text-warning">The test could not be finished: {visible(t.error)}</p>
        ) : files === 0 ? (
          <p className="muted">The newest snapshot has no files that were read during its scan.</p>
        ) : (
          <ul className="checks">
            <Check
              state={bad > 0 ? 'warn' : 'ok'}
              title={bad > 0 ? `${formatNumber(bad)} of ${plural(files, 'file')} failed` : `${plural(files, 'file')} read back without errors`}
            >
              {bad > 0
                ? 'They could not be read or no longer hold the same content. Check the repository and its disk.'
                : `${formatBytes(bytes)} match what the scan saw.`}
            </Check>
          </ul>
        )}
        {bad > 0 && (
          <ul className="incident-files">
            {(bad_paths ?? []).slice(0, 5).map((p) => (
              <li key={p} className="path">
                {visible(p)}
              </li>
            ))}
          </ul>
        )}
        {t && (
          <p className="muted">
            Tested <RelativeTime value={t.ran_at} />, repeated every week.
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
                  Restore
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
