import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Canary, Drill, Record90, WorkloadDetail } from '../api/types';
import type { CopyNote } from '../lib/copies';
import { formatBytes, formatNumber, formatRhythm, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { Dialog, useFeedback } from './Dialog';
import { useApi } from '../lib/useApi';
import { IconCheck, IconUnknown, IconWarning } from './icons';
import { visible } from './text';
import { Button, DateTime, Notice, Panel, RelativeTime, Switch, TextArea, TextField } from './ui';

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

export function RecordLine({ record: r }: { record: Record90 }) {
  if (r.checked === 0) return null;
  const real = r.alarms - r.false_alarms;
  return (
    <p className="record">
      In the last {r.days} days: <strong>{plural(r.checked, 'backup')}</strong> checked, {plural(r.files, 'file')} compared and{' '}
      {formatNumber(r.read)} read.{' '}
      {r.alarms === 0
        ? 'No alarm.'
        : `${plural(r.alarms, 'backup')} raised an alarm${r.false_alarms > 0 ? `, ${formatNumber(r.false_alarms)} of them false, ${formatNumber(real)} not` : ''}.`}
    </p>
  );
}

function DrillResult({ drill, image }: { drill: Drill; image: boolean }) {
  const { cases, files = 0, smallest = 0 } = drill.result;
  const unit = image ? 'block' : 'file';
  if (drill.error) return <p className="text-warning">{drill.error}.</p>;
  if (!cases?.length) return <p className="muted">The newest backup is empty.</p>;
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

const notTested = (auto: boolean) => (auto ? 'Not tested yet. The first test follows by itself between the scans.' : 'Not tested yet. As the machine is only scanned on request, so is this test.');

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
        w.verdict === 'clean' && (
          <Button small busy={busy} onClick={run}>
            {w.drill ? 'Run again' : 'Run now'}
          </Button>
        )
      }
    >
      <div className="stack">
        <p className="help">
          Snaphound pretends that the {w.kind === 'image' ? 'blocks' : 'files'} of the newest backup were encrypted and lets the real
          detection judge the result. The backup itself is not touched.
        </p>
        {w.drill ? (
          <>
            <DrillResult drill={w.drill} image={w.kind === 'image'} />
            <p className="muted">
              Tested <RelativeTime value={w.drill.ran_at} />, repeated every week while the machine is clean.
            </p>
          </>
        ) : (
          <p className="muted">
            {w.verdict === 'clean' ? notTested(w.auto) : 'The test needs a clean newest backup to start from.'}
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
        w.latest_id && (
          <Button small busy={busy} onClick={run}>
            {t ? 'Run again' : 'Run now'}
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
          <p className="muted">{w.latest_id ? notTested(w.auto) : 'The test needs a scanned backup.'}</p>
        ) : t.error ? (
          <p className="text-warning">The test could not be finished: {visible(t.error)}</p>
        ) : files === 0 ? (
          <p className="muted">The newest backup has no files that were read during its scan.</p>
        ) : (
          <ul className="checks">
            <Check
              state={bad > 0 ? 'warn' : 'ok'}
              title={
                bad > 0 ? `${formatNumber(bad)} of ${plural(files, 'file')} failed` : `${plural(files, 'file')} read back without errors`
              }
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
          Newest backup <RelativeTime value={w.newest_at} /> (
          <DateTime value={w.newest_at} />)
        </p>
      )}
      {!w.watch ? (
        <p className="muted">Missing backups of this machine are not reported.</p>
      ) : w.every_sec === 0 ? (
        <p className="muted">There are too few backups to know the schedule. Snaphound needs four at different times.</p>
      ) : w.overdue ? (
        <p className="text-warning">
          Usually there is a backup {formatRhythm(w.every_sec)}. The next one should have arrived by{' '}
          {w.due_at && <DateTime value={w.due_at} />}. Check the backup job, or switch the report off if this machine is no longer backed
          up.
        </p>
      ) : (
        <p className="muted">
          Usually {formatRhythm(w.every_sec)}. You are told when none has arrived by {w.due_at && <DateTime value={w.due_at} />}.
        </p>
      )}
      {w.size &&
        (w.size.unusual ? (
          <p className="text-warning">
            The newest backup holds {formatBytes(w.size.newest)}, the ones before it about {formatBytes(w.size.usual)}.{' '}
            {w.size.unusual === 'smaller'
              ? 'A drive may not have been mounted, or the backup job left something out.'
              : 'If nothing large was added on purpose, look at what changed.'}{' '}
            <Link to={`/snapshots/${w.size.snapshot_id}`}>Open it</Link>
          </p>
        ) : (
          <p className="muted">
            The newest backup holds {formatBytes(w.size.newest)}, about as much as the ones before it ({formatBytes(w.size.usual)}).
          </p>
        ))}
      <RecordLine record={w.record} />
    </Panel>
  );
}

/** Whether new backups of the machine are read by themselves. */
export function AutoScanPanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const change = async (auto: boolean) => {
    setBusy(true);
    try {
      await api.put(`/workloads/${w.id}`, { auto });
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <Panel
      title="Automatic scans"
      actions={isAdmin && <Switch label="Scan new backups of this machine by themselves" checked={w.auto} disabled={busy} onChange={change} />}
    >
      <p className={w.auto ? 'muted' : 'text-warning'}>
        {w.auto
          ? 'New backups of this machine are scanned by themselves, in the hours set under '
          : 'New backups of this machine are only scanned when somebody asks. Until then nobody notices if one goes bad. The hours for all machines are under '}
        <Link to="/scans">Scans</Link>.
      </p>
    </Panel>
  );
}

/**
 * A honeypot or a collection of samples is full of malware by design. Marked
 * as such, its signature findings stop counting.
 */
export function HoldsMalwarePanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> | void }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const set = async (on: boolean) => {
    setBusy(true);
    try {
      await api.put(`/workloads/${w.id}/holds-malware`, { on });
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <Panel
      title="Honeypot or malware lab"
      actions={isAdmin && <Switch label="This machine is a honeypot or malware lab" checked={w.holds_malware} disabled={busy} onChange={set} />}
    >
      <p className="help">
        {w.holds_malware
          ? 'On. What YARA, ClamAV and the hash lists find here is listed under Findings as ruled out and no longer makes a backup infected. Unusual changes and canary files count as before.'
          : 'For a honeypot or a collection of samples. With this on, what YARA, ClamAV and the hash lists find here no longer counts; unusual changes and canary files still do.'}
      </p>
    </Panel>
  );
}

/**
 * Files nobody has a reason to change. One of them changing is an alarm,
 * where the detection otherwise needs dozens of files.
 */
export function CanaryPanel({ workload: w }: { workload: WorkloadDetail }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const list = useApi<Canary[]>(`/workloads/${w.id}/canaries`);
  const [text, setText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (w.kind !== 'files') return null;
  const canaries = list.data ?? [];
  const missing = canaries.filter((c) => !c.present);

  const save = async () => {
    setBusy(true);
    try {
      const paths = [...new Set((text ?? '').split('\n').map((l) => l.trim()).filter(Boolean))];
      await api.put(`/workloads/${w.id}/canaries`, { paths });
      await list.reload();
      setText(null);
      toast('Saved');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };

  return (
    <Panel
      title="Canary files"
      actions={
        isAdmin &&
        text === null && (
          <Button small onClick={() => setText(canaries.map((c) => c.path).join('\n'))}>
            {canaries.length ? 'Edit' : 'Add'}
          </Button>
        )
      }
    >
      <div className="stack">
        <p className="help">
          Files that nobody has a reason to change. If one of them changes or disappears, the backup is suspicious, even when nothing else
          looks unusual. Put a document on each share, with a name that sorts first, and name it here.
        </p>
        {text !== null ? (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void save();
            }}
          >
            <TextArea
              label="Paths in the backup"
              mono
              rows={4}
              spellCheck={false}
              placeholder="/srv/share/0000-do-not-touch.docx"
              help="One per line, as the page of a backup shows them under Changes."
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <div className="button-row">
              <Button variant="primary" type="submit" busy={busy}>
                Save
              </Button>
              <Button onClick={() => setText(null)}>Cancel</Button>
            </div>
          </form>
        ) : canaries.length === 0 ? (
          <p className="muted">None so far.</p>
        ) : (
          <>
            <ul className="incident-files">
              {canaries.map((c) => (
                <li key={c.path} className="path">
                  {visible(c.path)}
                </li>
              ))}
            </ul>
            {missing.length > 0 && (
              <p className="text-warning">
                {missing.length === 1 ? 'One of them is' : `${missing.length} of them are`} not in the newest scanned backup:{' '}
                <span className="path">{visible(missing[0]!.path)}</span>
                {missing.length > 1 && ' and others'}. A file that never was in a backup cannot raise an alarm.
              </p>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}

/** The other places the same machine is backed up to, and whether they are as good. */
export function CopiesPanel({ copies }: { copies: CopyNote[] }) {
  if (copies.length === 0) return null;
  return (
    <Panel title={copies.length === 1 ? 'Second copy' : 'Other copies'}>
      <div className="stack">
      <ul className="checks">
        {copies.map(({ workload: c, ok, lines }) => (
          <Check key={c.id} state={ok ? 'ok' : 'warn'} title={c.source_name}>
            {lines.join(' ')} <Link to={`/workloads/${c.id}`}>Open it</Link>
          </Check>
        ))}
      </ul>
      <p className="help">Machines with the same name in another connected backup count as copies.</p>
      </div>
    </Panel>
  );
}

/** The local time of now, in the form an input for date and time takes. */
function localNow(): string {
  const d = new Date();
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

/**
 * What is known from outside: an administrator or another program says that
 * the machine was in other hands from some time on.
 */
export function ReportedPanel({ workload: w, onChanged }: { workload: WorkloadDetail; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [since, setSince] = useState('');
  const [note, setNote] = useState('');

  const send = async (call: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await call();
      toast(done);
      setOpen(false);
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  const report = () =>
    send(() => api.put(`/workloads/${w.id}/reported`, { since: new Date(since).toISOString(), note: note.trim() }), 'Reported');
  const withdraw = () => send(() => api.del(`/workloads/${w.id}/reported`), 'The report is withdrawn');

  if (w.reported) {
    return (
      <Notice
        tone="warning"
        title="Reported as compromised"
        action={
          isAdmin && (
            <Button small busy={busy} onClick={withdraw}>
              Withdraw
            </Button>
          )
        }
      >
        <p>
          Since <DateTime value={w.reported.since} />, says <span className="name">{visible(w.reported.by)}</span>
          {w.reported.note && <>: {visible(w.reported.note)}</>}. No backup taken from then on counts as clean, whatever the scan found.
        </p>
      </Notice>
    );
  }
  if (!isAdmin) return null;
  return (
    <>
      <p className="muted">
        Do you know from elsewhere that this machine was compromised?{' '}
        <Button
          small
          onClick={() => {
            setSince(localNow());
            setOpen(true);
          }}
        >
          Report it
        </Button>
      </p>
      {open && (
        <Dialog title={`Report ${w.name} as compromised`} onClose={() => setOpen(false)}>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void report();
            }}
          >
            <p className="help">
              No backup taken from this time on counts as clean, and the last clean one is the newest before it. The backups are scanned
              as ever. You can withdraw the report.
            </p>
            <TextField
              label="Compromised since"
              type="datetime-local"
              required
              max={localNow()}
              value={since}
              onChange={(e) => setSince(e.target.value)}
            />
            <TextField
              label="Note"
              optional
              maxLength={500}
              placeholder="Who found it, a case number"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <div className="button-row end">
              <Button onClick={() => setOpen(false)}>Cancel</Button>
              <Button variant="primary" type="submit" busy={busy} disabled={!since}>
                Report
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </>
  );
}

/** Leads through the hours after a finding. */
export function IncidentPanel({ workload: w, onRestore }: { workload: WorkloadDetail; onRestore: () => void }) {
  const [all, setAll] = useState(false);
  const i = w.incident;
  if (!i) return null;
  const shown = all ? i.newer_paths : i.newer_paths.slice(0, 5);
  const what = w.verdict === 'infected' ? 'malware' : 'signs of encryption';
  // The scan found nothing; the trouble is known from outside only.
  const told = w.told;
  return (
    <section className="incident">
      <h2>What to do now</h2>
      {told ? (
        <p>
          The backup of{' '}
          <Link to={`/snapshots/${i.first_id}`}>
            <DateTime value={i.first_at} />
          </Link>{' '}
          is the first taken after the machine was reported as compromised. The scan found nothing in it.
        </p>
      ) : (
      <p>
        The backup of{' '}
        <Link to={`/snapshots/${i.first_id}`}>
          <DateTime value={i.first_at} />
        </Link>{' '}
        is the first with {i.first_verdict === 'infected' ? 'malware' : w.deletion ? 'many missing files' : w.canary ? 'a canary file that changed or is gone' : 'signs of encryption'}
        {i.affected > 0 && (
          <>
            , and {plural(i.affected, w.kind === 'image' ? 'block' : 'file')} in the newest one {i.affected === 1 ? 'is' : 'are'} affected
          </>
        )}
        .
      </p>
      )}
      <ol>
        {!told && (
        <li>
          {w.deletion ? (
            <>
              <strong>Find out why.</strong> Was a drive not mounted during the backup, or did somebody delete the files? If it was
              intended, say so in <Link to={`/findings?workload=${w.id}`}>the finding</Link>. The backup then counts as clean again.
              <ul className="incident-files">
                {i.missing_paths.slice(0, 5).map((p) => (
                  <li key={p} className="path">
                    {visible(p)}
                  </li>
                ))}
              </ul>
              {i.missing > 5 && <span className="muted">and {formatNumber(i.missing - 5)} more are missing</span>}
            </>
          ) : (
            <>
              <strong>Check the finding.</strong> <Link to={`/findings?workload=${w.id}`}>Look at the files</Link> and mark it as a false
              positive if you know why they changed. The backup then counts as clean again.
            </>
          )}
        </li>
        )}
        {!w.deletion && !told && (
          <li>
            <strong>Take the machine off the network</strong> if you find {w.canary ? 'a change' : what} you cannot explain. Restoring onto it while the attacker
            still has access does not help.
          </li>
        )}
        <li>
          <strong>Stop the clean-up of old backups.</strong>{' '}
          {w.last_clean_until ? (
            <>
              Going by earlier ones, the last clean backup will be deleted around <DateTime value={w.last_clean_until} />.
            </>
          ) : (
            'Otherwise retention may delete the last clean backup while you are busy.'
          )}
        </li>
        {i.clean_id && w.last_clean_at ? (
          <>
            {w.kind === 'files' && i.newer > 0 && (
              <li>
                <strong>
                  Save {plural(i.newer, 'file')} from after <DateTime value={w.last_clean_at} />.
                </strong>{' '}
                {i.newer === 1 ? 'It is' : 'They are'} new or changed since the last clean backup, not flagged, and missing from a
                restore.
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
                Restore the backup of <DateTime value={w.last_clean_at} />
              </strong>{' '}
              into an empty directory and look at it before you replace anything.
              <div className="button-row">
                <Button onClick={onRestore}>Show how to restore it</Button>
              </div>
            </li>
          </>
        ) : (
          <li>
            <strong>There is no clean backup among those scanned.</strong> If the repository holds older ones, add it as a{' '}
            <Link to="/sources/new">second connection</Link> that scans more old backups, or look for another copy of the backup.
          </li>
        )}
      </ol>
      <p className="incident-report">
        <a className="btn btn-default btn-sm" href={`/api/v1/workloads/${w.id}/incident-report`} download>
          Download this as a report
        </a>
        <span className="muted">A text file with the start, the findings, the last clean backup and the restore command.</span>
      </p>
    </section>
  );
}
