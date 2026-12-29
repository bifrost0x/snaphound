import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Control, Scans as ScansData, ScanWindow } from '../api/types';
import { CheckButton, CheckList, useCommand } from '../components/Checks';
import { useFeedback } from '../components/Dialog';
import { visible } from '../components/text';
import { Async, Button, DateTime, Notice, PageHeader, Panel, RelativeTime, SelectField, SnapshotBadge, TextField } from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { controlText, waitText, weekdays, windowText } from '../lib/scans';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';

const pauses: [number, string][] = [
  [1, '1 hour'],
  [4, '4 hours'],
  [12, '12 hours'],
  [24, '1 day'],
  [168, '1 week'],
  [0, 'Until somebody resumes'],
];

function WindowForm({ window: w, onClose, onSaved }: { window: ScanWindow | null; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const { toast } = useFeedback();
  const [limited, setLimited] = useState(true);
  const [days, setDays] = useState(w?.days ?? weekdays.map(([n]) => n));
  const [from, setFrom] = useState(w?.from ?? '22:00');
  const [to, setTo] = useState(w?.to ?? '06:00');
  const [busy, setBusy] = useState(false);
  const zone = w?.zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone;

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.put('/scans/window', { window: limited ? { days, from, to, zone } : null });
      await onSaved();
      toast('Saved');
      onClose();
    } catch (err) {
      toast(errorText(err), 'error');
      setBusy(false);
    }
  };

  return (
    <form className="stack" onSubmit={save}>
      <div className="segmented" role="radiogroup" aria-label="When to scan">
        <label>
          <input type="radio" name="when" checked={!limited} onChange={() => setLimited(false)} />
          <span>At any time</span>
        </label>
        <label>
          <input type="radio" name="when" checked={limited} onChange={() => setLimited(true)} />
          <span>Only at certain hours</span>
        </label>
      </div>
      {limited && (
        <>
          <fieldset className="fieldset">
            <legend>Days</legend>
            <div className="day-row">
              {weekdays.map(([n, name]) => (
                <label key={n}>
                  <input
                    type="checkbox"
                    checked={days.includes(n)}
                    onChange={(e) => setDays((d) => (e.target.checked ? [...d, n] : d.filter((x) => x !== n)))}
                  />
                  <span>{name}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="time-row">
            <TextField label="From" type="time" required value={from} onChange={(e) => setFrom(e.target.value)} />
            <TextField label="To" type="time" required value={to} onChange={(e) => setTo(e.target.value)} />
          </div>
          <p className="help">
            Times are in {zone}.{' '}
            {from === to ? 'The same time twice means the whole day. ' : from > to && 'The hours last into the next morning and belong to the day they begin on. '}
            A scan that runs when they end is finished.
          </p>
        </>
      )}
      <div className="button-row">
        <Button variant="primary" type="submit" busy={busy} disabled={limited && days.length === 0}>
          Save
        </Button>
        <Button onClick={onClose}>Cancel</Button>
      </div>
    </form>
  );
}

function ControlPanel({ control: c, onChanged }: { control: Control; onChanged: () => Promise<unknown> }) {
  const isAdmin = useIsAdmin();
  const { busy, run } = useCommand(onChanged);
  const [editing, setEditing] = useState(false);
  const [hours, setHours] = useState(4);
  return (
    <Panel
      title="When backups are read"
      actions={
        isAdmin &&
        !editing && (
          <Button small onClick={() => setEditing(true)}>
            Change hours
          </Button>
        )
      }
    >
      <div className="stack">
        <p>
          <strong>{controlText(c)}.</strong>
          {c.paused && c.window && ` Otherwise ${windowText(c.window)}.`}
        </p>
        {editing ? (
          <WindowForm window={c.window} onClose={() => setEditing(false)} onSaved={onChanged} />
        ) : (
          isAdmin && (
            <div className="button-row">
              {c.paused ? (
                <Button variant="primary" busy={!!busy} onClick={() => run('/scans/resume', 'Scans go on')}>
                  Resume now
                </Button>
              ) : (
                <>
                  <select className="input pause-for" aria-label="How long to pause" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                    {pauses.map(([h, text]) => (
                      <option key={h} value={h}>
                        {text}
                      </option>
                    ))}
                  </select>
                  <Button busy={!!busy} onClick={() => run('/scans/pause', 'Scans are paused', { hours })}>
                    Pause scans
                  </Button>
                </>
              )}
            </div>
          )
        )}
        <p className="help">
          Outside the hours you set and during a pause Snaphound still looks for new backups and reports missing ones, but reads none. A bad
          backup is noticed later then. A pause also holds back what you asked for before it. What you start afterwards runs at any time.
        </p>
        <div className="machines-at-once">
          <SelectField
            label="Machines at the same time"
            help="More of them help when the storage or the network is slow. ClamAV and YARA use the processor as well as they can either way."
            disabled={!isAdmin || !!busy}
            value={c.parallel}
            onChange={(e) => run('/scans/parallel', 'Saved', { machines: Number(e.target.value) })}
          >
            <option value={0}>Automatic{c.parallel === 0 ? `, now ${c.machines}` : ''}</option>
            {Array.from({ length: 16 }, (_, i) => (
              <option key={i} value={i + 1}>
                {i + 1}
              </option>
            ))}
          </SelectField>
        </div>
      </div>
    </Panel>
  );
}

function QueuePanel({ scans: s, onChanged }: { scans: ScansData; onChanged: () => Promise<unknown> }) {
  const isAdmin = useIsAdmin();
  const { busy, run } = useCommand(onChanged);
  const [all, setAll] = useState(false);
  const shown = all ? s.queue : s.queue.slice(0, 10);
  const started = new Map(s.running.map((r) => [r.snapshot_id, r.started_at]));
  return (
    <Panel title="Running and waiting" flush>
      {s.queue.length === 0 ? (
        <p className="muted panel-intro">Nothing runs or waits. New backups appear here by themselves.</p>
      ) : (
        <div className="table-wrap">
          <table className="table stackable">
            <thead>
              <tr>
                <th>Machine</th>
                <th>Backup</th>
                <th>State</th>
                {isAdmin && (
                  <th>
                    <span className="visually-hidden">Action</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {shown.map((q) => {
                const since = started.get(q.snapshot_id);
                const action = q.state === 'scanning' ? 'stop' : 'scan';
                const path = `/snapshots/${q.snapshot_id}/${action}`;
                return (
                  <tr key={q.snapshot_id}>
                    <td data-label="Machine">
                      <Link to={`/workloads/${q.workload_id}`} className="name strong-link">
                        {visible(q.workload_name)}
                      </Link>
                    </td>
                    <td data-label="Backup">
                      <Link to={`/snapshots/${q.snapshot_id}`}>
                        <DateTime value={q.taken_at} />
                      </Link>
                    </td>
                    <td data-label="State">
                      {q.state === 'scanning' ? (
                        <>
                          <strong>Being read</strong>
                          {since && (
                            <>
                              , started <RelativeTime value={since} />
                            </>
                          )}
                        </>
                      ) : (
                        waitText(q, s.control)
                      )}
                      {(q.source_problem || q.error) && q.source_problem !== 'switched off' && <span className="sub verbatim">{visible(q.source_problem || q.error)}</span>}
                    </td>
                    {isAdmin && (
                      <td data-label="Action" className="right">
                        {(action === 'stop' || !q.asked) && (
                          <Button small busy={busy === path} onClick={() => run(path, action === 'stop' ? 'The scan is being stopped' : 'It is scanned now, after the older ones that wait')}>
                            {action === 'stop' ? 'Stop' : 'Scan now'}
                          </Button>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {s.queue_total > shown.length && (
        <p className="queue-more">
          {shown.length < s.queue.length ? (
            <Button variant="ghost" small onClick={() => setAll(true)}>
              Show {formatNumber(s.queue.length - shown.length)} more
            </Button>
          ) : (
            <span className="muted">{formatNumber(s.queue_total - shown.length)} more are waiting</span>
          )}
        </p>
      )}
    </Panel>
  );
}

/** Steers when backups are read and shows what runs, what waits and what came of it. */
export function Scans() {
  const isAdmin = useIsAdmin();
  const scans = useApi<ScansData>('/scans', { poll: (s) => (s && (s.running.length > 0 || s.checks_open > 0) ? 3_000 : 10_000) });
  const { busy, run } = useCommand(scans.reload);
  return (
    <>
      <PageHeader
        title="Scans"
        description={`What is read now, what waits, and when.${isAdmin ? ' You can start and stop it yourself.' : ''}`}
        actions={
          isAdmin && (
            <>
              <CheckButton scope="all" onStarted={scans.reload}>
                Check all again
              </CheckButton>
              <Button
                variant="primary"
                busy={busy === '/scans/now'}
                onClick={() =>
                  run<{ waiting: number }>('/scans/now', (r) =>
                    r.waiting > 0 ? `${plural(r.waiting, 'backup')} will be scanned now, and new ones if there are any` : 'Looking for new backups; they are scanned at once',
                  )
                }
              >
                Scan now
              </Button>
            </>
          )
        }
      />
      <Async state={scans}>
        {(s) => (
          <div className="stack-lg">
            {s.engines.problem && <Notice tone="warning" title="Scans cannot run right now">{visible(s.engines.problem)}</Notice>}
            <ControlPanel control={s.control} onChanged={scans.reload} />
            <QueuePanel scans={s} onChanged={scans.reload} />
            <Panel
              title="Checks on request"
              actions={
                isAdmin &&
                s.checks_open > 1 && (
                  <Button small busy={busy === '/checks/stop'} onClick={() => run('/checks/stop', 'All checks are stopped')}>
                    Stop all {formatNumber(s.checks_open)}
                  </Button>
                )
              }
            >
              {s.checks.length === 0 ? (
                <p className="muted">
                  None yet. “Check again” on this page, on a machine or on a backup lets YARA or ClamAV look at every file once more.
                </p>
              ) : (
                <CheckList checks={s.checks} progress={s.progress} named onChanged={scans.reload} />
              )}
            </Panel>
            {s.recent.length > 0 && (
              <Panel title="Read last" flush>
                <div className="table-wrap">
                  <table className="table stackable">
                    <thead>
                      <tr>
                        <th>Machine</th>
                        <th>Backup</th>
                        <th>Result</th>
                        <th>Read</th>
                      </tr>
                    </thead>
                    <tbody>
                      {s.recent
                        .filter((a) => a.state !== 'scanning')
                        .slice(0, 10)
                        .map((a) => (
                          <tr key={a.snapshot_id}>
                            <td data-label="Machine">
                              <Link to={`/workloads/${a.workload_id}`} className="name strong-link">
                                {visible(a.workload_name)}
                              </Link>
                            </td>
                            <td data-label="Backup">
                              <Link to={`/snapshots/${a.snapshot_id}`}>
                                <DateTime value={a.taken_at} />
                              </Link>
                            </td>
                            <td data-label="Result">
                              <SnapshotBadge state={a.state} verdict={a.verdict} />
                              {a.error && <span className="sub verbatim">{visible(a.error)}</span>}
                            </td>
                            <td data-label="Read">
                              {a.state !== 'failed' ? (
                                <RelativeTime value={a.scanned_at} />
                              ) : isAdmin ? (
                                <Button
                                  small
                                  busy={busy === `/snapshots/${a.snapshot_id}/scan`}
                                  onClick={() => run(`/snapshots/${a.snapshot_id}/scan`, 'It is scanned now, after the older ones that wait')}
                                >
                                  Scan again
                                </Button>
                              ) : (
                                'not finished'
                              )}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
            )}
          </div>
        )}
      </Async>
    </>
  );
}
