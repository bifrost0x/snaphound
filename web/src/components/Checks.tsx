import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { CheckJob, CheckProgress, Control, SystemInfo } from '../api/types';
import { formatDuration, formatNumber, plural } from '../lib/format';
import { checkedFor, controlText, enginesOn, outcomeOf, progressText } from '../lib/scans';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { Dialog, useFeedback } from './Dialog';
import { IconCheck, IconClock, IconInfected, IconSkip, IconSync, IconWarning } from './icons';
import { visible } from './text';
import { Button, Checkbox, DateTime, Notice, RelativeTime, Skeleton } from './ui';

type Scope = 'snapshot' | 'workload' | 'all';

/** Runs a request that starts or stops something and says what came of it. */
export function useCommand(onDone: () => Promise<unknown> | void) {
  const { toast } = useFeedback();
  const [busy, setBusy] = useState('');
  const run = async <T,>(path: string, text: string | ((answer: T) => string), body?: unknown): Promise<boolean> => {
    setBusy(path);
    try {
      const answer = await api.post<T>(path, body);
      toast(typeof text === 'string' ? text : text(answer));
      await onDone();
      return true;
    } catch (err) {
      toast(errorText(err), 'error');
      return false;
    } finally {
      setBusy('');
    }
  };
  return { busy, run };
}

/** Asks which engines are to look, and at which backups. */
function CheckDialog({ scope, path, indexed, onClose, onStarted }: { scope: Scope; path: string; indexed: boolean; onClose: () => void; onStarted: () => Promise<unknown> | void }) {
  const system = useApi<SystemInfo>('/system');
  const { busy, run } = useCommand(onStarted);
  const [picked, setPicked] = useState<{ yara?: boolean; clamav?: boolean }>({});
  const [all, setAll] = useState(false);
  const on = system.data ? enginesOn(system.data.engines) : { yara: false, clamav: false };
  const yara = on.yara && (picked.yara ?? true);
  const clamav = on.clamav && (picked.clamav ?? true);
  const off = (name: string) => (
    <>
      {name} is off. <Link to="/protection">Switch it on under Protection</Link>
    </>
  );

  const start = async () => {
    const ok = await run<{ queued: number }>(
      path,
      (r) => (r.queued === 0 ? 'This check is waiting or running already' : r.queued === 1 ? 'The check starts in a moment' : `${plural(r.queued, 'backup')} will be checked one after the other`),
      { yara, clamav, all },
    );
    if (ok) onClose();
  };

  return (
    <Dialog
      title={scope === 'snapshot' ? 'Check this backup again' : scope === 'workload' ? 'Check this machine again' : 'Check all machines again'}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={!!busy} disabled={!system.data} onClick={start}>
            {yara || clamav ? 'Start the check' : 'Only read the files'}
          </Button>
        </>
      }
    >
      {!system.data ? (
        <Skeleton rows={2} />
      ) : (
        <div className="stack">
          <p>
            The files are read again, also those the engines have seen before.{' '}
            {indexed
              ? 'Its content is compared with what the scan saw. The present result stays until something new is found.'
              : 'Hash lists are used as well. As it was never compared with other backups, encryption cannot be recognised.'}
          </p>
          <div className="stack">
            <Checkbox
              label="Known malware (YARA)"
              help={on.yara ? 'Compares the files with the rules that are switched on.' : off('YARA')}
              checked={yara}
              disabled={!on.yara}
              onChange={(v) => setPicked((p) => ({ ...p, yara: v }))}
            />
            <Checkbox
              label="Virus scanner (ClamAV)"
              help={
                on.clamav
                  ? 'Uses the signatures of today. Slower than YARA.'
                  : system.data.engines.clamav_address
                    ? 'ClamAV does not answer yet. After it is switched on it loads its signatures for a few minutes.'
                    : off('ClamAV')
              }
              checked={clamav}
              disabled={!on.clamav}
              onChange={(v) => setPicked((p) => ({ ...p, clamav: v }))}
            />
          </div>
          {!yara && !clamav && <Notice>Without YARA and ClamAV this only shows whether every file can still be read{indexed && ' and is unchanged'}.</Notice>}
          {scope !== 'snapshot' && (
            <fieldset className="fieldset">
              <legend>Which backups</legend>
              <div className="segmented">
                <label>
                  <input type="radio" name="which" checked={!all} onChange={() => setAll(false)} />
                  <span>{scope === 'workload' ? 'The newest' : 'The newest of each machine'}</span>
                </label>
                <label>
                  <input type="radio" name="which" checked={all} onChange={() => setAll(true)} />
                  <span>All of them</span>
                </label>
              </div>
              <p className="help">
                {all
                  ? 'Takes long, and downloads a lot from storage in the cloud. With an engine, content that several backups share is read once.'
                  : 'Older backups keep what was found in them so far.'}
              </p>
            </fieldset>
          )}
          <p className="help">It runs beside the scans, also during a pause, and can be stopped under Scans.</p>
        </div>
      )}
    </Dialog>
  );
}

/** A button that starts a check on request. id is 0 for all machines. */
export function CheckButton({
  scope,
  id = 0,
  indexed = true,
  small,
  primary,
  children = 'Check again',
  onStarted,
}: {
  scope: Scope;
  id?: number;
  /** False for a backup that is not part of the history. */
  indexed?: boolean;
  small?: boolean;
  primary?: boolean;
  children?: ReactNode;
  onStarted: () => Promise<unknown> | void;
}) {
  const isAdmin = useIsAdmin();
  const [open, setOpen] = useState(false);
  if (!isAdmin) return null;
  const path = scope === 'all' ? '/checks' : `/${scope}s/${id}/check`;
  return (
    <>
      <Button small={small} variant={primary ? 'primary' : 'default'} onClick={() => setOpen(true)}>
        {children}
      </Button>
      {open && <CheckDialog scope={scope} path={path} indexed={indexed} onClose={() => setOpen(false)} onStarted={onStarted} />}
    </>
  );
}

function Outcome({ check: c }: { check: CheckJob }) {
  const o = outcomeOf(c);
  const { bad = [], matches = [], found = 0, indexed } = c.result;
  const Icon = o.tone === 'ok' ? IconCheck : o.tone === 'bad' ? IconInfected : c.state === 'cancelled' ? IconSkip : IconWarning;
  return (
    <div className={`check-outcome check-${o.tone}`}>
      <p className="check-title">
        <Icon size={16} />
        <strong>{o.title}</strong>
      </p>
      {c.error && <p className="verbatim">{visible(c.error)}</p>}
      {o.notes.map((n) => (
        <p key={n}>{n}</p>
      ))}
      {(matches.length > 0 || bad.length > 0) && (
        <details className="disclosure" open={matches.length > 0}>
          <summary>{matches.length > 0 ? 'What was found' : 'Which files'}</summary>
          <ul className="check-files">
            {matches.map((m) => (
              <li key={`${m.path}\n${m.rule}`}>
                <span className="path">{visible(m.path)}</span>
                <span className="muted">
                  {' '}
                  {m.engine}: {visible(m.rule)}
                  {m.expected ? ', known and expected here' : m.weak && ', worth a look only'}
                </span>
              </li>
            ))}
            {bad.map((p) => (
              <li key={p} className="path">
                {visible(p)}
              </li>
            ))}
          </ul>
        </details>
      )}
      {found > 0 && indexed && (
        <p>
          <Link to={`/findings?workload=${c.workload_id}`}>Show the findings of this machine</Link>
        </p>
      )}
    </div>
  );
}

/** Checks on request: those that wait or run with their progress, the others with what came of them. */
export function CheckList({
  checks,
  progress,
  named,
  onChanged,
}: {
  checks: CheckJob[];
  progress: CheckProgress;
  /** Says which backup each one is about. */
  named?: boolean;
  onChanged: () => Promise<unknown> | void;
}) {
  const isAdmin = useIsAdmin();
  const { busy, run } = useCommand(onChanged);
  const [all, setAll] = useState(false);
  // Whatever is not fine stays in sight, however many ended after it.
  const shown = checks.filter((c, i) => all || i < 5 || (c.finished_at && outcomeOf(c).tone !== 'ok'));
  const open = checks.filter((c) => !c.finished_at).length;
  const before = useRef(open);
  useEffect(() => {
    // What a check found shows in more places than this list.
    if (open < before.current) void onChanged();
    before.current = open;
  });
  return (
    <>
      <ul className="check-list">
        {shown.map((c) => {
          const p = progress[c.id];
          const open = c.state === 'queued' || c.state === 'running';
          return (
            <li key={c.id}>
              <div className="check-head">
                <span>
                  {named && (
                    <>
                      <Link to={`/snapshots/${c.snapshot_id}`} className="strong-link">
                        <span className="name">{visible(c.workload_name)}</span>, <DateTime value={c.taken_at} />
                      </Link>
                      <br />
                    </>
                  )}
                  <span className="muted">
                    {checkedFor(c)}, asked for by {visible(c.requested_by)} <RelativeTime value={c.requested_at} />
                    {c.state === 'done' && (c.result.duration_ms ?? 0) >= 1000 && `, took ${formatDuration(c.result.duration_ms!)}`}
                  </span>
                </span>
                {open && isAdmin && (
                  <Button small busy={busy === `/checks/${c.id}/stop`} onClick={() => run(`/checks/${c.id}/stop`, 'Stopped')}>
                    Stop
                  </Button>
                )}
              </div>
              {c.state === 'running' ? (
                <div className="check-running">
                  <progress max={p?.total || 1} value={p?.total ? p.done : undefined} aria-label="Progress of the check" />
                  <p className="muted">
                    <IconSync size={14} /> {progressText(p)}
                  </p>
                </div>
              ) : c.state === 'queued' ? (
                <p className="muted check-title">
                  <IconClock size={14} /> Waits for its turn
                </p>
              ) : (
                <Outcome check={c} />
              )}
            </li>
          );
        })}
      </ul>
      {shown.length < checks.length && (
        <Button variant="ghost" small onClick={() => setAll(true)}>
          Show {formatNumber(checks.length - shown.length)} more
        </Button>
      )}
    </>
  );
}

/** The buttons that read a machine now, and what holds its backups up otherwise. */
export function MachineActions({ id, auto, scanned, pending, control, onChanged }: { id: number; auto: boolean; scanned: boolean; pending: number; control?: Control; onChanged: () => Promise<unknown> | void }) {
  const isAdmin = useIsAdmin();
  const { busy, run } = useCommand(onChanged);
  const why = !auto ? 'New backups of this machine wait until you scan them.' : control && !control.open && !control.paused && pending > 0 ? `${controlText(control)}.` : '';
  return (
    <div className="stack">
      {isAdmin && (
        <div className="button-row">
          <Button
            busy={!!busy}
            onClick={() =>
              run<{ waiting: number }>(`/workloads/${id}/scan`, (r) =>
                r.waiting > 0 ? `${plural(r.waiting, 'backup')} will be scanned now, and new ones if there are any` : 'Looking for a new backup; it is scanned at once',
              )
            }
          >
            {pending > 0 ? 'Scan what waits now' : 'Look for a new backup'}
          </Button>
          {scanned && <CheckButton scope="workload" id={id} onStarted={onChanged} />}
        </div>
      )}
      {why && (
        <Notice>
          {why} <Link to="/scans">Show the schedule</Link>
        </Notice>
      )}
    </div>
  );
}
