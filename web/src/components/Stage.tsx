import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Night, Workload } from '../api/types';
import { daysSince, formatDay, formatTime, plural } from '../lib/format';
import { stateLabel, verdictLabel } from '../lib/labels';
import { isBad, trailOf, type Step } from '../lib/hound';
import { Dialog } from './Dialog';
import { Hound, moodOf } from './Hound';
import { Scene, type Tone } from './Scene';
import { RestoreCommand } from './RestoreCommand';
import { captionOf, placeOf, Trail } from './Trail';
import { visibleText } from './text';
import { Button, ButtonLink, RelativeTime } from './ui';

/** The day of a backup, with the time if there is another backup on that day. */
const when = (r: Step) => (r.shared ? `${formatDay(r.taken_at)}, ${formatTime(r.taken_at)}` : formatDay(r.taken_at));

/** What the trail says, in a headline and one sentence. */
function story(w: Workload, steps: Step[]): { tone: Tone; title: string; text: string } {
  const name = visibleText(w.name);
  // A path as a name would fill the window; the sentence below still has it.
  const short = name.length > 28 ? 'This machine' : name;
  const scanned = steps.filter((r) => r.look !== 'waiting');
  const newest = scanned[scanned.length - 1];
  const best = steps.find((r) => r.look === 'best');
  const back = best
    ? `Go back to ${when(best)}. It is the last clean backup of ${name}.`
    : 'There is no clean one among the backups scanned so far.';

  if ((w.latest_id === null || !newest) && w.unscanned?.state === 'skipped') {
    return {
      tone: 'none',
      title: `${short} is listed, not read`,
      text: `Snaphound cannot read the backups of ${name}. It still tells you when one is missing or of an unusual size.`,
    };
  }
  if (w.snapshots === 0) {
    return {
      tone: 'none',
      title: `${short} has no backup left`,
      text: `Every backup of ${name} was removed from where it was kept. Snaphound shows what is there, so its findings went with them.`,
    };
  }
  if (w.latest_id === null || !newest) {
    return { tone: 'none', title: `${short} is not scanned yet`, text: `The result for ${name} follows after the first scan.` };
  }
  if (w.verdict === 'infected' || w.verdict === 'suspicious') {
    let start = scanned.length;
    while (start > 0 && scanned[start - 1]!.look !== 'clean' && scanned[start - 1]!.look !== 'best') start--;
    while (start < scanned.length && !isBad(scanned[start]!.look)) start++;
    // Without an earlier backup in view the beginning is not known.
    const since = start > 0 && scanned[start] ? ` ${w.deletion || w.canary ? 'on' : 'since'} ${when(scanned[start]!)}` : '';
    const infected = w.verdict === 'infected';
    const what = infected
      ? short === name
        ? `Malware in ${name}`
        : 'Malware'
      : w.deletion
        ? `${short} lost many files`
        : w.told
          ? `${short} is reported as compromised`
          : w.canary
            ? `A canary file of ${short === name ? name : 'this machine'} was touched`
            : `${short} looks encrypted`;
    return { tone: 'bad', title: `${what}${since}`, text: back };
  }
  // While others wait the newest that was read is not the newest there is.
  const last = w.pending > 0 ? 'last scanned' : 'newest';
  if (w.verdict === 'unknown') {
    return {
      tone: 'none',
      title: `${short} was not fully read`,
      text: `Parts of the ${last} backup of ${name} could not be read or checked. ${best ? back : ''}`,
    };
  }
  const lastBad = scanned.findLastIndex((r) => isBad(r.look));
  if (lastBad >= 0 && scanned[lastBad + 1]) {
    let from = lastBad;
    while (from > 0 && isBad(scanned[from - 1]!.look)) from--;
    const what = scanned[lastBad]!.look === 'infected' ? 'Malware was' : 'Suspicious changes were';
    const when =
      from === lastBad
        ? `in the backup of ${formatDay(scanned[from]!.taken_at)}`
        : `in the backups from ${formatDay(scanned[from]!.taken_at)} to ${formatDay(scanned[lastBad]!.taken_at)}`;
    return {
      tone: 'ok',
      title: `${short} is clean again since ${formatDay(scanned[lastBad + 1]!.taken_at)}`,
      text: `${what} ${when}. The ${last} one is clean.`,
    };
  }
  return {
    tone: 'ok',
    title: `${short} is clean`,
    text: scanned.every((r) => r.look === 'clean' || r.look === 'best')
      ? `Nothing was found in the ${scanned.length === 1 ? 'only backup' : `last ${plural(scanned.length, w.pending > 0 ? 'scanned backup' : 'backup')}`} of ${name}.`
      : `Nothing was found in the ${last} backup of ${name}.`,
  };
}

/**
 * The hound on the trail of one workload's backups. It stands at the one to go
 * back to; choosing another shows what a restore would bring and lose.
 */
export function Stage({
  workload: w,
  nights,
  breadcrumb,
  note,
}: {
  workload: Workload;
  nights: Night[];
  /** The way back, on the page of the workload itself. */
  breadcrumb?: ReactNode;
  note?: ReactNode;
}) {
  const steps = useMemo(() => trailOf(w, nights), [w, nights]);
  const best = steps.findIndex((r) => r.look === 'best');
  const start = best >= 0 ? best : steps.length - 1;
  // The choice is kept by backup, because new ones arrive while the page is open.
  const [chosen, setChosen] = useState<number | null>(null);
  const [restoring, setRestoring] = useState<Step | null>(null);
  useEffect(() => setChosen(null), [w.id]);

  const found = chosen === null ? -1 : steps.findIndex((r) => r.id === chosen);
  const at = found >= 0 ? found : start;
  const step = steps[at];
  const told = story(w, steps);
  // Findings marked as seen leave the backups as they are and end the alarm.
  const seen = told.tone === 'bad' && w.open_findings === 0 && !w.told;
  const tone = seen ? 'none' : told.tone;
  const title = seen ? `${told.title}, marked as seen` : told.title;
  const { text } = told;
  const select = (i: number) => setChosen(steps[i]?.id ?? null);
  const clean = step && (step.look === 'clean' || step.look === 'best');
  const unit = w.kind === 'image' ? 'block' : 'file';
  const lost = step ? daysSince(step.taken_at) : 0;

  const reading = steps.some((r) => r.state === 'scanning');

  return (
    <section className="stage">
      <Scene tone={tone}>
        <div className="stage-head">
          <div className="stage-text">
            {breadcrumb && (
              <nav className="breadcrumb" aria-label="Breadcrumb">
                {breadcrumb}
              </nav>
            )}
            <h1 className="stage-title">{title}</h1>
            <p className="stage-lead">{text}</p>
            {note && <p className="stage-note">{note}</p>}
          </div>
          {step && w.latest_id !== null && (
            <div className="button-row">
              {best >= 0 && (
                <Button variant={tone === 'bad' ? 'primary' : 'default'} disabled={!clean || step.gone} onClick={() => setRestoring(step)}>
                  Restore {when(step)}
                </Button>
              )}
              {!breadcrumb ? (
                <ButtonLink to={`/workloads/${w.id}`}>All backups of it</ButtonLink>
              ) : (
                <ButtonLink to={`/snapshots/${step.id}`}>Open this backup</ButtonLink>
              )}
              {w.open_findings > 0 && <ButtonLink to={`/findings?workload=${w.id}`}>What happened</ButtonLink>}
            </div>
          )}
        </div>
        <div className="hound-ground">
          <Hound
            className="hound-stage"
            place={placeOf(at, steps.length)}
            mood={moodOf(reading, tone)}
            collar={clean ? 'ok' : step && isBad(step.look) ? 'bad' : 'none'}
          />
        </div>
      </Scene>
      {step && w.latest_id !== null && (
        <div className="goback">
          <label htmlFor={`goback-${w.id}`}>
            <span className="name">{visibleText(w.name)}: </span>
            {steps.length > 1 ? 'go back to' : 'only backup'} <output htmlFor={`goback-${w.id}`}>{when(step)}</output>
          </label>
          <Trail
            id={`goback-${w.id}`}
            steps={steps}
            at={at}
            chosen={found >= 0}
            valueText={`${when(step)}, ${captionOf(step)}`}
            onSelect={select}
          />
          <p className="goback-sum">
            {step.state !== 'scanned' ? (
              <>This backup has no result yet: {stateLabel[step.state].toLowerCase()}.</>
            ) : (
              <>
                This backup is <strong className={isBad(step.look) ? 'tone-bad' : clean ? 'tone-ok' : undefined}>{verdictLabel[step.verdict].toLowerCase()}</strong>
                {step.files !== null && ` and holds ${plural(step.files, unit)}`}.{' '}
                {!clean
                  ? 'Do not restore it.'
                  : lost === 0
                    ? 'It is from today, so restoring it loses next to nothing.'
                    : `Restoring it loses ${plural(lost, 'day')} of changes.`}
              </>
            )}
          </p>
          {step.gone && <p className="text-warning">This backup is no longer in the repository and cannot be restored.</p>}
        </div>
      )}
      {(w.overdue || w.unscanned || w.pending > 0 || w.last_clean_until) && (
        <ul className="stage-notes">
          {w.last_clean_until && (
            <li className="text-warning">
              <strong>
                The last clean backup will probably be deleted <RelativeTime value={w.last_clean_until} />.
              </strong>{' '}
              Stop the clean-up of old backups in your backup program.
            </li>
          )}
          {w.overdue && (
            <li className="text-warning">
              No new backup since <RelativeTime value={w.newest_at} />. One should have arrived by now.
            </li>
          )}
          {w.unscanned && (
            <li className="text-warning">
              <Link to={`/snapshots/${w.unscanned.id}`}>The newest backup</Link> could not be scanned.
            </li>
          )}
          {w.scanning > 0 && <li className="muted">{plural(w.scanning, 'backup')} being scanned</li>}
          {w.pending > w.scanning && <li className="muted">{plural(w.pending - w.scanning, 'backup')} waiting for a scan</li>}
        </ul>
      )}
      {restoring && (
        <Dialog title={`Restore ${when(restoring)}`} onClose={() => setRestoring(null)}>
          <RestoreCommand snapshotId={restoring.id} image={w.kind === 'image'} />
        </Dialog>
      )}
    </section>
  );
}
