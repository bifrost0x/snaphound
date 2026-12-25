import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Night, Workload } from '../api/types';
import { daysSince, formatDay, formatDayShort, formatNumber, formatTime, plural } from '../lib/format';
import { stateLabel, verdictLabel } from '../lib/labels';
import { isBad, stripesOf, type Figure, type Stripe } from '../lib/hound';
import { Dialog } from './Dialog';
import { Hound } from './Hound';
import { Scene } from './Scene';
import { RestoreCommand } from './RestoreCommand';
import { visibleText } from './text';
import { Button, ButtonLink, RelativeTime } from './ui';

const caption: Record<Stripe['look'], string> = {
  best: 'last clean',
  clean: 'clean',
  suspicious: 'suspicious',
  infected: 'malware',
  unread: 'incomplete',
  waiting: 'waiting',
};

/** The day of a backup, with the time if there is another stripe for that day. */
const when = (r: Stripe) => (r.shared ? `${formatDay(r.taken_at)}, ${formatTime(r.taken_at)}` : formatDay(r.taken_at));

interface Mark {
  i: number;
  text: string;
  tone: Stripe['look'] | 'plain';
}

/** The backups worth a date, the most important first. */
function landmarks(stripes: Stripe[]): Mark[] {
  const marks: Mark[] = [];
  const add = (i: number, text: string, tone: Mark['tone']) => {
    if (stripes[i] && !marks.some((m) => m.i === i)) marks.push({ i, text, tone });
  };
  add(
    stripes.findIndex((r) => r.look === 'best'),
    'last clean',
    'best',
  );
  for (let i = stripes.length - 1; i >= 0; i--) {
    const { look } = stripes[i]!;
    const before = stripes[i - 1]?.look;
    if (isBad(look) && !isBad(before)) add(i, look === 'infected' ? 'malware from here' : 'encrypted from here', look);
    else if (isBad(before) && look === 'clean') add(i, 'clean again', 'best');
  }
  add(0, 'oldest', 'plain');
  add(stripes.length - 1, caption[stripes[stripes.length - 1]?.look ?? 'waiting'], 'plain');
  return marks;
}

/** Writes the dates above the back and leaves out those that find no room. */
function Landmarks({ stripes, figure }: { stripes: Stripe[]; figure: Figure }) {
  const taken: [number, number][] = [];
  const marks = landmarks(stripes);
  const placed = marks.flatMap((m, n) => {
    const r = stripes[m.i]!;
    const { x, y } = figure.stripes[m.i]!;
    const date = r.shared ? `${formatDayShort(r.taken_at)} ${formatTime(r.taken_at)}` : formatDayShort(r.taken_at);
    const width = Math.max(date.length * 9.5, m.text.length * 8.5) + 16;
    const sides: [number, number, number][] = [
      [x - 4, x + width, 10],
      [x - width, x + 4, -10],
    ];
    // Leaves the room on the right to the next one, such as the start of the trouble.
    const next = marks[n + 1] && figure.stripes[marks[n + 1]!.i]!.x;
    if (next !== undefined && next > x && next - x < width) sides.reverse();
    const free = sides.find(([from, to]) => from >= 0 && to <= Math.max(1320, figure.width) && taken.every(([a, b]) => to < a || from > b));
    if (!free) return [];
    taken.push([free[0], free[1]]);
    return [{ ...m, id: r.id, x, y, date, shift: free[2] }];
  });
  return placed.map((m) => (
    <g key={m.id} className="landmark">
      <path d={`M${m.x} ${m.y}V-66`} />
      <circle cx={m.x} cy={m.y} r="5" />
      <text x={m.x + m.shift} y="-52" textAnchor={m.shift < 0 ? 'end' : 'start'}>
        {m.date}
        <tspan x={m.x + m.shift} dy="1.25em" className={`tone-${m.tone}`}>
          {m.text}
        </tspan>
      </text>
    </g>
  ));
}

function describe(stripes: Stripe[]): string {
  const first = stripes[0];
  const newest = stripes[stripes.length - 1];
  if (!first || !newest) return 'A hound without stripes: no backup yet';
  const best = stripes.find((r) => r.look === 'best');
  return `${plural(stripes.length, 'backup')} drawn as the stripes of a hound, from ${formatDay(first.taken_at)} at the tail to ${formatDay(newest.taken_at)} at the head. ${best ? `The collar marks the last clean one, ${formatDay(best.taken_at)}.` : 'None of them is known to be clean.'}`;
}

/** What the coat says, in a headline and one sentence. */
function story(w: Workload, stripes: Stripe[], named = false): { tone: 'ok' | 'bad' | 'none'; title: string; text: string } {
  const name = visibleText(w.name);
  // A path as a name would fill the window; the sentence below still has it.
  const short = name.length > 28 ? 'This machine' : name;
  const scanned = stripes.filter((r) => r.look !== 'waiting');
  const newest = scanned[scanned.length - 1];
  const best = stripes.find((r) => r.look === 'best');
  const back = best
    ? `Go back to ${when(best)}. It is the last clean backup of ${name}.`
    : 'There is no clean one among the backups scanned so far.';

  if (w.latest_id === null || !newest) {
    return {
      tone: 'none',
      title: named ? `${short} is not scanned yet` : 'Not scanned yet',
      text: `The verdict on ${name} follows after the first scan.`,
    };
  }
  if (w.verdict === 'infected' || w.verdict === 'suspicious') {
    let start = scanned.length;
    while (start > 0 && scanned[start - 1]!.look !== 'clean' && scanned[start - 1]!.look !== 'best') start--;
    while (start < scanned.length && !isBad(scanned[start]!.look)) start++;
    // Without an earlier backup in view the beginning is not known.
    const since = start > 0 && scanned[start] ? ` since ${when(scanned[start]!)}` : '';
    const infected = w.verdict === 'infected';
    const what = named
      ? infected
        ? short === name
          ? `Malware in ${name}`
          : 'Malware'
        : `${short} looks encrypted`
      : infected
        ? 'Malware'
        : 'Looks encrypted';
    return { tone: 'bad', title: `${what}${since}`, text: back };
  }
  if (w.verdict === 'unknown') {
    return {
      tone: 'none',
      title: named ? `${short} was not fully read` : 'Not fully read',
      text: `Parts of the newest backup${named ? ` of ${name}` : ''} could not be read or checked. ${best ? back : ''}`,
    };
  }
  const lastBad = scanned.findLastIndex((r) => isBad(r.look));
  if (lastBad >= 0 && scanned[lastBad + 1]) {
    let from = lastBad;
    while (from > 0 && isBad(scanned[from - 1]!.look)) from--;
    const what = scanned[lastBad]!.look === 'infected' ? 'Malware was' : 'Signs of encryption were';
    const when =
      from === lastBad
        ? `in the backup of ${formatDay(scanned[from]!.taken_at)}`
        : `in the backups from ${formatDay(scanned[from]!.taken_at)} to ${formatDay(scanned[lastBad]!.taken_at)}`;
    return {
      tone: 'ok',
      title: `${named ? `${short} is clean` : 'Clean'} again since ${formatDay(scanned[lastBad + 1]!.taken_at)}`,
      text: `${what} ${when}. The newest one is clean.`,
    };
  }
  return {
    tone: 'ok',
    title: named ? `${short} is clean` : `Clean through ${formatDay(w.latest_at ?? newest.taken_at)}`,
    text: scanned.every((r) => r.look === 'clean' || r.look === 'best')
      ? `Nothing was found in the ${scanned.length === 1 ? 'only backup' : `last ${plural(scanned.length, 'backup')}`} of ${name}.`
      : `Nothing was found in the newest backup of ${name}.`,
  };
}

/**
 * The backups of one workload as the coat of a hound. Going back in time
 * fades the newer ones and shows what a restore would bring and lose.
 */
export function Stage({
  workload: w,
  nights,
  heading: Heading = 'h2',
  named,
  overall,
  children,
}: {
  workload: Workload;
  nights: Night[];
  heading?: 'h1' | 'h2';
  /** Shows which workload this is, where the page does not say so already. */
  named?: boolean;
  /** Said instead while this workload raises no alarm, for an answer that covers all of them. */
  overall?: { title: string; clean: boolean };
  children?: ReactNode;
}) {
  const stripes = useMemo(() => stripesOf(w, nights), [w, nights]);
  const best = stripes.findIndex((r) => r.look === 'best');
  const start = best >= 0 ? best : stripes.length - 1;
  // The choice is kept by backup, because new ones arrive while the page is open.
  const [chosen, setChosen] = useState<number | null>(null);
  const [restoring, setRestoring] = useState<Stripe | null>(null);
  useEffect(() => setChosen(null), [w.id]);

  const found = chosen === null ? -1 : stripes.findIndex((r) => r.id === chosen);
  const at = found >= 0 ? found : start;
  const stripe = stripes[at];
  const { tone, title, text } = story(w, stripes, named);
  const calm = overall && tone !== 'bad';
  const select = (i: number) => setChosen(stripes[i]?.id ?? null);
  const clean = stripe && (stripe.look === 'clean' || stripe.look === 'best');
  const unit = w.kind === 'image' ? 'block' : 'file';

  return (
    <section className="stage">
      <Scene tone={!named ? undefined : calm ? (overall.clean ? 'ok' : 'none') : tone} busy={stripes.some((r) => r.state === 'scanning')}>
        <div className="stage-head">
          <div className="stage-text">
            <Heading className="stage-title">{calm ? overall.title : title}</Heading>
            <p className="stage-lead">{text}</p>
          </div>
          {stripe && w.latest_id !== null && (
            <div className="button-row">
              {best >= 0 && (
                <Button variant="primary" disabled={!clean || stripe.gone} onClick={() => setRestoring(stripe)}>
                  Restore {when(stripe)}
                </Button>
              )}
              {named ? (
                <ButtonLink to={`/workloads/${w.id}`}>All backups of it</ButtonLink>
              ) : (
                <ButtonLink to={`/snapshots/${stripe.id}`}>Open this backup</ButtonLink>
              )}
              {w.open_findings > 0 && (
                <ButtonLink to={`/findings?workload=${w.id}`}>{named ? 'What happened' : plural(w.open_findings, 'finding')}</ButtonLink>
              )}
            </div>
          )}
        </div>
        <Hound
          className="hound-stage"
          detailed
          looks={stripes.map((r) => r.look)}
          churn={stripes.map((r) => r.churn)}
          faded={found >= 0 ? at : undefined}
          label={describe(stripes)}
          titles={stripes.map((r) => `${when(r)}: ${caption[r.look]}`)}
          onSelect={select}
        >
          {(figure) => <Landmarks stripes={stripes} figure={figure} />}
        </Hound>
      </Scene>
      {stripe && w.latest_id !== null && (
        <div className="goback">
          {stripes.length > 1 && (
            <div className="goback-slider">
              <label htmlFor={`goback-${w.id}`}>
                Go back to <output htmlFor={`goback-${w.id}`}>{when(stripe)}</output>
              </label>
              <input
                id={`goback-${w.id}`}
                type="range"
                min={0}
                max={stripes.length - 1}
                value={at}
                aria-valuetext={`${when(stripe)}, ${caption[stripe.look]}`}
                onChange={(e) => select(Number(e.target.value))}
              />
            </div>
          )}
          <dl>
            <div>
              <dt>verdict</dt>
              <dd className={isBad(stripe.look) ? 'tone-bad' : undefined}>
                {stripe.state === 'scanned' ? verdictLabel[stripe.verdict] : stateLabel[stripe.state]}
              </dd>
            </div>
            <div>
              <dt>{unit}s in it</dt>
              <dd>{formatNumber(stripe.files)}</dd>
            </div>
            <div>
              <dt>of changes you would lose</dt>
              <dd>{plural(daysSince(stripe.taken_at), 'day')}</dd>
            </div>
          </dl>
          {stripe.gone && <p className="text-warning">This backup is no longer in the repository and cannot be restored.</p>}
        </div>
      )}
      {(w.overdue || w.unscanned || w.pending > 0) && (
        <ul className="stage-notes">
          {w.overdue && (
            <li className="text-warning">
              No new backup since <RelativeTime value={w.newest_at} />. One should have arrived by now.
            </li>
          )}
          {w.unscanned && (
            <li className="text-warning">
              <Link to={`/snapshots/${w.unscanned.id}`}>The newest snapshot</Link> could not be scanned.
            </li>
          )}
          {w.pending > 0 && <li className="muted">{plural(w.pending, 'snapshot')} waiting for a scan</li>}
        </ul>
      )}
      {children}
      {restoring && (
        <Dialog title={`Restore ${when(restoring)}`} onClose={() => setRestoring(null)}>
          <RestoreCommand snapshotId={restoring.id} image={w.kind === 'image'} />
        </Dialog>
      )}
    </section>
  );
}
