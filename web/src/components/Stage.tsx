import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Night, Workload } from '../api/types';
import { daysSince, formatDay, formatDayShort, formatNumber, formatTime, plural } from '../lib/format';
import { stateLabel, verdictLabel } from '../lib/labels';
import { coreLook, outline, radiusAt, ringPath, ringRadii, ringsOf, type Ring } from '../lib/rings';
import { Dialog } from './Dialog';
import { RestoreCommand } from './RestoreCommand';
import { visible } from './text';
import { Button, ButtonLink, RelativeTime } from './ui';

const EDGE = 318;
const CORE = EDGE * 0.13;

const isBad = (r: Ring | undefined) => r?.look === 'suspicious' || r?.look === 'infected';
const caption: Record<Ring['look'], string> = {
  best: 'last clean',
  clean: 'clean',
  suspicious: 'suspicious',
  infected: 'malware',
  unread: 'incomplete',
  waiting: 'waiting',
};

/** The day of a backup, with the time if there is another ring for that day. */
const when = (r: Ring) => (r.shared ? `${formatDay(r.taken_at)}, ${formatTime(r.taken_at)}` : formatDay(r.taken_at));

/** The backups worth a date: the last clean one, the newest, and where trouble began or ended. */
function landmarks(rings: Ring[]): number[] {
  const newest = rings.length - 1;
  const best = rings.findIndex((r) => r.look === 'best');
  const turns = rings.flatMap((r, i) => (i > 0 && isBad(r) !== isBad(rings[i - 1]) ? [i] : [])).reverse();
  const picked = new Set<number>();
  for (const i of [best, newest, ...turns]) if (i >= 0 && picked.size < 4) picked.add(i);
  return [...picked].sort((a, b) => a - b);
}

function Trunk({ rings, seed, selected, onSelect }: { rings: Ring[]; seed: number; selected: number; onSelect: (i: number) => void }) {
  const key = rings.map((r) => `${r.id}${r.look}${r.churn}`).join();
  const drawing = useMemo(() => {
    const shape = outline(seed);
    const radii = ringRadii(
      rings.map((r) => r.churn),
      CORE,
      EDGE,
    );
    const marks = landmarks(rings);
    return {
      core: [CORE, CORE * 0.6, CORE * 0.3, CORE * 0.1].map((r) => ringPath(shape, r, EDGE, 60)),
      rings: radii.map(({ from, to }, i) => {
        const lines = Math.min(6, Math.max(0, Math.round((to - from) / 6) - 1));
        return {
          edge: ringPath(shape, to, EDGE),
          grain: Array.from({ length: lines }, (_, n) =>
            ringPath((a) => shape(a) + 0.006 * Math.sin(a * (9 + (i % 7)) + n), from + ((to - from) * (n + 1)) / (lines + 1), EDGE),
          ).join(''),
        };
      }),
      marks: marks.map((i, n) => {
        const share = marks.length > 1 ? n / (marks.length - 1) : 0.5;
        const angle = -0.62 + share * 1.24;
        const r = radiusAt(shape, (radii[i]!.from + radii[i]!.to) / 2, EDGE, angle);
        return { i, x: r * Math.cos(angle), y: r * Math.sin(angle), row: -190 + share * 380 };
      }),
    };
    // The key covers everything that is drawn.
  }, [key, seed]);

  const first = rings[0];
  const newest = rings[rings.length - 1];
  const best = rings.find((r) => r.look === 'best');
  const label =
    first && newest
      ? `${plural(rings.length, 'backup')} drawn as rings, from ${formatDay(first.taken_at)} in the centre to ${formatDay(newest.taken_at)} at the edge. ${best ? `Last clean: ${formatDay(best.taken_at)}.` : 'None of them is known to be clean.'}`
      : 'No backup yet';
  return (
    <svg className="trunk" viewBox="-322 -322 768 644" role="img" aria-label={label}>
      {rings.length === 0 && <path className="ring ring-waiting" d={ringPath(outline(seed), 300, EDGE)} />}
      {drawing.rings
        .map((d, i) => {
          const r = rings[i]!;
          return (
            <g key={r.id} className={i > selected ? 'layer is-off' : 'layer'} onClick={() => onSelect(i)}>
              <title>{`${when(r)}: ${caption[r.look]}`}</title>
              <path className={`ring ring-${r.look}${i % 2 ? ' is-odd' : ''}`} d={d.edge} />
              {d.grain && <path className={`grain grain-${r.look}`} d={d.grain} />}
            </g>
          );
        })
        .reverse()}
      {first && (
        <>
          <path className={`ring ring-${coreLook(first.look)}`} d={drawing.core[0]} />
          <path className={`grain grain-${coreLook(first.look)}`} d={drawing.core.slice(1).join('')} />
        </>
      )}
      {drawing.marks.map(({ i, x, y, row }) => {
        const r = rings[i]!;
        return (
          <g key={r.id} className="landmark">
            <path d={`M${x} ${y}L318 ${row}H332`} />
            <circle cx={x} cy={y} r="4.500" />
            <text x="339" y={row + 5}>
              {formatDayShort(r.taken_at)}
              {r.shared && ` ${formatTime(r.taken_at)}`}
              <tspan x="339" dy="1.35em" className={`tone-${r.look}`}>
                {caption[r.look]}
              </tspan>
            </text>
          </g>
        );
      })}
    </svg>
  );
}

/** What the rings say, in a headline and one sentence. */
function story(w: Workload, rings: Ring[]): { tone: 'ok' | 'bad' | 'none'; title: string; text: string } {
  const name = visible(w.name);
  const scanned = rings.filter((r) => r.look !== 'waiting');
  const newest = scanned[scanned.length - 1];
  const best = rings.find((r) => r.look === 'best');
  const back = best
    ? `Go back to ${when(best)}. It is the last clean backup of ${name}.`
    : 'There is no clean one among the backups scanned so far.';

  if (w.latest_id === null || !newest) {
    return { tone: 'none', title: 'Not scanned yet', text: `The verdict on ${name} follows after the first scan.` };
  }
  if (w.verdict === 'infected' || w.verdict === 'suspicious') {
    let start = scanned.length;
    while (start > 0 && scanned[start - 1]!.look !== 'clean' && scanned[start - 1]!.look !== 'best') start--;
    while (start < scanned.length && !isBad(scanned[start])) start++;
    // Without an earlier backup in view the beginning is not known.
    const since = start > 0 && scanned[start] ? ` since ${when(scanned[start]!)}` : '';
    return { tone: 'bad', title: `${w.verdict === 'infected' ? 'Malware' : 'Looks encrypted'}${since}`, text: back };
  }
  if (w.verdict === 'unknown') {
    return { tone: 'none', title: 'Not fully read', text: `Parts of the newest backup could not be read or checked. ${best ? back : ''}` };
  }
  const lastBad = scanned.findLastIndex(isBad);
  if (lastBad >= 0 && scanned[lastBad + 1]) {
    let from = lastBad;
    while (from > 0 && isBad(scanned[from - 1])) from--;
    const what = scanned[lastBad]!.look === 'infected' ? 'Malware was' : 'Signs of encryption were';
    const when =
      from === lastBad
        ? `in the backup of ${formatDay(scanned[from]!.taken_at)}`
        : `in the backups from ${formatDay(scanned[from]!.taken_at)} to ${formatDay(scanned[lastBad]!.taken_at)}`;
    return { tone: 'ok', title: `Clean again since ${formatDay(scanned[lastBad + 1]!.taken_at)}`, text: `${what} ${when}. The newest one is clean.` };
  }
  return {
    tone: 'ok',
    title: `Clean through ${formatDay(w.latest_at ?? newest.taken_at)}`,
    text: scanned.every((r) => r.look === 'clean' || r.look === 'best')
      ? `Nothing was found in the ${scanned.length === 1 ? 'only backup' : `last ${plural(scanned.length, 'backup')}`} of ${name}.`
      : `Nothing was found in the newest backup of ${name}.`,
  };
}

/**
 * The backups of one workload as the rings of a trunk. Going back in time
 * peels off the newer ones and shows what a restore would bring and lose.
 */
export function Stage({
  workload: w,
  nights,
  heading: Heading = 'h2',
  named,
  children,
}: {
  workload: Workload;
  nights: Night[];
  heading?: 'h1' | 'h2';
  /** Shows which workload this is, where the page does not say so already. */
  named?: boolean;
  children?: ReactNode;
}) {
  const rings = useMemo(() => ringsOf(w, nights), [w, nights]);
  const best = rings.findIndex((r) => r.look === 'best');
  const start = best >= 0 ? best : rings.length - 1;
  // The choice is kept by backup, because new ones arrive while the page is open.
  const [chosen, setChosen] = useState<number | null>(null);
  const [restoring, setRestoring] = useState<Ring | null>(null);
  useEffect(() => setChosen(null), [w.id]);

  const found = chosen === null ? -1 : rings.findIndex((r) => r.id === chosen);
  const at = found >= 0 ? found : start;
  const ring = rings[at];
  const { tone, title, text } = story(w, rings);
  const select = (i: number) => setChosen(rings[i]?.id ?? null);
  const clean = ring && (ring.look === 'clean' || ring.look === 'best');
  const unit = w.kind === 'image' ? 'block' : 'file';

  return (
    <section className="stage">
      <div className="stage-trunk">
        <Trunk rings={rings} seed={w.id} selected={found >= 0 ? at : rings.length - 1} onSelect={select} />
      </div>
      <div className="stage-text">
        {named && (
          <p className={`stage-name tone-${tone}`}>
            <Link to={`/workloads/${w.id}`}>{visible(w.name)}</Link>
            <span>{w.latest_id === null ? 'Waiting' : verdictLabel[w.verdict]}</span>
          </p>
        )}
        <Heading className="stage-title">{title}</Heading>
        <p className="stage-lead">{text}</p>
        {ring && w.latest_id !== null && (
          <>
            <div className="button-row">
              {best >= 0 && (
                <Button variant="primary" disabled={!clean || ring.gone} onClick={() => setRestoring(ring)}>
                  Restore {when(ring)}
                </Button>
              )}
              <ButtonLink to={`/snapshots/${ring.id}`}>Open this backup</ButtonLink>
              {w.open_findings > 0 && <ButtonLink to={`/findings?workload=${w.id}`}>{plural(w.open_findings, 'finding')}</ButtonLink>}
            </div>
            <div className="goback">
              {rings.length > 1 && (
                <>
                  <label htmlFor={`goback-${w.id}`}>
                    Go back to <output htmlFor={`goback-${w.id}`}>{when(ring)}</output>
                  </label>
                  <input
                    id={`goback-${w.id}`}
                    type="range"
                    min={0}
                    max={rings.length - 1}
                    value={at}
                    aria-valuetext={`${when(ring)}, ${caption[ring.look]}`}
                    onChange={(e) => select(Number(e.target.value))}
                  />
                </>
              )}
              <dl>
                <div>
                  <dt>verdict</dt>
                  <dd className={isBad(ring) ? 'tone-bad' : undefined}>
                    {ring.state === 'scanned' ? verdictLabel[ring.verdict] : stateLabel[ring.state]}
                  </dd>
                </div>
                <div>
                  <dt>{unit}s in it</dt>
                  <dd>{formatNumber(ring.files)}</dd>
                </div>
                <div>
                  <dt>of changes missing</dt>
                  <dd>{plural(daysSince(ring.taken_at), 'day')}</dd>
                </div>
              </dl>
              {ring.gone && <p className="text-warning">This backup is no longer in the repository and cannot be restored.</p>}
            </div>
          </>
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
      </div>
      {restoring && (
        <Dialog title={`Restore ${when(restoring)}`} onClose={() => setRestoring(null)}>
          <RestoreCommand snapshotId={restoring.id} />
        </Dialog>
      )}
    </section>
  );
}
