import { useEffect, useRef, useState, type CSSProperties } from 'react';
import type { Verdict } from '../api/types';
import { formatDayShort, formatNumber, formatTime } from '../lib/format';
import { isBad, looksOf, type Look, type Step } from '../lib/hound';
import { verdictLabel } from '../lib/labels';

const caption: Record<Look, string> = {
  best: 'last clean',
  clean: 'clean',
  suspicious: 'suspicious',
  infected: 'malware',
  unread: 'incomplete',
  waiting: 'waiting',
};

/** What to call a backup on the trail. */
export const captionOf = (r: Step) => (r.state === 'scanning' ? 'scanning' : caption[r.look]);

/** Half the width of the ring around the chosen print; keeps the prints under it. */
const INSET = 20;

/** Where a backup lies on the trail, from 0 at the oldest to 1 at the newest. */
export const placeOf = (i: number, count: number) => (count > 1 ? i / (count - 1) : 1);

interface Mark {
  i: number;
  text: string;
  tone: Look | 'plain';
}

/** The backups worth a date, the most important first. */
function landmarks(steps: Step[]): Mark[] {
  const marks: Mark[] = [];
  const add = (i: number, text: string, tone: Mark['tone']) => {
    if (steps[i] && !marks.some((m) => m.i === i)) marks.push({ i, text, tone });
  };
  add(
    steps.findIndex((r) => r.look === 'best'),
    'last clean',
    'best',
  );
  for (let i = steps.length - 1; i >= 0; i--) {
    const { look, deletion, told, canary } = steps[i]!;
    const before = steps[i - 1]?.look;
    if (isBad(look) && !isBad(before))
      add(
        i,
        look === 'infected' ? 'malware from here' : deletion ? 'files missing from here' : told ? 'reported from here' : canary ? 'canary touched here' : 'encrypted from here',
        look,
      );
    else if (isBad(before) && look === 'clean') add(i, 'clean again', 'best');
  }
  add(0, 'oldest', 'plain');
  const newest = steps[steps.length - 1];
  if (newest) add(steps.length - 1, captionOf(newest), 'plain');
  return marks;
}

/** The dates below the prints, without those that find no room. */
function placed(steps: Step[], width: number) {
  const x = (i: number) => INSET + (width - 2 * INSET) * placeOf(i, steps.length);
  const taken: [number, number][] = [];
  const marks = landmarks(steps);
  return marks.flatMap((m, n) => {
    const r = steps[m.i]!;
    const date = r.shared ? `${formatDayShort(r.taken_at)} ${formatTime(r.taken_at)}` : formatDayShort(r.taken_at);
    const room = Math.max(date.length * 9, m.text.length * 7.6) + 8;
    const at = x(m.i);
    const sides = [
      { from: at - 10, to: at - 10 + room, end: false },
      { from: at + 10 - room, to: at + 10, end: true },
    ];
    // Leaves the room on the right to the next one, such as the start of the trouble.
    const next = marks[n + 1] && x(marks[n + 1]!.i);
    if (next !== undefined && next > at && next - at < room) sides.reverse();
    const free = sides.find((s) => s.from >= 0 && s.to <= width && taken.every(([a, b]) => s.to < a || s.from > b));
    if (!free) return [];
    taken.push([free.from, free.to]);
    return [{ ...m, id: r.id, date, style: free.end ? { right: width - free.to } : { left: free.from } }];
  });
}

function Print({ look }: { look: Look }) {
  if (look === 'waiting') return <circle cx="12" cy="12" r="5" />;
  return (
    <>
      {(look === 'best' || look === 'suspicious') && <circle className="print-ground" cx="12" cy="12" r="15" />}
      {look === 'infected' && <path className="print-ground" d="M12-7L31 12L12 31L-7 12Z" />}
      <path d="M12 12C15.5 12 18.5 15.5 18.5 18.300C18.5 20.5 16.5 21.200 14.800 20.700C12.900 20.200 11.100 20.200 9.200 20.700C7.5 21.200 5.5 20.5 5.5 18.300C5.5 15.5 8.5 12 12 12Z" />
      <ellipse cx="4.2" cy="11.5" rx="2.1" ry="2.9" />
      <ellipse cx="8.9" cy="6.6" rx="2.2" ry="3.2" />
      <ellipse cx="15.1" cy="6.6" rx="2.2" ry="3.2" />
      <ellipse cx="19.8" cy="11.5" rx="2.1" ry="2.9" />
    </>
  );
}

/**
 * The backups of a machine as a trail of paw prints, the oldest on the left.
 * A print is the larger the more changed. The trail is a slider: the ring
 * lies around the backup to go back to.
 */
export function Trail({
  steps,
  at,
  chosen,
  id,
  valueText,
  onSelect,
}: {
  steps: Step[];
  at: number;
  /** Fades what a restore would lose. */
  chosen: boolean;
  id: string;
  valueText: string;
  onSelect: (i: number) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    if (box.current) observer.observe(box.current);
    return () => observer.disconnect();
  }, []);
  const size = Math.min(26, ((width - 2 * INSET) / Math.max(1, steps.length - 1)) * 0.74);
  return (
    <div className="trail" ref={box}>
      <div className="trail-prints">
        {width > 0 &&
          steps.map((r, i) => {
            const share = Math.sqrt(Math.min(1, Math.max(0, r.churn ?? 0)));
            const style: CSSProperties = {
              left: INSET + (width - 2 * INSET) * placeOf(i, steps.length),
              width: size * (0.8 + 0.2 * share),
              rotate: `${i % 2 ? 98 : 82}deg`,
              // The ring needs its print in the middle.
              translate: `-50% calc(-50% + ${i === at || r.look === 'best' ? 0 : i % 2 ? 4 : -4}px)`,
            };
            return (
              <svg
                key={r.id}
                className={`print print-${r.look}${chosen && i > at ? ' is-off' : ''}`}
                viewBox="0 0 24 24"
                style={style}
                aria-hidden="true"
              >
                <Print look={r.look} />
              </svg>
            );
          })}
        {steps.length > 1 && (
          <input
            id={id}
            type="range"
            min={0}
            max={steps.length - 1}
            value={at}
            aria-valuetext={valueText}
            onChange={(e) => onSelect(Number(e.target.value))}
          />
        )}
      </div>
      <div className="trail-dates">
        {width > 0 &&
          placed(steps, width).map((m) => (
            <span key={m.id} style={m.style} className={'right' in m.style ? 'is-end' : undefined}>
              <strong>{m.date}</strong>
              <span className={`tone-${m.tone}`}>{m.text}</span>
            </span>
          ))}
      </div>
    </div>
  );
}

/** The trail in small, for lists. */
export function Dots({ looks, place, label }: { looks: Look[]; place?: number; label?: string }) {
  if (looks.length === 0) return null;
  return (
    <svg
      className="dots"
      viewBox={`0 0 ${looks.length * 12} 14`}
      style={{ width: looks.length * 12 }}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {looks.map((look, i) => (
        <g
          key={i}
          className={`dot dot-${look}${place !== undefined && i > place ? ' is-off' : ''}`}
          transform={`translate(${i * 12 + 6} 7)`}
        >
          {look === 'infected' ? <path d="M0-6L6 0L0 6L-6 0Z" /> : <circle r={look === 'best' || look === 'suspicious' ? 5 : 3} />}
        </g>
      ))}
    </svg>
  );
}

/** The verdicts of the last scans. */
export function VerdictDots({ verdicts }: { verdicts: Verdict[] }) {
  if (verdicts.length === 0) return <span className="muted">No scanned backups yet</span>;
  const counts = new Map<Verdict, number>();
  for (const v of verdicts) counts.set(v, (counts.get(v) ?? 0) + 1);
  const summary = [...counts].map(([v, n]) => `${formatNumber(n)} ${verdictLabel[v].toLowerCase()}`).join(', ');
  const newest = verdictLabel[verdicts[verdicts.length - 1]!].toLowerCase();
  return <Dots looks={looksOf(verdicts)} label={`Last ${verdicts.length} scanned backups: ${summary}. Newest: ${newest}.`} />;
}
