import { useId, useMemo, type ReactNode } from 'react';
import type { Verdict } from '../api/types';
import { formatNumber } from '../lib/format';
import { figure, isBad, looksOf, type Figure, type Look } from '../lib/hound';
import { verdictLabel } from '../lib/labels';

/** Points to the right; the origin is where it joins the neck. */
function Head({ ear }: { ear: number }) {
  return (
    <>
      <path
        className="hound-fur"
        d="M-46 34C-62-8-40-58 8-64C40-67 62-52 80-34C112-28 146-22 168-12C184-4 184 18 170 28C140 44 96 48 62 48C30 62-20 66-46 34Z"
      />
      <path className="hound-shade" d="M66 47C98 47 140 43 168 28C160 46 118 60 82 58Z" />
      <path className="hound-nose" d="M150-19C166-26 188-16 188-2C188 10 176 14 168 8C160 2 152-8 150-19Z" />
      <path className="hound-line" d="M78 25C108 30 140 26 160 15M42-43Q56-50 68-40" />
      <ellipse className="hound-eye" cx="56" cy="-24" rx="7.5" ry="8.500" />
      <circle className="hound-glint" cx="58.5" cy="-27" r="2.300" />
      <g transform={`rotate(${ear} -4 -46)`}>
        <path className="hound-ear" d="M-10-54C18-58 28-34 26-4C24 36 18 78-8 84C-36 88-48 52-42 16C-38-16-34-48-10-54Z" />
        <path className="hound-line" d="M-10-36C6-20 6 30-8 62M-24-14C-20 10-22 36-22 54" />
      </g>
    </>
  );
}

/**
 * The backups of a workload as the coat of a hound: a stripe for each, the
 * oldest at the rump and the newest at the head. The collar is the last clean one.
 */
export function Hound({
  looks,
  churn,
  label,
  faded,
  detailed,
  className = 'hound-small',
  onSelect,
  titles,
  children,
}: {
  looks: Look[];
  churn?: (number | null)[];
  /** Without one the drawing is hidden from assistive technology. */
  label?: string;
  /** Index of the newest stripe that is still drawn in full. */
  faded?: number;
  /** Draws hairs and leaves room for dates above the back. */
  detailed?: boolean;
  className?: string;
  onSelect?: (i: number) => void;
  titles?: string[];
  children?: (figure: Figure) => ReactNode;
}) {
  const clip = useId();
  const scanned = looks.filter((l) => l !== 'waiting');
  const pointing = isBad(scanned[scanned.length - 1]);
  const key = `${looks.length} ${pointing} ${churn?.join() ?? ''}`;
  // The key covers the churn by value.
  const drawing = useMemo(() => figure(churn ?? looks.map(() => 0), pointing), [key]);
  const coat = (i: number) => {
    const look = looks[i];
    return `stripe stripe-${look ?? 'waiting'}${i % 2 ? ' is-odd' : ''}${faded !== undefined && i > faded ? ' is-off' : ''}`;
  };
  const top = detailed ? -96 : -28;
  return (
    <svg
      className={`hound ${className}`}
      viewBox={`0 ${top} ${detailed ? Math.max(1320, drawing.width) : drawing.width} ${394 - top}`}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <path className="hound-tail" d={drawing.tail} />
      {drawing.farLegs.map((d) => (
        <path key={d} className="hound-shade" d={d} />
      ))}
      {drawing.nearLegs.map(({ d, stripe }) => (
        // The collar does not reach down to the paws.
        <g key={d} className={coat(stripe).replace('stripe-best', 'stripe-clean').replace(' is-odd', '')}>
          <path className="coat" d={d} />
        </g>
      ))}
      <clipPath id={clip}>
        <path d={drawing.body} />
      </clipPath>
      <g clipPath={`url(#${clip})`}>
        <path className={looks.length ? 'hound-fur' : 'hound-blank'} d={drawing.body} />
        {drawing.stripes.map((s, i) => (
          <g key={i} className={coat(i)} onClick={onSelect && (() => onSelect(i))}>
            {titles && <title>{titles[i]}</title>}
            <path className="coat" d={s.coat} />
            {detailed && <path className="edge" d={s.edges} />}
            {detailed && <path className="hairs" d={s.hairs} />}
          </g>
        ))}
      </g>
      <g transform={`translate(${drawing.head.x} ${drawing.head.y}) rotate(${drawing.head.tilt})`}>
        <g className="hound-head">
          <Head ear={drawing.head.ear} />
        </g>
      </g>
      {children?.(drawing)}
    </svg>
  );
}

/** The verdicts of the last scans as a hound. */
export function VerdictHound({ verdicts }: { verdicts: Verdict[] }) {
  if (verdicts.length === 0) return <span className="muted">No scanned snapshots yet</span>;
  const counts = new Map<Verdict, number>();
  for (const v of verdicts) counts.set(v, (counts.get(v) ?? 0) + 1);
  const summary = [...counts].map(([v, n]) => `${formatNumber(n)} ${verdictLabel[v].toLowerCase()}`).join(', ');
  const newest = verdictLabel[verdicts[verdicts.length - 1]!].toLowerCase();
  return <Hound looks={looksOf(verdicts)} label={`Last ${verdicts.length} scanned snapshots: ${summary}. Newest: ${newest}.`} />;
}
