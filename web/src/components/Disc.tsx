import { useMemo } from 'react';
import type { Verdict } from '../api/types';
import { formatNumber } from '../lib/format';
import { verdictLabel } from '../lib/labels';
import { coreLook, looksOf, outline, ringPath, ringRadii, type Look } from '../lib/rings';

const EDGE = 100;

/** A workload at a glance: one ring per backup, the newest at the edge. */
export function Disc({
  looks,
  churn,
  seed,
  label,
  peel,
  className = 'disc-small',
}: {
  looks: Look[];
  churn?: (number | null)[];
  seed: number;
  /** Without one the drawing is hidden from assistive technology. */
  label?: string;
  /** Index of the newest ring that is still drawn in full. */
  peel?: number;
  className?: string;
}) {
  const key = looks.join() + (churn?.join() ?? '');
  const paths = useMemo(() => {
    const shape = outline(seed);
    const radii = ringRadii(churn ?? looks.map(() => 0), EDGE * 0.14, EDGE);
    return { core: ringPath(shape, EDGE * 0.14, EDGE, 40), rings: radii.map((r) => ringPath(shape, r.to, EDGE)) };
    // The key covers both lists by value.
  }, [key, seed]);
  return (
    <svg
      className={className}
      viewBox="-102 -102 204 204"
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {looks.length === 0 && <path className="ring ring-waiting" d={ringPath(outline(seed), 96, EDGE, 80)} />}
      {paths.rings
        .map((d, i) => (
          <path key={i} className={`ring ring-${looks[i]}${i % 2 ? ' is-odd' : ''}${peel !== undefined && i > peel ? ' is-off' : ''}`} d={d} />
        ))
        .reverse()}
      {looks.length > 0 && <path className={`ring ring-${coreLook(looks[0]!)}`} d={paths.core} />}
    </svg>
  );
}

/** The verdicts of the last scans as a disc. */
export function VerdictDisc({ verdicts, seed }: { verdicts: Verdict[]; seed: number }) {
  if (verdicts.length === 0) return <span className="muted">No scanned snapshots yet</span>;
  const counts = new Map<Verdict, number>();
  for (const v of verdicts) counts.set(v, (counts.get(v) ?? 0) + 1);
  const summary = [...counts].map(([v, n]) => `${formatNumber(n)} ${verdictLabel[v].toLowerCase()}`).join(', ');
  const newest = verdictLabel[verdicts[verdicts.length - 1]!].toLowerCase();
  return <Disc looks={looksOf(verdicts)} seed={seed} label={`Last ${verdicts.length} scanned snapshots: ${summary}. Newest: ${newest}.`} />;
}
