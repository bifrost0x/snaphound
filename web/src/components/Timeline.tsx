import type { Verdict } from '../api/types';
import { formatNumber } from '../lib/format';
import { verdictLabel } from '../lib/labels';

/**
 * Verdicts of recent snapshots, oldest on the left. Height encodes the
 * verdict as well as colour, so the strip can be read without colour vision.
 */
export function TimelineStrip({ verdicts }: { verdicts: Verdict[] }) {
  if (verdicts.length === 0) return <span className="muted">No scanned snapshots yet</span>;
  const counts = new Map<Verdict, number>();
  for (const v of verdicts) counts.set(v, (counts.get(v) ?? 0) + 1);
  const summary = [...counts].map(([v, n]) => `${formatNumber(n)} ${verdictLabel[v].toLowerCase()}`).join(', ');
  const latest = verdicts[verdicts.length - 1]!;
  return (
    <span
      className="strip"
      role="img"
      aria-label={`Last ${verdicts.length} scanned snapshots, oldest to newest: ${summary}. Newest: ${verdictLabel[latest].toLowerCase()}.`}
    >
      {verdicts.map((v, i) => (
        <span key={i} className={`strip-seg seg-${v}`} title={`${i + 1} of ${verdicts.length}: ${verdictLabel[v]}`} />
      ))}
    </span>
  );
}
