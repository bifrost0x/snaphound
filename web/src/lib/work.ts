import type { Activity, Overview } from '../api/types';

export interface Work {
  /** Snapshots read so far, and all that are known. */
  done: number;
  total: number;
  waiting: number;
  /** What is being read at this moment. */
  now: Activity[];
}

/** What Snaphound is busy with, or null while it has nothing to read. */
export function workOf(o: Overview): Work | null {
  const { scanned, scanning, pending } = o.summary;
  if (scanning + pending === 0) return null;
  return {
    done: scanned,
    total: scanned + scanning + pending,
    waiting: pending,
    now: o.activity.filter((a) => a.state === 'scanning'),
  };
}
