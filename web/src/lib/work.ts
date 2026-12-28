import type { Activity, Overview } from '../api/types';

export interface Work {
  /** Snapshots read so far, and all that are known. */
  done: number;
  total: number;
  waiting: number;
  /** What is being read at this moment. */
  now: Activity[];
}

/** What Snaphound is busy with, or null while it has nothing to read. What waits for the schedule does not count. */
export function workOf(o: Overview): Work | null {
  const { scanned, scanning, held } = o.summary;
  const pending = o.summary.pending - held;
  if (scanning + pending === 0) return null;
  return {
    done: scanned,
    total: scanned + scanning + pending,
    waiting: pending,
    now: o.activity.filter((a) => a.state === 'scanning'),
  };
}

const doing: Record<string, string> = {
  sync: 'looking for new backups',
  scan: 'reading a backup',
  recheck: 'reading the files of findings again',
  documents: 'reading documents for sensitive data',
  catchup: 'checking stored backups for malware',
  check: 'checking backups again on request',
  hunt: 'searching all backups',
  drill: 'testing whether an attack would be noticed',
  readtest: 'testing a restore',
  rules: 'loading rules',
};

/** What Snaphound does right now in words, empty while it rests. */
export function doingNow(kinds: string[]): string {
  const text = kinds.map((k) => doing[k]).filter(Boolean).join(', ');
  return text && `${text[0]!.toUpperCase()}${text.slice(1)}`;
}
