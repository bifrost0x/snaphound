import type { Night, Verdict, Workload } from '../api/types';
import { formatDate } from './format';

/** How a backup is drawn. The one to go back to stands out from the clean ones. */
export type Look = 'clean' | 'best' | 'suspicious' | 'infected' | 'unread' | 'waiting';

/** One backup on the trail. */
export interface Step extends Night {
  look: Look;
  /** Another backup has the same date, so that only the time tells them apart. */
  shared: boolean;
}

/** The name of the reader's time zone, which the server needs to split backups into days. */
export const timezone = () => encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC');

function look(n: Night, best: number | null): Look {
  if (n.id === best) return 'best';
  if (n.state === 'pending' || n.state === 'scanning') return 'waiting';
  if (n.state !== 'scanned' || n.verdict === 'unknown') return 'unread';
  return n.verdict;
}

/**
 * The backups of a workload from the oldest to the newest. The last clean one
 * is always among them, even if it is older than the rest or shares its day
 * with a worse one.
 */
export function trailOf(w: Workload, nights: Night[]): Step[] {
  const list = [...nights];
  if (w.last_clean_id !== null && w.last_clean_at && !list.some((n) => n.id === w.last_clean_id)) {
    list.push({
      id: w.last_clean_id,
      taken_at: w.last_clean_at,
      count: 1,
      state: 'scanned',
      verdict: 'clean',
      churn: null,
      files: null,
      gone: false,
      deletion: false,
    });
    list.sort((a, b) => Date.parse(a.taken_at) - Date.parse(b.taken_at));
  }
  const day = (n: Night | undefined) => n && formatDate(n.taken_at);
  return list.map((n, i) => ({ ...n, look: look(n, w.last_clean_id), shared: day(n) === day(list[i - 1]) || day(n) === day(list[i + 1]) }));
}

export function looksOf(verdicts: Verdict[]): Look[] {
  const best = verdicts.lastIndexOf('clean');
  return verdicts.map((v, i) => (i === best ? 'best' : v === 'unknown' ? 'unread' : v));
}

export const isBad = (look: Look | undefined) => look === 'suspicious' || look === 'infected';
