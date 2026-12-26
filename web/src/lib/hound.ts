import type { Night, Snapshot, Verdict, Workload } from '../api/types';
import { formatDate } from './format.ts';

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
      told: false,
      canary: false,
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

/** An alarm raises the score of its own backup at least to this. */
const ALARM = 50;

/**
 * Where the trouble of a suspicious backup without an alarm of its own began:
 * null if that is not in the list, undefined if the backup carries none over.
 * The list starts with the newest.
 */
export function carriedFrom(list: Snapshot[], i: number): Snapshot | null | undefined {
  const own = (sn: Snapshot) => (sn.verdict === 'suspicious' || sn.verdict === 'infected') && sn.score >= ALARM;
  const sn = list[i];
  if (!sn || sn.verdict !== 'suspicious' || own(sn)) return undefined;
  return list.slice(i + 1).find(own) ?? null;
}

export const isBad = (look: Look | undefined) => look === 'suspicious' || look === 'infected';

const isClean = (sn: Snapshot) => sn.state === 'scanned' && sn.verdict === 'clean' && !sn.gone;

/**
 * The list in rows and runs. The newest of a row of clean backups stays, the
 * older ones behind it fold into one line from four on.
 */
export function foldClean(list: Snapshot[]): { from: number; to: number; folded: boolean }[] {
  const out: { from: number; to: number; folded: boolean }[] = [];
  for (let i = 0; i < list.length; ) {
    let end = i + 1;
    if (isClean(list[i]!)) while (end < list.length && isClean(list[end]!)) end++;
    out.push({ from: i, to: i + 1, folded: false });
    if (end - i > 4) out.push({ from: i + 1, to: end, folded: true });
    else for (let k = i + 1; k < end; k++) out.push({ from: k, to: k + 1, folded: false });
    i = end;
  }
  return out;
}
