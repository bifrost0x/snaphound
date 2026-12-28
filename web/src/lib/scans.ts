import type { CheckJob, Control, EngineStatus, ScanWindow, Waiting } from '../api/types';
import { formatDateTime, formatNumber, formatTime, plural } from './format.ts';

/** The days of the week as they are listed, Monday first, with the number the server uses. */
export const weekdays: [number, string][] = [
  [1, 'Mon'],
  [2, 'Tue'],
  [3, 'Wed'],
  [4, 'Thu'],
  [5, 'Fri'],
  [6, 'Sat'],
  [0, 'Sun'],
];

export function windowText(w: ScanWindow): string {
  const days = weekdays.filter(([n]) => w.days.includes(n));
  const which =
    days.length === 7 ? 'every day' : days.length === 5 && !w.days.includes(0) && !w.days.includes(6) ? 'Monday to Friday' : days.map(([, name]) => name).join(', ');
  const zone = w.zone === Intl.DateTimeFormat().resolvedOptions().timeZone ? '' : ` (${w.zone})`;
  return (w.from === w.to ? `${which}, all day` : `${which}, ${w.from} to ${w.to}`) + zone;
}

const sameDay = (a: string, now: number) => new Date(a).toDateString() === new Date(now).toDateString();

/** A moment ahead: only the time if it is today. */
export const whenText = (iso: string, now = Date.now()) => (sameDay(iso, now) ? formatTime(iso) : formatDateTime(iso));

/** How long a pause lasts. */
export const pauseText = (c: Control, now = Date.now()) => (c.paused_until ? `until ${whenText(c.paused_until, now)}` : 'until somebody resumes');

/** When new backups are read, in one sentence. */
export function controlText(c: Control, now = Date.now()): string {
  if (c.paused) return `Paused ${pauseText(c, now)}`;
  if (!c.window) return 'New backups are read as soon as they are found';
  const hours = `New backups are read ${windowText(c.window)}`;
  return c.open ? `${hours}. That is now` : `${hours}. Next at ${c.next ? whenText(c.next, now) : 'an unknown time'}`;
}

/** Why a backup in the queue has not been read yet. */
export function waitText(w: Waiting, c: Control, now = Date.now()): string {
  if (w.source_problem === 'switched off') return 'Its source is switched off';
  if (w.source_problem) return 'Its source does not answer';
  if (w.retry_at) return `Tried again at ${whenText(w.retry_at, now)}`;
  if (w.asked) return 'Next in line';
  if (!w.auto) return 'Waits until you scan it';
  if (c.open) return 'In the queue';
  return c.next ? `Waits until ${whenText(c.next, now)}` : 'Waits until the pause ends';
}

/** What a check looks or looked for. */
export function checkedFor(c: { yara: boolean; clamav: boolean }): string {
  return c.yara && c.clamav ? 'YARA and ClamAV' : c.yara ? 'YARA' : c.clamav ? 'ClamAV' : 'Read without an engine';
}

export interface Outcome {
  tone: 'ok' | 'warn' | 'bad';
  title: string;
  /** Everything a reader has to know about it, one sentence each. */
  notes: string[];
}

/** What came of a check that has ended. Nothing is called fine that was not looked at. */
export function outcomeOf(c: CheckJob): Outcome {
  const r = c.result;
  const { done = 0, too_large = 0, missed = 0, unreadable = 0, changed = 0, unread = 0, recovered = 0, found = 0, serious = 0 } = r;
  const notes: string[] = [];
  const engines = c.yara || c.clamav;
  if (recovered > 0) notes.push(`${plural(recovered, 'file')} the scan could not read ${recovered === 1 ? 'was' : 'were'} read now and judged.`);
  if (unreadable > 0) notes.push(`${plural(unreadable, 'file')} could not be read as the scan saw ${unreadable === 1 ? 'it' : 'them'}.`);
  if (changed > 0) notes.push(`${plural(changed, 'file')} no longer ${changed === 1 ? 'holds' : 'hold'} what the scan saw. The storage may be damaged.`);
  if (unread > 0) notes.push(`${plural(unread, 'file')} could not be read by the scan either and ${unread === 1 ? 'stays' : 'stay'} unchecked.`);
  if (missed > 0) notes.push(`${plural(missed, 'file')} ${missed === 1 ? 'was' : 'were'} not fully checked by an engine.`);
  if (too_large > 0) notes.push(`${plural(too_large, 'file')} ${too_large === 1 ? 'is' : 'are'} too large ${engines ? 'for the engines' : 'to be read'}.`);
  if (c.state === 'done' && r.indexed === false) {
    notes.push('This backup was never compared with others, so nobody knows whether its files were encrypted.');
  }
  const what = `${plural(done, 'file')} ${engines ? 'checked' : 'read'}`;
  const hits = r.indexed === false ? plural(found, 'match', 'matches') : plural(found, 'new finding');
  // Outside the history a match may be weak or expected; findings have their own list to say so.
  const hit = r.indexed === false && serious === 0 ? 'warn' : 'bad';
  if (c.state === 'failed') return { tone: found > 0 ? hit : 'warn', title: found > 0 ? `The check failed after ${hits}` : 'The check failed', notes };
  if (c.state === 'cancelled') return { tone: found > 0 ? hit : 'warn', title: found > 0 ? `Stopped after ${hits}` : `Stopped after ${plural(done, 'file')}`, notes };
  if (found > 0) return { tone: hit, title: `${hits} in ${plural(done, 'file')}`, notes };
  if (unreadable + changed + unread + missed > 0) return { tone: 'warn', title: `${what}, some were not`, notes };
  const good = r.indexed === false ? (engines ? 'nothing found' : 'none is on a hash list') : engines ? 'nothing new found' : 'all as the scan saw them';
  return { tone: 'ok', title: `${what}, ${good}`, notes };
}

/** Which engines can be picked for a check. */
export const enginesOn = (e: EngineStatus) => ({ yara: e.yara_available && e.yara_rules > 0, clamav: e.clamav_available });

export function progressText(p: { done: number; total: number } | undefined): string {
  if (!p || p.total === 0) return 'Reading the list of files';
  return `${formatNumber(p.done)} of ${plural(p.total, 'file')}`;
}
