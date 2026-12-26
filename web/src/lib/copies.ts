import type { Workload } from '../api/types';
import { formatDay, plural } from './format.ts';
import { verdictLabel } from './labels.ts';

/** What another copy of a machine's backups is worth, next to the one in view. */
export interface CopyNote {
  workload: Workload;
  /** False if the copy is behind, worse, or not read yet. */
  ok: boolean;
  lines: string[];
}

const DAY = 86_400_000;
const bad = (w: Workload) => w.verdict === 'suspicious' || w.verdict === 'infected';

/**
 * The other sources that back up the same machine, compared with this one. A
 * machine is the same if it has the same name; upper and lower case do not matter.
 */
export function copiesOf(w: Workload, all: Workload[]): CopyNote[] {
  const name = w.name.toLowerCase();
  return all
    .filter((c) => c.id !== w.id && c.source_id !== w.source_id && c.name.toLowerCase() === name)
    .map((c) => {
      const lines: string[] = [];
      let ok = true;
      if (!c.newest_at || !w.newest_at) {
        if (!c.newest_at) {
          lines.push('No backup there yet.');
          ok = false;
        }
      } else {
        // A copy made after the backup is behind by up to one round.
        const slack = Math.max(c.every_sec, w.every_sec, 86_400) * 1000;
        const lag = Date.parse(w.newest_at) - Date.parse(c.newest_at);
        const days = Math.max(1, Math.round(Math.abs(lag) / DAY));
        if (lag > slack) {
          lines.push(`${plural(days, 'day')} behind: its newest backup is of ${formatDay(c.newest_at)}.`);
          ok = false;
        } else if (lag < -slack) {
          lines.push(`${plural(days, 'day')} ahead: its newest backup is of ${formatDay(c.newest_at)}.`);
        } else {
          lines.push('As current as this one.');
        }
      }
      if (c.latest_id === null) {
        if (c.newest_at) lines.push('Not scanned yet.');
        ok = false;
      } else if (c.verdict !== w.verdict) {
        lines.push(`${verdictLabel[c.verdict]} there, ${verdictLabel[w.verdict].toLowerCase()} here.`);
        if (c.verdict !== 'clean') ok = false;
      } else if (c.verdict !== 'clean') {
        lines.push(`${verdictLabel[c.verdict]} there too.`);
        ok = false;
      }
      if (bad(w) && c.last_clean_at && (!w.last_clean_at || c.last_clean_at > w.last_clean_at)) {
        lines.push(`Its last clean backup is newer than the one here: ${formatDay(c.last_clean_at)}.`);
      } else if (bad(w) && !c.last_clean_at && c.latest_id !== null) {
        lines.push('No clean backup there either.');
      }
      return { workload: c, ok, lines };
    });
}
