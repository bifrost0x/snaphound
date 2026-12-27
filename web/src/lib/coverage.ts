import type { Workload } from '../api/types';

export type Seen = 'all' | 'part' | 'none';

/** How far an engine got: with nothing left that it could check it has seen all. */
export const seenOf = (seen: number, open: number): Seen => (open === 0 ? 'all' : seen === 0 ? 'none' : 'part');

/** On how many machines ClamAV has seen the newest backup completely, out of those whose files are read. */
export function scannedMachines(list: Workload[]): { done: number; of: number } {
  const read = list.filter((w) => w.coverage);
  return { done: read.filter((w) => w.coverage!.clamav_open === 0).length, of: read.length };
}
