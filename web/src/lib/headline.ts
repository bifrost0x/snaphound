import type { Overview } from '../api/types';
import { alarms, emptied, isBad, machinesOf } from './machines.ts';

/** The state of all machines in one sentence. */
export function headline(o: Overview): string {
  const list = machinesOf(o.workloads);
  const workloads = list.length;
  const alarming = list.filter(alarms).length;
  const seen = list.filter((w) => isBad(w) && !alarms(w)).length;
  const empty = list.filter(emptied).length;
  const waiting = list.filter((w) => w.latest_id === null && !emptied(w)).length;
  const incomplete = list.filter((w) => w.latest_id !== null && w.verdict === 'unknown').length;
  if (o.summary.sources === 0) return 'No backups connected yet';
  if (workloads === 0) return 'No machines found yet';
  if (empty === workloads) return workloads === 1 ? 'Your machine has no backup left' : 'No machine has a backup left';
  if (waiting + empty === workloads) return 'Waiting for the first scan results';
  if (incomplete === workloads)
    return workloads === 1 ? 'Your machine could not be read completely' : 'No machine could be read completely';
  const late = list.filter((w) => w.overdue).length;
  const rest = [
    seen > 0 && `, ${seen} with findings you have seen`,
    incomplete > 0 && `, ${incomplete} incomplete`,
    waiting > 0 && `, ${waiting} not scanned yet`,
    empty > 0 && `, ${empty} without a backup left`,
    late > 0 && `, ${late} without a new backup`,
  ]
    .filter(Boolean)
    .join('');
  if (alarming > 0) {
    return workloads === 1
      ? 'Your machine needs attention'
      : `${alarming} of ${workloads} machines need${alarming === 1 ? 's' : ''} attention${rest}`;
  }
  if (rest) return `${workloads - incomplete - waiting - empty - seen} of ${workloads} machines are clean${rest}`;
  return workloads === 1 ? 'Your backups are clean' : `${workloads === 2 ? 'Both' : `All ${workloads}`} machines are clean`;
}
