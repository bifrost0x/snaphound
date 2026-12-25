import type { Overview } from '../api/types';

/** The state of all machines in one sentence. */
export function headline(o: Overview): string {
  const { workloads, verdicts } = o.summary;
  const alarming = (verdicts.infected ?? 0) + (verdicts.suspicious ?? 0);
  const waiting = o.workloads.filter((w) => w.latest_id === null).length;
  const incomplete = (verdicts.unknown ?? 0) - waiting;
  if (o.summary.sources === 0) return 'No backups connected yet';
  if (workloads === 0) return 'No machines found yet';
  if (waiting === workloads) return 'Waiting for the first scan results';
  if (incomplete === workloads)
    return workloads === 1 ? 'Your machine could not be read completely' : 'No machine could be read completely';
  const late = o.workloads.filter((w) => w.overdue).length;
  const rest = [
    incomplete > 0 && `, ${incomplete} incomplete`,
    waiting > 0 && `, ${waiting} not scanned yet`,
    late > 0 && `, ${late} without a new backup`,
  ]
    .filter(Boolean)
    .join('');
  if (alarming > 0) {
    return workloads === 1
      ? 'Your machine needs attention'
      : `${alarming} of ${workloads} machines need${alarming === 1 ? 's' : ''} attention${rest}`;
  }
  if (rest) return `${workloads - incomplete - waiting} of ${workloads} machines are clean${rest}`;
  return workloads === 1 ? 'Your backups are clean' : `${workloads === 2 ? 'Both' : `All ${workloads}`} machines are clean`;
}
