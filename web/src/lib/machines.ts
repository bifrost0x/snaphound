import type { Verdict, Workload } from '../api/types';

const rank: Record<Verdict, number> = { clean: 0, unknown: 1, suspicious: 2, infected: 3 };
const worse = (a: Verdict, b: Verdict) => (rank[a] >= rank[b] ? a : b);
const earlier = (a: string | null, b: string | null) => (a === null || b === null ? null : a < b ? a : b);

/** A machine as people know it. A virtual machine has its disks compared by block as a second workload. */
export interface Machine extends Workload {
  disks?: Workload;
}

/** The files and the disks of a virtual machine as one machine, with the worse result of the two. */
function join(files: Workload, disks: Workload): Machine {
  const both = files.latest_id !== null && disks.latest_id !== null;
  const lead = files.latest_id === null || (both && rank[disks.verdict] > rank[files.verdict]) ? disks : files;
  const n = Math.min(files.recent.length, disks.recent.length);
  return {
    ...files,
    // The name of the disks is the one without an addition.
    name: disks.name,
    disks,
    verdict: both ? worse(files.verdict, disks.verdict) : lead.verdict,
    latest_id: lead.latest_id,
    latest_at: lead.latest_at,
    deletion: lead.deletion,
    told: lead.told,
    canary: lead.canary,
    last_clean_id: both && files.last_clean_at !== earlier(files.last_clean_at, disks.last_clean_at) ? disks.last_clean_id : lead.last_clean_id,
    last_clean_at: both ? earlier(files.last_clean_at, disks.last_clean_at) : lead.last_clean_at,
    open_findings: files.open_findings + disks.open_findings,
    snapshots: files.snapshots + disks.snapshots,
    pending: files.pending + disks.pending,
    overdue: files.overdue || disks.overdue,
    unscanned: files.unscanned ?? disks.unscanned,
    recent: both
      ? files.recent.slice(files.recent.length - n).map((v, i) => worse(v, disks.recent[disks.recent.length - n + i]!))
      : lead.recent,
  };
}

/** The workloads as machines: the two halves of a virtual machine become one entry. */
export function machinesOf(list: Workload[]): Machine[] {
  const byId = new Map(list.map((w) => [w.id, w]));
  const out: Machine[] = [];
  for (const w of list) {
    const twin = w.twin_id === null ? undefined : byId.get(w.twin_id);
    if (!twin) out.push(w);
    else if (w.kind === 'files') out.push(join(w, twin));
  }
  return out;
}

/** Every backup of the machine was removed from where it was kept. */
export const emptied = (w: Workload) => w.snapshots === 0;

export const isBad = (w: Workload) => w.verdict === 'infected' || w.verdict === 'suspicious';

/**
 * Whether a machine still asks for somebody. Findings marked as seen leave
 * the result of its backups as it is and end the alarm.
 */
export const alarms = (w: Workload) => isBad(w) && (w.open_findings > 0 || w.told);
