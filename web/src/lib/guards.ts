import type { Drill, Overview, RuleInput, RuleItem } from '../api/types';
import { practiced } from './firstSteps.ts';

export type GuardState = 'on' | 'off' | 'warn';

export const finished = (d: Drill | null) => !!d && !d.error && (d.result.cases?.length ?? 0) > 0;

/** Machines whose practice attack went unnoticed. */
export const blindSpots = (o: Overview) => o.workloads.filter((w) => finished(w.drill) && !w.drill?.result.smallest);

/** What watches the backups, and what to say while it does not. Home and Protection both count from here. */
export function guards(o: Overview, rules: RuleItem[]): { name: string; state: GuardState; text: string }[] {
  const { alerts, engines, guide, heartbeat, summary } = o;
  const guard = (name: string, state: GuardState, problem: string) => ({
    name,
    state,
    text: { on: 'On', off: name === 'Restore' ? 'Never tried' : 'Off', warn: problem }[state],
  });
  const stale = rules.some((r) => r.feed && r.enabled && r.feed_error);
  const late = o.workloads.some((w) => w.overdue);
  return [
    guard(
      'Missing backups',
      summary.source_errors > 0 || late || guide.missing.length > 0 ? 'warn' : 'on',
      summary.source_errors > 0 ? 'No answer' : late ? 'Overdue' : 'No backup',
    ),
    guard('Messages to you', alerts.channels === 0 ? 'off' : alerts.failing > 0 || alerts.arrived === 0 ? 'warn' : 'on', alerts.failing > 0 ? 'Refused' : 'Not confirmed'),
    guard('Restore', practiced(o) ? 'on' : guide.practice ? 'warn' : 'off', guide.practice?.ok ? 'Long ago' : 'Failed'),
    guard('Snaphound itself', !heartbeat.on ? 'off' : heartbeat.trouble || heartbeat.error ? 'warn' : 'on', 'No signal'),
    guard('Ransomware', blindSpots(o).length > 0 ? 'warn' : 'on', 'Missed a test'),
    guard('Known malware', !engines.yara_available || engines.yara_rules === 0 ? 'off' : stale ? 'warn' : 'on', 'Not updated'),
    guard('Virus scanner', engines.clamav_available ? 'on' : engines.clamav_address ? 'warn' : 'off', 'No answer'),
  ];
}

/** Turns downloaded rules on or off. The server keeps their text, which may be larger than it accepts. */
export const feedSwitch = (r: RuleItem, enabled: boolean): RuleInput => ({ kind: r.kind, name: r.name, note: r.note, body: '', enabled });
