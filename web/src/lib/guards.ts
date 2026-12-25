import type { Overview, RuleInput, RuleItem } from '../api/types';

/** What watches the backups, and what to say while it does not. */
export function guards(o: Overview): { name: string; on: boolean; off: string }[] {
  const { alerts, engines, summary } = o;
  return [
    { name: 'Ransomware', on: true, off: '' },
    { name: 'Known malware', on: engines.yara_available && engines.yara_rules > 0, off: 'Off' },
    { name: 'Virus scanner', on: engines.clamav_available, off: engines.clamav_address ? 'No answer' : 'Off' },
    { name: 'Missing backups', on: summary.source_errors === 0, off: 'No answer' },
    { name: 'Messages to you', on: alerts.channels > 0 && alerts.failing === 0, off: alerts.channels > 0 ? 'Refused' : 'Off' },
  ];
}

/** Turns downloaded rules on or off. The server keeps their text, which may be larger than it accepts. */
export const feedSwitch = (r: RuleItem, enabled: boolean): RuleInput => ({ kind: r.kind, name: r.name, note: r.note, body: '', enabled });
