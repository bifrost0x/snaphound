import type { Overview } from '../api/types';

export interface FirstStep {
  key: 'connect' | 'read' | 'tell';
  title: string;
  done: boolean;
}

/** The way from an empty instance to one that watches and reports. Each step is read from what the instance already knows. */
export function firstSteps(o: Overview): FirstStep[] {
  return [
    { key: 'connect', title: 'Connect a backup', done: o.summary.sources > 0 },
    { key: 'read', title: 'Let Snaphound read it', done: o.summary.scanned > 0 },
    { key: 'tell', title: 'Choose how it tells you', done: o.alerts.channels > 0 },
  ];
}
