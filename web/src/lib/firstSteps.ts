import type { Overview } from '../api/types';
import { machinesOf } from './machines.ts';

export type StepKey = 'backup' | 'tell' | 'malware' | 'machines' | 'self' | 'practice';

export interface FirstStep {
  key: StepKey;
  /** One word for the list of all steps. */
  name: string;
  /** What there is to do. */
  title: string;
  /** Why it matters, for whoever has not done it. */
  why: string;
  /** What the button says that leads there. */
  action: string;
  done: boolean;
  /** Somebody said that it is not needed here. */
  skipped: boolean;
  /** It cannot be done yet. */
  waiting: boolean;
}

/** After this time a practice restore says little about today. */
export const PRACTICE_DAYS = 180;

export const practiced = (o: Overview, now = Date.now()) =>
  !!o.guide.practice?.ok && now - Date.parse(o.guide.practice.at) < PRACTICE_DAYS * 86_400_000;

/** The way from an empty instance to one that watches, reports and has shown that a restore works. */
export function firstSteps(o: Overview, now = Date.now()): FirstStep[] {
  const { alerts, engines, guide, heartbeat, summary, workloads } = o;
  const names: Record<StepKey, string> = {
    backup: 'Backups',
    tell: 'Messages',
    malware: 'Malware',
    machines: 'Machines',
    self: 'Monitor',
    practice: 'Restore',
  };
  const step = (key: StepKey, title: string, why: string, action: string, done: boolean, waiting = false): FirstStep => ({
    key,
    name: names[key],
    title,
    why,
    action,
    done,
    waiting: waiting && !done,
    skipped: !done && guide.skipped.includes(key),
  });
  return [
    step('backup', 'Connect a backup', 'Snaphound reads it and never changes it.', 'Connect a backup', summary.sources > 0),
    alerts.channels > 0
      ? step(
          'tell',
          'Get told right away',
          'A channel is set up. Nobody has confirmed yet that its messages arrive.',
          'Check that they arrive',
          alerts.arrived > 0,
        )
      : step(
          'tell',
          'Get told right away',
          'Without it you learn about a bad backup only by opening this page, maybe weeks later, when the clean ones are gone.',
          'Set up messages',
          false,
        ),
    step(
      'malware',
      'Look for known malware',
      'Encryption and missing files are noticed without it. This finds the malware that is still waiting in a backup.',
      'Choose the scanners',
      engines.yara_rules > 0 || engines.clamav_address !== '',
    ),
    step(
      'machines',
      'Say which machines belong here',
      'A machine without any backup shows up nowhere. With a list, you are told when one is missing.',
      'Check the list',
      guide.expected > 0,
      workloads.length === 0,
    ),
    step(
      'self',
      'Have Snaphound watched too',
      'If this server stops, its messages stop as well, and that looks like a quiet week.',
      'Set up the signal',
      heartbeat.on,
    ),
    step(
      'practice',
      'Restore one file',
      guide.practice && !guide.practice.ok
        ? 'The last file could not be opened. Try again until it works.'
        : guide.practice
          ? 'The last time was more than half a year ago.'
          : 'It takes a minute and shows that you get at your files when it counts.',
      'Try it now',
      practiced(o, now),
      !machinesOf(workloads).some((w) => w.verdict === 'clean' && w.latest_id !== null),
    ),
  ];
}

export const settled = (s: FirstStep) => s.done || s.skipped;

/** The first step somebody can take now. */
export const nextStep = (steps: FirstStep[]) => steps.find((s) => !settled(s) && !s.waiting);
