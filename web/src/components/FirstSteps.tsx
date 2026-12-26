import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { Overview } from '../api/types';
import { firstSteps, type FirstStep } from '../lib/firstSteps';
import { formatNumber, plural } from '../lib/format';
import { IconTick } from './icons';
import { Button, ButtonLink } from './ui';

const HIDDEN = 'snaphound-first-steps';

const kinds = [
  ['pbs', 'Proxmox Backup Server'],
  ['vzdump', 'Proxmox VE dumps'],
  ['dir', 'Folders and snapshots'],
  ['restic', 'restic'],
  ['borg', 'Borg'],
  ['kopia', 'Kopia'],
] as const;

function Body({ step, current, overview: o }: { step: FirstStep; current: boolean; overview: Overview }) {
  const { summary } = o;
  if (step.key === 'connect') {
    if (step.done) return <p>{plural(summary.sources, 'backup')} connected.</p>;
    return (
      <>
        <p>Snaphound only reads. It never changes or deletes a backup. What do you back up with?</p>
        <ul className="first-kinds">
          {kinds.map(([id, title]) => (
            <li key={id}>
              <Link to={`/sources/new?kind=${id}`}>{title}</Link>
            </li>
          ))}
        </ul>
        <p>
          Backups on this server are found without typing: <Link to="/sources/new">look for them</Link>.
        </p>
      </>
    );
  }
  if (step.key === 'read') {
    if (step.done && summary.pending + summary.scanning === 0) return <p>{plural(summary.scanned, 'snapshot')} read.</p>;
    if (!current && !step.done) return <p>The first scan reads everything and takes the longest. Later ones only read what changed.</p>;
    return (
      <>
        <p role="status">
          {summary.snapshots === 0
            ? 'Looking for snapshots in the connected backup.'
            : `${formatNumber(summary.scanned)} of ${plural(summary.snapshots, 'snapshot')} read. The first scan reads everything and takes the longest.`}
        </p>
        <p>
          Nothing to do here. The <Link to="/workloads">machines</Link> appear as they are found, each with its last clean backup.
        </p>
      </>
    );
  }
  if (step.done) return <p>{plural(o.alerts.channels, 'channel')} for messages.</p>;
  return (
    <>
      <p>An alarm nobody sees helps nobody. Add e-mail, ntfy, Gotify, Telegram, WhatsApp or a webhook, and send a test message.</p>
      {current && (
        <div className="button-row">
          <ButtonLink to="/settings/notifications" variant="primary">
            Add a channel
          </ButtonLink>
        </div>
      )}
    </>
  );
}

/**
 * The introduction on Home for an administrator: three steps, ticked off as
 * the instance gets there. It goes away once all are done or when hidden.
 */
export function FirstSteps({ overview }: { overview: Overview }) {
  const [hidden, setHidden] = useState(() => {
    try {
      return localStorage.getItem(HIDDEN) === 'hidden';
    } catch {
      return false; // storage can be blocked by browser policy
    }
  });
  const steps = firstSteps(overview);
  const done = steps.filter((s) => s.done).length;
  if (hidden || done === steps.length) return null;
  const next = steps.find((s) => !s.done);
  const started = done > 0;
  return (
    <section className="first-steps" aria-labelledby="first-steps-title">
      <div className="first-steps-head">
        <h2 id="first-steps-title">{started ? `First steps: ${done} of ${steps.length} done` : 'Welcome. Three steps to the first answer'}</h2>
        {started && (
          <Button
            small
            variant="ghost"
            onClick={() => {
              try {
                localStorage.setItem(HIDDEN, 'hidden');
              } catch {
                // Hidden until the page is loaded again.
              }
              setHidden(true);
            }}
          >
            Hide
          </Button>
        )}
      </div>
      <ol>
        {steps.map((s, i) => (
          <li key={s.key} className={s.done ? 'is-done' : s === next ? 'is-next' : undefined} aria-current={s === next ? 'step' : undefined}>
            <span className="first-mark" aria-hidden="true">
              {s.done ? <IconTick size={20} /> : i + 1}
            </span>
            <div className="first-body">
              <h3>
                {s.title}
                {s.done && <span className="visually-hidden"> (done)</span>}
              </h3>
              <Body step={s} current={s === next} overview={overview} />
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
