import { useState } from 'react';
import { api, errorText } from '../api/client';
import type { Overview } from '../api/types';
import { firstSteps, nextStep, settled } from '../lib/firstSteps';
import { useFeedback } from './Dialog';
import { IconTick } from './icons';
import { Button, ButtonLink } from './ui';

/**
 * What an administrator should do next, on Home: one step at a time with its
 * reason, until each is done or marked as not needed.
 */
export function FirstSteps({ overview, onChanged }: { overview: Overview; onChanged: () => Promise<void> }) {
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const steps = firstSteps(overview);
  const next = nextStep(steps);
  if (!next || next.key === 'backup') return null;

  const skip = async () => {
    setBusy(true);
    try {
      await api.put(`/guide/steps/${next.key}`, { skip: true });
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <section className="next-step" aria-labelledby="next-step-title">
      <div className="next-step-text">
        <h2 id="next-step-title">Next: {next.title.charAt(0).toLowerCase() + next.title.slice(1)}</h2>
        <p>{next.why}</p>
      </div>
      <div className="button-row">
        <ButtonLink to={`/start?step=${next.key}`} variant="primary">
          {next.action}
        </ButtonLink>
        <Button variant="ghost" busy={busy} onClick={skip}>
          Not needed
        </Button>
      </div>
      <ol className="next-step-all" aria-label="Setup">
        {steps.map((s) => (
          <li key={s.key} className={settled(s) ? 'is-done' : s === next ? 'is-next' : undefined} aria-current={s === next ? 'step' : undefined}>
            {settled(s) && <IconTick size={16} />}
            {s.name}
            {settled(s) && <span className="visually-hidden">{s.done ? ' (done)' : ' (not needed)'}</span>}
          </li>
        ))}
      </ol>
    </section>
  );
}
