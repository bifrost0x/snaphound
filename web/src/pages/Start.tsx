import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, Navigate, useSearchParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Channel, Expected, Overview, PracticeFile, RuleItem } from '../api/types';
import { ChannelSetup } from '../components/ChannelForm';
import { useFeedback } from '../components/Dialog';
import { Hound, type Mood } from '../components/Hound';
import { IconCheck, IconUnknown, IconWarning } from '../components/icons';
import { Land } from '../components/Scene';
import { AlarmStrip, Wordmark } from '../components/Shell';
import { PathText, visible, visibleText } from '../components/text';
import { Async, Button, ButtonLink, DateTime, Notice, TextArea } from '../components/ui';
import { firstSteps, nextStep, settled, type FirstStep, type StepKey } from '../lib/firstSteps';
import { formatBytes, formatNumber, plural } from '../lib/format';
import { guards } from '../lib/guards';
import { machinesOf } from '../lib/machines';
import { useIsAdmin } from '../lib/session';
import { SetupPath } from '../lib/setupPath';
import { useApi, type ApiState } from '../lib/useApi';
import { Connecting, intro } from './Connect';
import { ClamGuard, MalwareGuard, SelfGuard } from './Protection';

const path = { base: '/start', done: '/start?step=tell' };

/** The question each part asks, and why it is worth an answer. */
const asks: Record<StepKey | 'done', { title: string; text: string }> = {
  backup: {
    title: 'Where are your backups?',
    text: 'Snaphound reads each backup, tells you when one goes bad, and names the last good one. It only reads and never changes anything.',
  },
  tell: {
    title: 'How should Snaphound reach you?',
    text: 'The most important step. Without it you learn about a bad backup only by opening this page, maybe weeks later, when the clean ones are gone.',
  },
  malware: {
    title: 'Look for known malware as well?',
    text: 'Encrypted and missing files are noticed in any case. These two also find malware that lies in a backup and would come back with a restore.',
  },
  machines: {
    title: 'Is every machine here?',
    text: 'A machine whose backup was never set up shows up nowhere. With this list Snaphound tells you when one has no backup, or no longer has one.',
  },
  self: {
    title: 'Who notices when Snaphound stops?',
    text: 'If this server stops, its messages stop as well, and that looks like a quiet week. A monitor on another machine can tell the difference.',
  },
  practice: {
    title: 'Can you get a file back?',
    text: 'Restore one file and open it. It takes a minute, and you know the way before you need it.',
  },
  done: { title: 'Snaphound is on watch', text: 'You can close this page. This is what happens from now on.' },
};

/** Keeps the machines that were found, and those somebody misses, on the list of the ones that should have a backup. */
function MachinesStep({ overview: o, onSaved }: { overview: Overview; onSaved: () => Promise<void> }) {
  const { toast } = useFeedback();
  const list = useApi<Expected[]>('/expected');
  const [more, setMore] = useState('');
  const [busy, setBusy] = useState(false);
  const found = machinesOf(o.workloads);
  const save = async () => {
    setBusy(true);
    try {
      const names = [...(list.data ?? []).map((e) => e.name), ...found.map((w) => w.name), ...more.split('\n')];
      const now = await api.put<Expected[]>('/expected', { names });
      const without = now.filter((e) => !e.covered).length;
      toast(without > 0 ? `Saved. ${plural(without, 'machine')} on the list ${without === 1 ? 'has' : 'have'} no backup yet.` : 'Saved');
      await onSaved();
    } catch (err) {
      toast(errorText(err), 'error');
      setBusy(false);
    }
  };
  if (found.length === 0) {
    return (
      <p role="status" className="prose">
        Snaphound is still looking for machines in your backups. They appear here as they are found.
      </p>
    );
  }
  return (
    <div className="stack-lg">
      <div className="stack">
        <h2>{plural(found.length, 'machine')} found in your backups</h2>
        <ul className="name-list">
          {found.map((w) => (
            <li key={w.id} className="name">
              {visible(w.name)}
            </li>
          ))}
        </ul>
      </div>
      <TextArea
        label="Is one missing?"
        optional
        rows={3}
        spellCheck={false}
        help="Write its name, one per line. For a Proxmox machine the ID or the name will do: vm/121 or webserver."
        value={more}
        onChange={(e) => setMore(e.target.value)}
      />
      <div className="button-row">
        <Button variant="primary" busy={busy} disabled={!list.data} onClick={save}>
          {more.trim() ? 'Save the list' : 'That is all of them'}
        </Button>
      </div>
    </div>
  );
}

function PracticeStep({ onSaved }: { onSaved: () => Promise<void> }) {
  const { toast } = useFeedback();
  const pick = useApi<{ file: PracticeFile | null }>('/practice');
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const answer = async (f: PracticeFile, ok: boolean) => {
    setBusy(true);
    try {
      await api.post('/practice', { workload_id: f.workload_id, path: f.path, ok });
      if (ok) await onSaved();
      else setFailed(true);
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <Async state={pick}>
      {({ file: f }) =>
        !f ? (
          <p className="prose">
            There is no file to try yet. It takes a clean backup with a document or a picture in it. Home reminds you as soon as there is one.
          </p>
        ) : (
          <div className="stack-lg">
            <div className="stack">
              <h2>1. Download this file</h2>
              <p className="prose">
                <PathText>{f.path}</PathText> ({formatBytes(f.size)}) from the backup of <span className="name">{visible(f.workload_name)}</span>,{' '}
                <DateTime value={f.taken_at} />. Snaphound chose it at random.
              </p>
              <div className="button-row">
                <a
                  className={loaded ? 'btn' : 'btn btn-primary'}
                  href={`/api/v1/snapshots/${f.snapshot_id}/download?path=${encodeURIComponent(f.path)}`}
                  download
                  onClick={() => setLoaded(true)}
                >
                  Download as a ZIP archive
                </a>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setLoaded(false);
                    setFailed(false);
                    void pick.reload();
                  }}
                >
                  Another file
                </Button>
              </div>
              <p className="help" role="status">
                {loaded && 'Snaphound looks for the file in the backup. In a large one the download can stay at zero for some minutes; click only once.'}
              </p>
            </div>
            <div className="stack">
              <h2>2. Open it: is it what it should be?</h2>
              {failed ? (
                <Notice tone="error" title="Then this backup needs a look">
                  <p>
                    Take another file first. If that one fails too, look at the{' '}
                    <Link to={`/workloads/${f.workload_id}?tab=checks`}>read test of the machine</Link> and check the backup program.
                  </p>
                </Notice>
              ) : (
                <div className="button-row">
                  <Button variant={loaded ? 'primary' : 'default'} disabled={!loaded || busy} onClick={() => answer(f, true)}>
                    Yes, it opens
                  </Button>
                  <Button disabled={!loaded || busy} onClick={() => answer(f, false)}>
                    No
                  </Button>
                </div>
              )}
            </div>
            <p className="help">
              For a whole machine, the page of the machine shows the command for your backup program. Try that once as well, onto a spare
              machine.
            </p>
          </div>
        )
      }
    </Async>
  );
}

/** What happens from now on, and what does not. */
function Summary({ overview: o, rules, steps }: { overview: Overview; rules: RuleItem[]; steps: FirstStep[] }) {
  const watch = guards(o, rules);
  const on = (name: string) => watch.find((g) => g.name === name)!.state;
  const lines: { state: 'on' | 'off' | 'warn'; text: ReactNode; step?: StepKey }[] = [
    {
      state: 'on',
      text:
        o.summary.pending + o.summary.scanning > 0 || o.summary.scanned === 0
          ? `Your backups are being read, ${formatNumber(o.summary.scanned)} so far. The first time takes the longest, hours for large ones.`
          : `${plural(o.summary.scanned, 'backup')} read. New ones are read as they arrive.`,
    },
    {
      state: on('Messages to you'),
      step: 'tell',
      text:
        o.alerts.channels > 0
          ? o.alerts.arrived > 0
            ? 'You get a message when a backup is encrypted, infected, incomplete or missing.'
            : 'Messages are set up. Whether they arrive is not confirmed yet.'
          : 'Nobody gets a message. Open this page regularly.',
    },
    { state: 'on', text: 'Every week Snaphound practises an attack on each machine and reads random files again.' },
    {
      state: on('Malware rules') === 'on' || on('Virus scanner') !== 'off' ? 'on' : 'off',
      step: 'malware',
      text: on('Malware rules') === 'on' || on('Virus scanner') !== 'off' ? 'New and changed files are checked for known malware.' : 'Known malware is not looked for.',
    },
    {
      state: o.guide.missing.length > 0 ? 'warn' : o.guide.expected > 0 ? 'on' : 'off',
      step: 'machines',
      text:
        o.guide.missing.length > 0
          ? `${o.guide.missing.length === 1 ? visibleText(o.guide.missing[0]!) : plural(o.guide.missing.length, 'machine')} on your list ${o.guide.missing.length === 1 ? 'has' : 'have'} no backup yet. Set one up in your backup program.`
          : o.guide.expected > 0
            ? `${plural(o.guide.expected, 'machine')} must have a backup, or you are told.`
            : 'There is no list of the machines that must have a backup.',
    },
    { state: on('Snaphound itself'), step: 'self', text: o.heartbeat.on ? 'A monitor notices when Snaphound stops.' : 'Nobody notices when Snaphound stops.' },
    {
      state: on('Restore'),
      step: 'practice',
      text: on('Restore') === 'on' ? 'You have restored a file and opened it.' : 'You have not tried a restore yet.',
    },
  ];
  return (
    <ul className="summary-list">
      {lines.map((l, i) => {
        const step = steps.find((s) => s.key === l.step);
        return (
          <li key={i} className={`guard-${l.state}`}>
            <span className="guard-state">
              {l.state === 'on' ? <IconCheck size={20} /> : l.state === 'warn' ? <IconWarning size={20} /> : <IconUnknown size={20} />}
            </span>
            <span>{l.text}</span>
            {l.state !== 'on' && step && !step.waiting && <Link to={`/start?step=${l.step}`}>{step.done ? 'Show' : 'Set up'}</Link>}
          </li>
        );
      })}
    </ul>
  );
}

function Guide({ overview, rules }: { overview: ApiState<Overview>; rules: ApiState<RuleItem[]> }) {
  const o = overview.data!;
  const { toast } = useFeedback();
  const channels = useApi<Channel[]>('/channels');
  const [params, setParams] = useSearchParams();
  const steps = firstSteps(o);
  const asked = params.get('kind') ? 'backup' : params.get('step');
  const at = asked === 'done' ? steps.length : steps.findIndex((s) => s.key === asked);
  const title = useRef<HTMLHeadingElement>(null);
  const [another, setAnother] = useState(false);
  const step = steps[at];
  const key = step?.key ?? 'done';
  const ask = asks[key];
  const kind = params.get('kind');

  useEffect(() => {
    document.title = `${ask.title} – Snaphound`;
    window.scrollTo(0, 0);
    title.current?.focus({ preventScroll: true });
    setAnother(false);
  }, [ask.title, kind]);

  // Which step comes first is only known here, where the state of the instance is.
  if (at < 0) return <Navigate to={`/start?step=${nextStep(steps)?.key ?? 'done'}`} replace />;

  const go = (to: string) => setParams({ step: to });
  const onward = () => go(steps[at + 1]?.key ?? 'done');
  const reload = async () => {
    await Promise.all([overview.reload(), rules.reload()]);
  };
  const saved = async () => {
    await reload();
    onward();
  };
  const skip = async () => {
    // A step that has to wait is offered again on Home.
    if (step && step.key !== 'backup' && !settled(step) && !step.waiting) {
      try {
        await api.put(`/guide/steps/${step.key}`, { skip: true });
        await overview.reload();
      } catch (err) {
        return toast(errorText(err), 'error');
      }
    }
    onward();
  };

  const all = guards(o, rules.data ?? []);
  const state = (name: string) => all.find((g) => g.name === name)!.state;
  const unconfirmed = channels.data?.find((c) => c.enabled && !c.arrived);
  const mood: Mood = o.working.length > 0 ? 'sniff' : key === 'done' ? 'calm' : 'wait';
  let body: ReactNode;
  switch (key) {
    case 'backup':
      body = (
        <>
          {step!.done && !kind && (
            <Notice
              tone="success"
              title={`${plural(o.summary.sources, 'backup')} connected`}
              action={
                <Button variant="primary" onClick={onward}>
                  Continue
                </Button>
              }
            >
              Snaphound is reading already. You can connect more, now or later.
            </Notice>
          )}
          {kind && intro[kind] && <p className="prose">{intro[kind]}</p>}
          <SetupPath value={path}>
            <Connecting onConnected={() => void overview.reload()} />
          </SetupPath>
        </>
      );
      break;
    case 'tell':
      body = (
        <Async state={channels}>
          {() =>
            step!.done && !another ? (
              <div className="stack">
                <Notice tone="success" title="Messages reach you">
                  A second way helps when the first one fails, for example e-mail next to the phone.
                </Notice>
                <div className="button-row">
                  <Button variant="primary" onClick={onward}>
                    Continue
                  </Button>
                  <Button onClick={() => setAnother(true)}>Add a second way</Button>
                </div>
              </div>
            ) : (
              <ChannelSetup
                key={another ? 'another' : 'first'}
                start={!another && unconfirmed ? { id: unconfirmed.id, edit: false } : undefined}
                onChanged={() => void overview.reload()}
                onDone={() => void saved()}
              />
            )
          }
        </Async>
      );
      break;
    case 'malware':
      body = (
        <>
          <ul className="guards">
            <MalwareGuard state={state('Malware rules')} overview={o} rules={rules.data ?? []} onChanged={reload} />
            <ClamGuard overview={o} onChanged={reload} />
          </ul>
          {step!.done && (
            <div className="button-row">
              <Button variant="primary" onClick={onward}>
                Continue
              </Button>
            </div>
          )}
        </>
      );
      break;
    case 'machines':
      body = <MachinesStep overview={o} onSaved={saved} />;
      break;
    case 'self':
      body = (
        <>
          <ul className="guards">
            <SelfGuard state={state('Snaphound itself')} beat={o.heartbeat} opened={!o.heartbeat.on} onChanged={reload} />
          </ul>
          {step!.done && (
            <div className="button-row">
              <Button variant="primary" onClick={onward}>
                Continue
              </Button>
            </div>
          )}
        </>
      );
      break;
    case 'practice':
      body = <PracticeStep onSaved={saved} />;
      break;
    default:
      body = (
        <>
          <Summary overview={o} rules={rules.data ?? []} steps={steps} />
          <div className="button-row">
            <ButtonLink to="/" variant="primary">
              Go to Home
            </ButtonLink>
          </div>
        </>
      );
  }

  return (
    <>
      <AlarmStrip overview={o} pathname="/start" />
      <main className="auth guide">
        <div className="guide-box">
          <header className="guide-head">
            <Wordmark />
            <Link to="/">{o.summary.sources === 0 ? 'Later' : 'Close'}</Link>
          </header>
          <nav aria-label="Setup" className="guide-steps">
            <ol>
              {steps.map((s, i) => (
                <li key={s.key} className={`${s.done ? 'is-done' : s.skipped ? 'is-skipped' : ''} ${i === at ? 'is-next' : ''}`}>
                  <Link to={`/start?step=${s.key}`} aria-current={i === at ? 'step' : undefined}>
                    <span className="guide-mark" aria-hidden="true" />
                    <span className="guide-name">{s.name}</span>
                    {settled(s) && <span className="visually-hidden">{s.done ? ' (done)' : ' (not needed)'}</span>}
                  </Link>
                </li>
              ))}
            </ol>
          </nav>
          <div className="guide-body">
            <div>
              {step && (
                <p className="muted guide-count">
                  Step {at + 1} of {steps.length}
                </p>
              )}
              <h1 ref={title} tabIndex={-1}>
                {ask.title}
              </h1>
              <p className="guide-lead">{ask.text}</p>
            </div>
            {body}
            {step && !step.done && step.key !== 'backup' && (
              <p className="guide-skip">
                <Button variant="ghost" onClick={skip}>
                  {step.waiting ? 'Go on, Home reminds me' : step.key === 'tell' ? 'Go on without messages' : 'Go on without it'}
                </Button>
              </p>
            )}
          </div>
        </div>
        <div className="horizon">
          <Land />
          <div className="hound-ground">
            <Hound className="hound-stage" mood={mood} place={0.06 + (0.88 * at) / steps.length} collar={o.alerts.arrived > 0 ? 'ok' : 'none'} />
          </div>
        </div>
      </main>
    </>
  );
}

/**
 * The first setup, one question per page, and later the way back to each of
 * them. Every step can be left out; what was left out is said at the end.
 */
export function Start() {
  const isAdmin = useIsAdmin();
  const overview = useApi<Overview>('/overview', { poll: 4_000 });
  const rules = useApi<RuleItem[]>('/rules');
  const ready = !!overview.data && !!rules.data;
  if (!isAdmin) return <Navigate to="/" replace />;
  if (ready) return <Guide overview={overview} rules={rules} />;
  return (
    <main className="auth guide">
      <div className="guide-box">
        <h1 className="visually-hidden">Setup</h1>
        <Async state={overview}>{() => null}</Async>
      </div>
    </main>
  );
}
