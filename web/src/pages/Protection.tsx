import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Heartbeat, Overview, RuleItem } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconCheck, IconChevronRight, IconUnknown, IconWarning } from '../components/icons';
import { RecordLine } from '../components/Protection';
import { PathText, visible, visibleText } from '../components/text';
import { Async, Button, ButtonLink, Notice, PageHeader, RelativeTime, Switch, TextField } from '../components/ui';
import { plural } from '../lib/format';
import { blindSpots, feedSwitch, finished, guards, type GuardState } from '../lib/guards';
import { scannedMachines } from '../lib/coverage';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';

function Guard({
  state,
  title,
  children,
  action,
  more,
}: {
  state: GuardState;
  title: string;
  children: ReactNode;
  action?: ReactNode;
  more?: ReactNode;
}) {
  const label = { on: 'On', off: 'Off', warn: 'Needs attention' }[state];
  return (
    <li className={`guard guard-${state}`}>
      <span className="guard-state">
        {state === 'on' ? <IconCheck size={22} /> : state === 'warn' ? <IconWarning size={22} /> : <IconUnknown size={22} />}
        <span className="visually-hidden">{label}</span>
      </span>
      <div className="guard-text">
        <h2>{title}</h2>
        <p>{children}</p>
        {more}
      </div>
      {action && <div className="guard-action">{action}</div>}
    </li>
  );
}

/** Public YARA rules as a switch. Nothing is downloaded before somebody turns it on. */
export function MalwareGuard({
  state,
  overview: o,
  rules,
  onChanged,
}: {
  state: GuardState;
  overview: Overview;
  rules: RuleItem[];
  onChanged: () => Promise<void>;
}) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const feed = rules.find((r) => r.feed);
  const on = !!feed?.enabled;

  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setError('');
    try {
      toast(await fn());
      setAsking(false);
      await onChanged();
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  const load = () => run(async () => `On: ${(await api.post<{ note: string }>('/rules/feed')).note}`);
  const toggle = (next: boolean) => {
    if (next && !feed) return setAsking(true);
    void run(async () => {
      await api.put(`/rules/${feed!.id}`, feedSwitch(feed!, next));
      return next ? 'Known malware is looked for again' : 'Known malware is no longer looked for';
    });
  };

  if (!o.engines.yara_available) {
    return (
      <Guard state={state} title="Malware rules">
        Needs the program YARA-X, which is missing on this server. The container image includes it.
      </Guard>
    );
  }
  return (
    <Guard
      state={state}
      title="Malware rules"
      action={isAdmin && <Switch label="Look for known malware" checked={on} disabled={busy} onChange={toggle} />}
      more={
        <>
          {asking && (
            <div className="guard-ask">
              <p>
                This server downloads the rule collection YARA Forge Core from github.com, now and once a week. Nothing about your backups
                is sent. Each rule keeps the licence of its author; some have none.
              </p>
              <div className="button-row">
                <Button variant="primary" busy={busy} disabled={busy} onClick={load}>
                  Download and turn on
                </Button>
                <Button variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
                  Cancel
                </Button>
              </div>
            </div>
          )}
          {error && (
            <Notice tone="error" title="That did not work">
              <span className="verbatim">{error}</span>
            </Notice>
          )}
          {on && feed.feed_error && <p className="text-warning">The last update failed: {visible(feed.feed_error)}</p>}
        </>
      }
    >
      {on
        ? 'New and changed files are compared with about 5,000 public rules for malware.'
        : o.engines.yara_rules > 0
          ? 'Only your own rules are in use. The switch adds about 5,000 public ones.'
          : 'Compares new and changed files with about 5,000 public rules for malware. The newest backup of each machine is read once more for it.'}
    </Guard>
  );
}

export function ClamGuard({ overview: { engines, workloads }, onChanged }: { overview: Overview; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const on = engines.clamav_address !== '';
  const { done, of } = scannedMachines(workloads);
  const toggle = async (next: boolean) => {
    setBusy(true);
    setError('');
    try {
      await api.put('/clamav', { enabled: next });
      toast(next ? 'The virus scanner is starting' : 'The virus scanner is off');
      await onChanged();
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return (
    <Guard
      state={engines.clamav_available ? 'on' : on ? 'warn' : 'off'}
      title="Virus scanner"
      action={isAdmin && <Switch label="Use the virus scanner" checked={on} disabled={busy} onChange={toggle} />}
      more={
        error && (
          <Notice tone="error" title="That did not work">
            {error}
          </Notice>
        )
      }
    >
      {engines.clamav_available
        ? `ClamAV checks new and changed files. Its signatures are updated every day.${
            of === 0 ? '' : done === of ? ' It has seen the newest backup of every machine.' : ` It has seen the newest backup of ${done} of ${plural(of, 'machine')} and catches up on the rest.`
          }`
        : on
          ? `${engines.problem} Scans wait until it answers or is switched off.`
          : 'Adds ClamAV with daily signatures. Needs about 2 GB of memory and makes the first scan about three times as long. The newest backup of each machine is read once more for it.'}
    </Guard>
  );
}

/** A silent Snaphound looks like a quiet week. Only somebody outside can tell the difference. */
export function SelfGuard({
  state,
  beat,
  onChanged,
  opened = false,
}: {
  state: GuardState;
  beat: Heartbeat;
  onChanged: () => Promise<void>;
  /** Shows the form without being asked. */
  opened?: boolean;
}) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [open, setOpen] = useState(opened);
  const [busy, setBusy] = useState(false);
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const save = async (address: string) => {
    setBusy(true);
    setError('');
    try {
      await api.put('/heartbeat', { url: address });
      await onChanged();
      setOpen(false);
      setUrl('');
      toast(address ? 'The first signal was accepted' : 'No more signals are sent');
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return (
    <Guard
      state={state}
      title="Snaphound itself"
      action={
        isAdmin && (
          <Button aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? 'Hide' : beat.on ? 'Change' : 'Set up'}
          </Button>
        )
      }
      more={
        open && (
          <form
            className="guard-ask"
            onSubmit={(e) => {
              e.preventDefault();
              void save(url.trim());
            }}
          >
            <p>
              Create a push monitor in Uptime Kuma, or a check at a service such as Healthchecks, that expects a signal every 5 minutes. Run
              it on another machine. Nothing is sent but the request for this address.
            </p>
            <TextField label="Address for the signal" type="url" mono required value={url} onChange={(e) => setUrl(e.target.value)} />
            {error && (
              <Notice tone="error" title="That did not work">
                <span className="verbatim">{error}</span>
              </Notice>
            )}
            <div className="button-row">
              <Button type="submit" variant="primary" busy={busy} disabled={busy}>
                Save and send the first signal
              </Button>
              {beat.on && (
                <Button disabled={busy} onClick={() => save('')}>
                  Turn off
                </Button>
              )}
            </div>
          </form>
        )
      }
    >
      {!beat.on
        ? 'If Snaphound stops, nobody tells you. A monitor on another machine can, if it gets a regular signal.'
        : beat.trouble
          ? `The signal is held back, so your monitor should report it. ${beat.trouble}`
          : beat.error
            ? `${visibleText(beat.host)} did not accept the last signal: ${visibleText(beat.error)}`
            : `Sends a signal to ${visibleText(beat.host)} every 5 minutes, but only while scans and messages work.`}
    </Guard>
  );
}

export function ProtectionPage() {
  const isAdmin = useIsAdmin();
  const overview = useApi<Overview>('/overview', { poll: 20_000 });
  const rules = useApi<RuleItem[]>('/rules', { poll: 20_000 });
  const reload = async () => {
    await Promise.all([overview.reload(), rules.reload()]);
  };
  const list = overview.data && guards(overview.data, rules.data ?? []);
  const on = list?.filter((g) => g.state === 'on').length ?? 0;

  return (
    <>
      <PageHeader
        title={!list ? 'Protection' : on === list.length ? 'Everything is on guard' : `${on} of ${list.length} guards are on`}
        documentTitle="Protection"
        description="What Snaphound watches for you, and who it tells."
      />
      <Async state={overview}>
        {(o) => {
          const drilled = o.workloads.filter((w) => finished(w.drill));
          const blind = blindSpots(o);
          const smallest = Math.min(...drilled.map((w) => w.drill?.result.smallest || Infinity));
          const late = o.workloads.filter((w) => w.overdue);
          const { alerts, summary } = o;
          return (
            <Async state={rules}>
              {(r) => {
                const [missing, messages, restore, self, ransomware, malware] = guards(o, r).map((g) => g.state);
                return (
                  <div className="stack-lg">
                    <ul className="guards">
                      <Guard
                        state={missing!}
                        title="Missing backups"
                        action={
                          summary.source_errors > 0 ? (
                            <ButtonLink to="/sources">Show</ButtonLink>
                          ) : (
                            (late.length > 0 || o.guide.missing.length > 0) && <ButtonLink to="/workloads">Show</ButtonLink>
                          )
                        }
                      >
                        {summary.source_errors > 0
                          ? `${plural(summary.source_errors, 'connected backup')} did not answer.`
                          : late.length > 0
                            ? `${late.length === 1 ? visibleText(late[0]?.name ?? '') : plural(late.length, 'machine')} should have had a new backup by now.`
                            : o.guide.missing.length > 0
                              ? `${o.guide.missing.length === 1 ? visibleText(o.guide.missing[0] ?? '') : plural(o.guide.missing.length, 'machine')} on your list ${o.guide.missing.length === 1 ? 'has' : 'have'} no backup.`
                              : 'Learns the rhythm of each machine and tells you when a backup does not arrive.'}
                      </Guard>
                      <Guard
                        state={messages!}
                        title="Messages to you"
                        action={
                          isAdmin && (
                            <ButtonLink to="/settings/notifications" variant={alerts.channels === 0 ? 'primary' : 'default'}>
                              {alerts.channels === 0 ? 'Set up' : 'Change'}
                            </ButtonLink>
                          )
                        }
                      >
                        {alerts.channels === 0
                          ? alerts.partial > 0
                            ? 'Only critical alarms are sent. Encrypted and missing backups are not.'
                            : 'Nobody is told when something happens. Use ntfy, Gotify, Telegram, WhatsApp or e-mail.'
                          : alerts.failing > 0
                            ? `${alerts.failing} of ${plural(alerts.channels, 'channel')} refused the last message.`
                            : alerts.proven === 0
                              ? 'Set up. No message has been sent yet, so send a test message.'
                              : alerts.arrived === 0
                                ? 'The messages are accepted. Nobody has confirmed yet that they arrive.'
                                : `${plural(alerts.arrived, 'channel')} reached you. You hear of a bad backup right after it was read.`}
                      </Guard>
                      <Guard
                        state={restore!}
                        title="Restore"
                        action={isAdmin && <ButtonLink to="/start?step=practice">{o.guide.practice ? 'Try again' : 'Try it'}</ButtonLink>}
                      >
                        {o.guide.practice ? (
                          <>
                            {o.guide.practice.ok ? 'You restored and opened' : 'You could not open'} <PathText>{o.guide.practice.path}</PathText> of{' '}
                            <span className="name">{visible(o.guide.practice.workload)}</span> <RelativeTime value={o.guide.practice.at} />.
                          </>
                        ) : (
                          'Restore one file and open it, so that you know the way before you need it.'
                        )}
                      </Guard>
                      <SelfGuard state={self!} beat={o.heartbeat} onChanged={overview.reload} />
                      <Guard
                        state={ransomware!}
                        title="Ransomware"
                        action={blind[0] && <ButtonLink to={`/workloads/${blind[0].id}`}>Show</ButtonLink>}
                      >
                        Compares every backup with the one before and raises the alarm when many files were encrypted or disappeared.
                        {blind.length > 0
                          ? ` The weekly practice attack went unnoticed in ${blind.length === 1 ? visibleText(blind[0]?.name ?? '') : plural(blind.length, 'machine')}.`
                          : Number.isFinite(smallest)
                            ? ` The weekly practice attack was noticed from ${plural(smallest, 'file')} on.`
                            : ' A practice attack tests this every week.'}
                      </Guard>
                      <MalwareGuard state={malware!} overview={o} rules={r} onChanged={reload} />
                      <ClamGuard overview={o} onChanged={reload} />
                    </ul>
                    <ul className="choices">
                      {' '}
                      {summary.sensitive_files > 0 && (
                        <li>
                          <Link to="/findings?view=sensitive" className="choice choice-quiet">
                            <span>
                              <strong>{plural(summary.sensitive_files, 'file')} with secrets</strong>
                              <span className="muted">Keys, tokens, IBANs or card numbers that lie readable in your backups</span>
                            </span>
                            <IconChevronRight size={20} />
                          </Link>
                        </li>
                      )}
                      <li>
                        <Link to="/rules" className="choice choice-quiet">
                          <span>
                            <strong>Own rules</strong>
                            <span className="muted">For experts: write YARA rules or paste lists of known bad hashes</span>
                          </span>
                          <IconChevronRight size={20} />
                        </Link>
                      </li>
                    </ul>
                    {isAdmin && (
                      <p>
                        <Link to="/start?step=backup">Go through the setup again</Link>
                      </p>
                    )}
                    <RecordLine record={o.record} />
                  </div>
                );
              }}
            </Async>
          );
        }}
      </Async>
    </>
  );
}
