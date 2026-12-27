import { useState, type FormEvent } from 'react';
import { api, errorText } from '../api/client';
import type { Channel, ChannelInput, ChannelKind, Guide, Overview, ReportInterval, Severity, TelegramChat, TestResult } from '../api/types';
import { severities, severityLabel } from '../lib/labels';
import { useApi } from '../lib/useApi';
import { useFeedback } from './Dialog';
import { DynamicFields, initialValues } from './DynamicFields';
import { IconChevronRight } from './icons';
import { visible } from './text';
import { Async, Button, Checkbox, Notice, SelectField, TextField } from './ui';

/** The channels in the order most people want them, and what they need. */
const about: { id: string; title: string; text: string }[] = [
  { id: 'ntfy', title: 'ntfy', text: 'An app for the phone, without an account' },
  { id: 'telegram', title: 'Telegram', text: 'A bot of your own writes to you or to a group' },
  { id: 'smtp', title: 'E-mail', text: 'Through the mail server you use already' },
  { id: 'gotify', title: 'Gotify', text: 'Your own push server' },
  { id: 'whatsapp', title: 'WhatsApp', text: 'Needs a business account at Meta' },
  { id: 'waha', title: 'WhatsApp (own WAHA server)', text: 'Through a server of your own that is linked to an account' },
  { id: 'webhook', title: 'Webhook', text: 'For Home Assistant, n8n and other programs' },
  { id: 'syslog', title: 'Syslog', text: 'For a log server or a SIEM' },
];

/** What to look at when a message was accepted and did not show up. */
const notThere: Record<string, string[]> = {
  ntfy: [
    'Is the app subscribed to exactly this topic, on the same server? Upper and lower case count.',
    'Do the settings of the phone allow notifications from ntfy, also with battery saving on?',
  ],
  gotify: ['Is the app signed in to the same server?', 'Do the settings of the phone allow notifications from Gotify?'],
  telegram: ['Is the chat with the bot muted?', 'Is it the right chat? The bot may write to a group instead.'],
  waha: ['Is the number of the recipient complete, with the country code?', 'Is the WAHA server still linked to the account?'],
  whatsapp: ['Is the number of the recipient complete, with the country code?', 'Has Meta approved the template?'],
  smtp: ['Is it in the spam folder?', 'Is the address of the recipient right?'],
};

const isLoopback = () => /^(localhost|127\.|\[::1\])/.test(location.hostname);

/** Looks up who wrote to the bot, because Telegram shows chat IDs nowhere. */
function ChatFinder({ channelId, token, onPick }: { channelId?: number; token: string; onPick: (chat: string) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [chats, setChats] = useState<TelegramChat[] | null>(null);
  const find = async () => {
    setBusy(true);
    setError('');
    setChats(null);
    try {
      const list = await api.post<TelegramChat[]>('/channels/telegram-chats', { id: channelId ?? 0, token });
      setChats(list);
      const [only, more] = list;
      if (only && !more) onPick(only.id);
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return (
    <div className="chat-finder">
      <Button small busy={busy} disabled={!token && !channelId} onClick={find}>
        Find my chat
      </Button>
      {error && (
        <Notice tone="error">
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      {chats?.length === 0 && <p className="help">Nobody has written to the bot in the last day. Send it a message and try again.</p>}
      {chats && chats.length > 0 && (
        <ul>
          {chats.map((c) => (
            <li key={c.id}>
              <Button small onClick={() => onPick(c.id)}>
                {visible(c.name || c.id)}
              </Button>{' '}
              <span className="muted">
                {c.type}, {c.id}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Whoever knows a topic on the public server can read it, so its name is a secret. */
function secretTopic(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `https://ntfy.sh/snaphound-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

/** A name nobody has to think of; names of channels are unique. */
function freeName(kind: ChannelKind, taken: string[]): string {
  const base = about.find((a) => a.id === kind.id)?.title ?? kind.name;
  const used = new Set(taken.map((t) => t.toLowerCase()));
  for (let i = 1; ; i++) {
    const name = i === 1 ? base : `${base} ${i}`;
    if (!used.has(name.toLowerCase())) return name;
  }
}

function ChannelForm({
  kind,
  channel,
  taken,
  guide,
  onCancel,
  onSaved,
}: {
  kind: ChannelKind;
  channel?: Channel;
  taken: string[];
  guide?: Guide;
  onCancel: () => void;
  /** Called with the ID, and whether the messages take another way now. */
  onSaved: (id: number, changed: boolean) => void;
}) {
  const [name, setName] = useState(() => channel?.name ?? freeName(kind, taken));
  const [first] = useState(() => initialValues(kind.fields, channel?.config));
  const [values, setValues] = useState(first);
  const [minSeverity, setMinSeverity] = useState<Severity>(channel?.min_severity ?? 'medium');
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  const [report, setReport] = useState<ReportInterval>(channel ? channel.report : 'weekly');
  const askLink = guide && guide.link === '' && !guide.link_fixed;
  const [link, setLink] = useState(!isLoopback());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const input: ChannelInput = { name: name.trim(), kind: kind.id, values, min_severity: minSeverity, enabled, report };
      if (askLink && link) await api.put('/guide/link', { url: location.origin });
      // A server without a time zone of its own writes its messages in this one. An unknown one stays UTC.
      await api.put('/guide/zone', { zone: Intl.DateTimeFormat().resolvedOptions().timeZone }).catch(() => undefined);
      if (channel) await api.put(`/channels/${channel.id}`, input);
      const id = channel?.id ?? (await api.post<{ id: number }>('/channels', input)).id;
      onSaved(id, enabled && (!channel || Object.keys(values).some((k) => values[k] !== first[k])));
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <form className="stack" onSubmit={save}>
      {!channel && kind.setup.length > 0 && (
        <ol className="setup-steps">
          {kind.setup.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
      )}
      {kind.id === 'ntfy' && !channel && !values.url && (
        <div>
          <Button small onClick={() => setValues((prev) => ({ ...prev, url: secretTopic() }))}>
            Make up a topic on ntfy.sh
          </Button>
        </div>
      )}
      <DynamicFields
        fields={kind.fields}
        values={values}
        secretSet={channel?.secret_set ?? []}
        onChange={(key, value) => setValues((prev) => ({ ...prev, [key]: value }))}
      />
      {kind.id === 'telegram' && (
        <ChatFinder channelId={channel?.id} token={values.token ?? ''} onPick={(chat) => setValues((prev) => ({ ...prev, chat }))} />
      )}
      {askLink && (
        <Checkbox
          label={`A tap on a message opens ${location.origin}`}
          help={
            isLoopback()
              ? 'That is the address you use now. It only works on this computer, so leave it out unless the messages arrive here.'
              : 'That is the address you use now. The message then leads straight to the machine it is about.'
          }
          checked={link}
          onChange={setLink}
        />
      )}
      <details className="more" open={!!channel}>
        <summary>
          More options <span>name, severity, regular report</span>
        </summary>
        <div className="form-fields">
          <TextField label="Name" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          <SelectField
            label="Notify from severity"
            help="Less severe events are not sent. Encrypted and missing backups are high, malware is critical."
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value as Severity)}
          >
            {severities.map((s) => (
              <option key={s} value={s}>
                {severityLabel[s]}
              </option>
            ))}
          </SelectField>
          <SelectField
            label="Regular report"
            help="A summary on Monday or the first of the month, whatever the severity. If it stays away, something is wrong with Snaphound itself."
            value={report}
            onChange={(e) => setReport(e.target.value as ReportInterval)}
          >
            <option value="weekly">Every week</option>
            <option value="monthly">Every month</option>
            <option value="">None</option>
          </SelectField>
          <Checkbox label="Enabled" checked={enabled} onChange={setEnabled} />
        </div>
      </details>
      {error && (
        <Notice tone="error">
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      <div className="button-row">
        <Button type="submit" variant="primary" busy={busy}>
          {channel ? 'Save changes' : enabled ? 'Add and send a test message' : 'Add channel'}
        </Button>
        <Button variant="ghost" onClick={onCancel}>
          {channel ? 'Cancel' : 'Back'}
        </Button>
      </div>
    </form>
  );
}

/** Only a person can tell whether a message has arrived, so they are asked. */
function Arrival({
  channel: c,
  test,
  busy,
  onSend,
  onEdit,
  onArrived,
}: {
  channel: Channel;
  test: TestResult | null;
  busy: boolean;
  onSend: () => void;
  onEdit: () => void;
  onArrived: () => void;
}) {
  const [missing, setMissing] = useState(false);
  if (!test && busy) {
    return (
      <p role="status" className="prose">
        Sending a test message to <strong className="name">{visible(c.name)}</strong>.
      </p>
    );
  }
  const failed = test && !test.ok;
  if (!test && !c.last_ok_at) {
    return (
      <div className="stack arrival">
        <h2>No message has been sent to {visible(c.name)} yet</h2>
        <div className="button-row">
          <Button variant="primary" onClick={onSend}>
            Send a test message
          </Button>
        </div>
      </div>
    );
  }
  return (
    <div className="stack arrival">
      {failed ? (
        <Notice tone="error" title="The test message could not be sent">
          <span className="verbatim">{test.error}</span>
        </Notice>
      ) : (
        <>
          <h2>Look at your phone or mailbox: has the message arrived?</h2>
          <p className="prose muted">
            {test ? 'A test message was just sent' : 'The last message was sent'} to <span className="name">{visible(c.name)}</span>. The
            service took it, but only you can see whether it got to you.
          </p>
        </>
      )}
      {missing && !failed && (
        <ul className="setup-steps">
          {(notThere[c.kind] ?? ['Look at the log of the program that receives the messages.']).map((t) => (
            <li key={t}>{t}</li>
          ))}
        </ul>
      )}
      <div className="button-row">
        {!failed && (
          <Button variant="primary" disabled={busy} onClick={onArrived}>
            Yes, it has arrived
          </Button>
        )}
        {!failed && !missing && (
          <Button disabled={busy} onClick={() => setMissing(true)}>
            No
          </Button>
        )}
        {(failed || missing) && (
          <>
            <Button variant={failed ? 'primary' : 'default'} disabled={busy} onClick={onEdit}>
              Change the settings
            </Button>
            <Button busy={busy} onClick={onSend}>
              Send again
            </Button>
          </>
        )}
        {!failed && !missing && !test && (
          <Button variant="ghost" busy={busy} onClick={onSend}>
            Send a test message
          </Button>
        )}
      </div>
    </div>
  );
}

/**
 * Sets up how messages reach somebody: which way, what it needs, a test
 * message, and the question whether it has arrived.
 */
export function ChannelSetup({
  start,
  onChanged,
  onDone,
}: {
  /** The channel to change or to confirm; without one a new one is added. */
  start?: { id: number; edit: boolean };
  onChanged: () => void;
  onDone: () => void;
}) {
  const kinds = useApi<ChannelKind[]>('/channel-kinds');
  const channels = useApi<Channel[]>('/channels');
  const overview = useApi<Overview>('/overview');
  const { toast } = useFeedback();
  const [kindId, setKindId] = useState('');
  const [id, setId] = useState(start?.id ?? 0);
  const [editing, setEditing] = useState(start?.edit ?? false);
  const [test, setTest] = useState<TestResult | null>(null);
  const [busy, setBusy] = useState(false);

  const send = async (to: number) => {
    setBusy(true);
    setTest(null);
    try {
      setTest(await api.post<TestResult>(`/channels/${to}/test`));
    } catch (err) {
      setTest({ ok: false, error: errorText(err) });
    }
    setBusy(false);
    onChanged();
  };
  const saved = async (to: number, changed: boolean) => {
    await channels.reload();
    onChanged();
    if (!changed) return onDone();
    setId(to);
    setEditing(false);
    await send(to);
  };
  const arrived = async () => {
    setBusy(true);
    try {
      await api.put(`/channels/${id}/arrived`, { arrived: true });
      toast('Good. That is how an alarm will reach you.');
      onChanged();
      onDone();
    } catch (err) {
      toast(errorText(err), 'error');
      setBusy(false);
    }
  };

  return (
    <Async state={kinds}>
      {(list) => (
        <Async state={channels}>
          {(all) => {
            const channel = all.find((c) => c.id === id);
            const kind = list.find((k) => k.id === (channel?.kind ?? kindId));
            if (channel && !editing) {
              return (
                <Arrival
                  channel={channel}
                  test={test}
                  busy={busy}
                  onSend={() => void send(channel.id)}
                  onEdit={() => setEditing(true)}
                  onArrived={() => void arrived()}
                />
              );
            }
            if (kind) {
              return (
                <ChannelForm
                  key={kind.id}
                  kind={kind}
                  channel={channel}
                  taken={all.map((c) => c.name)}
                  guide={overview.data?.guide}
                  onCancel={() => (channel ? (start?.edit ? onDone() : setEditing(false)) : setKindId(''))}
                  onSaved={(to, changed) => void saved(to, changed)}
                />
              );
            }
            return (
              <ul className="choices">
                {[...list]
                  .sort((a, b) => about.findIndex((x) => x.id === a.id) - about.findIndex((x) => x.id === b.id))
                  .map((k) => {
                    const a = about.find((x) => x.id === k.id);
                    return (
                      <li key={k.id}>
                        <button type="button" className="choice choice-quiet" onClick={() => setKindId(k.id)}>
                          <span>
                            <strong>{a?.title ?? k.name}</strong>
                            {a && <span className="muted">{a.text}</span>}
                          </span>
                          <IconChevronRight size={20} />
                        </button>
                      </li>
                    );
                  })}
              </ul>
            );
          }}
        </Async>
      )}
    </Async>
  );
}
