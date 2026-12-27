import { useState, type FormEvent, type ReactNode } from 'react';
import { Link, Navigate, useParams } from 'react-router-dom';
import { api, errorText, query } from '../api/client';
import type {
  APIToken,
  AuditEntry,
  Channel,
  ChannelInput,
  ChannelKind,
  Guide,
  Overview,
  Role,
  SystemInfo,
  TestResult,
  User,
} from '../api/types';
import { Dialog, useFeedback } from '../components/Dialog';
import { ChannelSetup } from '../components/ChannelForm';
import { EngineList } from '../components/EngineStatus';
import { IconPlus } from '../components/icons';
import {
  Async,
  Button,
  Checkbox,
  CodeBox,
  DateTime,
  Empty,
  Notice,
  PageHeader,
  Pagination,
  Panel,
  RelativeTime,
  SelectField,
  Switch,
  TabNav,
  TextField,
} from '../components/ui';
import { formatUptime } from '../lib/format';
import { severityLabel } from '../lib/labels';
import { useIsAdmin, useSession, useSessionStatus } from '../lib/session';
import { setTheme, useTheme, type ThemeChoice } from '../lib/theme';
import { useApi } from '../lib/useApi';
import { MIN_PASSWORD } from './Auth';
import { PathText, visible } from '../components/text';

/** Shared state of a dialog form: busy flag, error and submit handling. */
function useSubmit(action: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await action();
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return { busy, error, setError, submit };
}

function FormDialog({
  title,
  submitLabel,
  form,
  onClose,
  children,
}: {
  title: string;
  submitLabel: string;
  form: ReturnType<typeof useSubmit>;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <Dialog title={title} onClose={onClose}>
      <form className="stack" onSubmit={form.submit}>
        {children}
        {form.error && (
          <Notice tone="error">
            <span className="verbatim">{form.error}</span>
          </Notice>
        )}
        <div className="button-row end">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={form.busy}>
            {submitLabel}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function SectionHead({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="section-head">
      <p className="muted">{children}</p>
      {action}
    </div>
  );
}

function ChannelCard({
  channel: c,
  kind,
  isAdmin,
  onEdit,
  onConfirm,
  onChanged,
}: {
  channel: Channel;
  kind?: ChannelKind;
  isAdmin: boolean;
  onEdit: () => void;
  onConfirm: () => void;
  onChanged: () => Promise<void>;
}) {
  const { confirm, toast } = useFeedback();
  const [test, setTest] = useState<TestResult | null>(null);
  const send = (what: 'test' | 'report') =>
    run(async () => {
      setTest(null);
      setTest(await api.post<TestResult>(`/channels/${c.id}/${what}`));
    });
  const target = c.config.url || c.config.to || c.config.chat;
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };

  const remove = async () => {
    if (
      !(await confirm({
        title: 'Delete this channel?',
        body: (
          <p>
            No more notifications are sent to <strong className="name">{visible(c.name)}</strong>.
          </p>
        ),
        action: 'Delete channel',
        danger: true,
      }))
    )
      return;
    await run(async () => {
      await api.del(`/channels/${c.id}`);
      toast('Channel deleted');
    });
  };

  const error = test && !test.ok ? test.error : c.last_error;
  return (
    <article className="source-card">
      <div className="source-head">
        <div>
          <h2 className="name">{visible(c.name)}</h2>
          <p className="muted">
            {kind?.name ?? c.kind}
            {target && (
              <>
                {' '}
                to <PathText>{target}</PathText>
              </>
            )}
          </p>
        </div>
        {isAdmin ? (
          <Switch
            label={`Notifications to ${c.name}`}
            checked={c.enabled}
            disabled={busy}
            onChange={(enabled) =>
              run(() => {
                const input: ChannelInput = {
                  name: c.name,
                  kind: c.kind,
                  values: { ...c.config },
                  min_severity: c.min_severity,
                  enabled,
                  report: c.report,
                };
                return api.put(`/channels/${c.id}`, input);
              })
            }
          />
        ) : (
          <span className="tag">{c.enabled ? 'Enabled' : 'Disabled'}</span>
        )}
      </div>
      <p className="source-state">
        Sends events of severity {severityLabel[c.min_severity].toLowerCase()} and above
        {c.report === 'weekly' ? ', and a report every week' : c.report === 'monthly' ? ', and a report every month' : ''}.{' '}
        {c.last_ok_at ? (
          <>
            Last message accepted <RelativeTime value={c.last_ok_at} />.
          </>
        ) : (
          'No message has been sent yet.'
        )}
      </p>
      {!error && c.enabled && c.last_ok_at && !c.arrived && isAdmin && (
        <Notice
          title="Has it arrived?"
          action={
            <Button small variant="primary" onClick={onConfirm}>
              Confirm
            </Button>
          }
        >
          The service accepted the message. Only you can see whether it got to you.
        </Notice>
      )}
      {test?.ok && c.arrived && <Notice tone="success">The service accepted the message.</Notice>}
      {!test?.ok && error && (
        <Notice tone="error" title={test ? 'The message could not be sent' : 'The last notification failed'}>
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      {isAdmin && (
        <div className="button-row">
          <Button small busy={busy} onClick={() => send('test')}>
            Send test
          </Button>
          <Button small disabled={busy} onClick={() => send('report')}>
            Send report now
          </Button>
          <Button small onClick={onEdit}>
            Edit
          </Button>
          <Button small variant="danger" disabled={busy} onClick={remove}>
            Delete
          </Button>
        </div>
      )}
    </article>
  );
}

/** Where a tap on a message leads. */
function MessageLink({ guide, onChanged }: { guide: Guide; onChanged: () => Promise<void> }) {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [url, setUrl] = useState<string | null>(null);
  const form = useSubmit(async () => {
    await api.put('/guide/link', { url: (url ?? '').trim() });
    await onChanged();
    setUrl(null);
    toast('Saved');
  });
  return (
    <Panel
      title="Where a tap on a message leads"
      actions={
        isAdmin &&
        !guide.link_fixed &&
        url === null && (
          <Button small onClick={() => setUrl(guide.link || location.origin)}>
            {guide.link ? 'Change' : 'Set'}
          </Button>
        )
      }
    >
      {url === null ? (
        <p className="prose">
          {guide.link ? (
            <>
              To the machine it is about, at <PathText>{guide.link}</PathText>.{guide.link_fixed && ' The address comes from SNAPHOUND_PUBLIC_URL.'}
            </>
          ) : (
            'Nowhere: the messages hold no link, because Snaphound does not know its own address.'
          )}
        </p>
      ) : (
        <form className="stack" onSubmit={form.submit}>
          <TextField
            label="Address of Snaphound"
            type="url"
            mono
            help="As your phone reaches it. Leave it empty for messages without a link."
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          {form.error && <Notice tone="error">{form.error}</Notice>}
          <div className="button-row">
            <Button type="submit" variant="primary" busy={form.busy}>
              Save
            </Button>
            <Button onClick={() => setUrl(null)}>Cancel</Button>
          </div>
        </form>
      )}
    </Panel>
  );
}

function Notifications() {
  const isAdmin = useIsAdmin();
  const channels = useApi<Channel[]>('/channels');
  const kinds = useApi<ChannelKind[]>('/channel-kinds');
  const overview = useApi<Overview>('/overview');
  const [open, setOpen] = useState<{ id: number; edit: boolean } | 'new' | null>(null);
  const add = isAdmin && (
    <Button variant="primary" onClick={() => setOpen('new')}>
      <IconPlus />
      Add channel
    </Button>
  );
  const reload = async () => {
    await Promise.all([channels.reload(), overview.reload()]);
  };
  return (
    <>
      {channels.data && channels.data.length > 0 && add && <div className="button-row section-actions">{add}</div>}
      <Async state={channels}>
        {(list) =>
          list.length === 0 ? (
            <Empty title="Nobody is told yet" action={add}>
              Without a channel you only learn about a bad backup by opening this interface.
            </Empty>
          ) : (
            <div className="source-list">
              {list.map((c) => (
                <ChannelCard
                  key={c.id}
                  channel={c}
                  kind={kinds.data?.find((k) => k.id === c.kind)}
                  isAdmin={isAdmin}
                  onEdit={() => setOpen({ id: c.id, edit: true })}
                  onConfirm={() => setOpen({ id: c.id, edit: false })}
                  onChanged={reload}
                />
              ))}
              {overview.data && <MessageLink guide={overview.data.guide} onChanged={overview.reload} />}
            </div>
          )
        }
      </Async>
      {open && (
        <Dialog title={open === 'new' ? 'How should Snaphound reach you?' : open.edit ? 'Change the channel' : 'Does it arrive?'} onClose={() => setOpen(null)}>
          <ChannelSetup start={open === 'new' ? undefined : open} onChanged={() => void reload()} onDone={() => setOpen(null)} />
        </Dialog>
      )}
    </>
  );
}

function RoleSelect({ value, onChange }: { value: Role; onChange: (role: Role) => void }) {
  return (
    <SelectField
      label="Role"
      help="Viewers see everything but cannot change anything."
      value={value}
      onChange={(e) => onChange(e.target.value as Role)}
    >
      <option value="viewer">Viewer</option>
      <option value="admin">Administrator</option>
    </SelectField>
  );
}

function UserDialog({ user, onClose, onSaved }: { user?: User; onClose: () => void; onSaved: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>(user?.role ?? 'viewer');
  const [disabled, setDisabled] = useState(user?.disabled ?? false);
  const [dropFactor, setDropFactor] = useState(false);
  const form = useSubmit(async () => {
    if (user) await api.put(`/users/${user.id}`, { role, disabled, password, drop_second_factor: dropFactor });
    else await api.post('/users', { username: username.trim(), password, role });
    onSaved();
  });
  return (
    <FormDialog
      title={user ? `Edit ${user.username}` : 'Add user'}
      submitLabel={user ? 'Save changes' : 'Add user'}
      form={form}
      onClose={onClose}
    >
      {!user && (
        <TextField
          label="User name"
          required
          minLength={2}
          maxLength={64}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
      )}
      <TextField
        label={user ? 'New password' : 'Password'}
        type="password"
        autoComplete="new-password"
        required={!user}
        optional={Boolean(user)}
        minLength={MIN_PASSWORD}
        help={
          user
            ? 'Leave empty to keep the current one. A new password signs the user out everywhere.'
            : `At least ${MIN_PASSWORD} characters.`
        }
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <RoleSelect value={role} onChange={setRole} />
      {user && <Checkbox label="Disabled" help="The account is kept but cannot sign in." checked={disabled} onChange={setDisabled} />}
      {user?.second_factor && (
        <Checkbox
          label="Remove the second factor"
          help="For a lost phone. The user signs in with the password alone until they set it up again."
          checked={dropFactor}
          onChange={setDropFactor}
        />
      )}
    </FormDialog>
  );
}

function Users() {
  const { user: me, require_second_factor: required } = useSession();
  const { refresh } = useSessionStatus();
  const { confirm, toast } = useFeedback();
  const requireFactor = async (on: boolean) => {
    try {
      await api.put('/second-factor-policy', { required: on });
      await refresh();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  };
  const users = useApi<User[]>('/users');
  const [editing, setEditing] = useState<User | 'new' | null>(null);

  const remove = async (u: User) => {
    if (
      !(await confirm({
        title: `Delete ${u.username}?`,
        body: <p>The account is removed and signed out. Its entries in the audit log stay.</p>,
        action: 'Delete user',
        danger: true,
      }))
    )
      return;
    try {
      await api.del(`/users/${u.id}`);
      toast('User deleted');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    await users.reload();
  };

  return (
    <>
      <SectionHead
        action={
          <Button variant="primary" onClick={() => setEditing('new')}>
            <IconPlus />
            Add user
          </Button>
        }
      >
        Administrators manage everything, viewers have read-only access.
      </SectionHead>
      <SectionHead action={<Switch label="Everybody needs a second factor" checked={required} onChange={(on) => void requireFactor(on)} />}>
        Everybody needs a second factor. Who has none sets it up at the next click. API tokens are not affected. You need one yourself
        before you can turn this on.
      </SectionHead>
      <Async state={users}>
        {(list) => (
          <div className="table-wrap">
            <table className="table stackable">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>State</th>
                  <th>Created</th>
                  <th>
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.map((u) => (
                  <tr key={u.id}>
                    <td data-label="User">
                      <strong>{u.username}</strong>
                      {u.id === me.id && <span className="sub">you</span>}
                    </td>
                    <td data-label="Role">{u.role === 'admin' ? 'Administrator' : 'Viewer'}</td>
                    <td data-label="State">
                      {u.disabled ? 'Disabled' : 'Active'}
                      {u.second_factor && ', second factor'}
                    </td>
                    <td data-label="Created">
                      <DateTime value={u.created_at} />
                    </td>
                    <td className="right actions">
                      <Button small aria-label={`Edit ${u.username}`} onClick={() => setEditing(u)}>
                        Edit
                      </Button>
                      {u.id !== me.id && (
                        <Button small variant="danger" aria-label={`Delete ${u.username}`} onClick={() => remove(u)}>
                          Delete
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Async>
      {editing && (
        <UserDialog
          user={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            toast('User saved');
            void users.reload();
          }}
        />
      )}
    </>
  );
}

function TokenDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (token: string) => void }) {
  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const form = useSubmit(async () => {
    const created = await api.post<APIToken & { token: string }>('/tokens', { name: name.trim(), role });
    onCreated(created.token);
  });
  return (
    <FormDialog title="Create API token" submitLabel="Create token" form={form} onClose={onClose}>
      <TextField
        label="Name"
        required
        maxLength={64}
        help="What the token is for, such as “Prometheus”."
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <RoleSelect value={role} onChange={setRole} />
    </FormDialog>
  );
}

function Tokens() {
  const { confirm, toast } = useFeedback();
  const tokens = useApi<APIToken[]>('/tokens');
  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);

  const remove = async (t: APIToken) => {
    if (
      !(await confirm({
        title: 'Revoke this token?',
        body: (
          <p>
            Everything that uses <strong className="name">{visible(t.name)}</strong> loses access immediately.
          </p>
        ),
        action: 'Revoke token',
        danger: true,
      }))
    )
      return;
    try {
      await api.del(`/tokens/${t.id}`);
      toast('Token revoked');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    await tokens.reload();
  };

  const create = (
    <Button variant="primary" onClick={() => setCreating(true)}>
      <IconPlus />
      Create token
    </Button>
  );

  return (
    <>
      <SectionHead action={tokens.data && tokens.data.length > 0 && create}>
        For scripts and monitoring. Send a token as <code>Authorization: Bearer …</code>; metrics are at <code>/api/v1/metrics</code>.
      </SectionHead>
      <Async state={tokens}>
        {(list) =>
          list.length === 0 ? (
            <Empty title="No API tokens" action={create}>
              Create one to read metrics or call the API without a user session.
            </Empty>
          ) : (
            <div className="table-wrap">
              <table className="table stackable">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Role</th>
                    <th>Last used</th>
                    <th>Created by</th>
                    <th>Created</th>
                    <th>
                      <span className="visually-hidden">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((t) => (
                    <tr key={t.id}>
                      <td data-label="Name">
                        <strong className="name">{visible(t.name)}</strong>
                      </td>
                      <td data-label="Role">{t.role === 'admin' ? 'Administrator' : 'Viewer'}</td>
                      <td data-label="Last used">
                        <RelativeTime value={t.last_used_at} />
                      </td>
                      <td data-label="Created by">{visible(t.created_by)}</td>
                      <td data-label="Created">
                        <DateTime value={t.created_at} />
                      </td>
                      <td className="right actions">
                        <Button small variant="danger" aria-label={`Revoke ${t.name}`} onClick={() => remove(t)}>
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
      {creating && (
        <TokenDialog
          onClose={() => setCreating(false)}
          onCreated={(token) => {
            setCreating(false);
            setSecret(token);
            void tokens.reload();
          }}
        />
      )}
      {secret && (
        <Dialog
          title="Copy your new token"
          onClose={() => setSecret(null)}
          footer={
            <Button variant="primary" onClick={() => setSecret(null)}>
              I have copied it
            </Button>
          }
        >
          <div className="stack">
            <Notice tone="warning" title="This token is shown only once">
              Snaphound stores a hash of it and cannot show it again. Keep it like a password.
            </Notice>
            <CodeBox text={secret} copyLabel="Copy token" />
          </div>
        </Dialog>
      )}
    </>
  );
}

/** The code of an authenticator app as a second step of the sign-in. */
export function SecondFactor() {
  const { user } = useSession();
  const { refresh } = useSessionStatus();
  const { toast } = useFeedback();
  const [password, setPassword] = useState('');
  const [made, setMade] = useState<{ secret: string; link: string } | null>(null);
  const [code, setCode] = useState('');

  const change = useSubmit(async () => {
    if (user.second_factor) {
      await api.post('/account/second-factor/off', { password });
      await refresh();
      toast('Second factor turned off');
    } else {
      setMade(await api.post<{ secret: string; link: string }>('/account/second-factor', { password }));
    }
    setPassword('');
  });
  const confirm = useSubmit(async () => {
    await api.put('/account/second-factor', { code });
    setMade(null);
    setCode('');
    await refresh();
    toast('Second factor turned on. Other sessions were signed out.');
  });

  if (made && !user.second_factor) {
    return (
      <Panel title="Second factor">
        <form className="stack" onSubmit={confirm.submit}>
          <p>
            Add an account to your authenticator app with this key, choosing a code that changes with the time. On the phone that
            holds the app, <a href={made.link}>this link</a> adds it for you.
          </p>
          <CodeBox text={made.secret} copyLabel="Copy key" />
          <p className="help">The key is shown only now. It is not on until the first code was right.</p>
          <TextField
            label="Code from the app"
            mono
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            maxLength={12}
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          {confirm.error && <Notice tone="error">{confirm.error}</Notice>}
          <div className="button-row">
            <Button type="submit" variant="primary" busy={confirm.busy}>
              Turn on
            </Button>
            <Button onClick={() => setMade(null)}>Cancel</Button>
          </div>
        </form>
      </Panel>
    );
  }
  return (
    <Panel title="Second factor">
      <form className="stack" onSubmit={change.submit}>
        <p>
          {user.second_factor
            ? 'On. Signing in asks for your password and a code from your authenticator app.'
            : 'Off. With it on, signing in also asks for a code from an authenticator app, so that a password somebody learned is not enough.'}
        </p>
        <p className="help">
          API tokens are not affected. Without the phone, an administrator removes the second factor under Users, or{' '}
          <code>snaphound reset-second-factor {user.username}</code> on the server does.
        </p>
        <input type="text" name="username" autoComplete="username" value={user.username} readOnly hidden />
        <TextField
          label="Your password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {change.error && <Notice tone="error">{change.error}</Notice>}
        <div className="button-row">
          <Button type="submit" variant={user.second_factor ? 'danger' : 'primary'} busy={change.busy}>
            {user.second_factor ? 'Turn off' : 'Set up'}
          </Button>
        </div>
      </form>
    </Panel>
  );
}

const themes: { value: ThemeChoice; label: string }[] = [
  { value: 'system', label: 'Same as system' },
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
];

function Account() {
  const { user } = useSession();
  const { toast } = useFeedback();
  const theme = useTheme();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const form = useSubmit(async () => {
    if (next !== repeat) {
      form.setError('The two new passwords do not match.');
      return;
    }
    await api.post('/account/password', { current, new: next });
    setCurrent('');
    setNext('');
    setRepeat('');
    toast('Password changed. Other sessions were signed out.');
  });
  return (
    <div className="settings-columns">
      <Panel title="Change password">
        <form className="stack" onSubmit={form.submit}>
          <input type="text" name="username" autoComplete="username" value={user.username} readOnly hidden />
          <TextField
            label="Current password"
            type="password"
            autoComplete="current-password"
            required
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
          <TextField
            label="New password"
            type="password"
            autoComplete="new-password"
            required
            minLength={MIN_PASSWORD}
            help={`At least ${MIN_PASSWORD} characters.`}
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
          <TextField
            label="Repeat new password"
            type="password"
            autoComplete="new-password"
            required
            value={repeat}
            onChange={(e) => setRepeat(e.target.value)}
          />
          {form.error && <Notice tone="error">{form.error}</Notice>}
          <div className="button-row">
            <Button type="submit" variant="primary" busy={form.busy}>
              Change password
            </Button>
          </div>
        </form>
      </Panel>
      <SecondFactor />
      <Panel title="Appearance">
        <fieldset className="fieldset">
          <legend className="visually-hidden">Theme</legend>
          <div className="segmented">
            {themes.map((t) => (
              <label key={t.value}>
                <input type="radio" name="theme" value={t.value} checked={theme === t.value} onChange={() => setTheme(t.value)} />
                <span>{t.label}</span>
              </label>
            ))}
          </div>
          <p className="help">Stored in this browser only.</p>
        </fieldset>
      </Panel>
    </div>
  );
}

function System() {
  const system = useApi<SystemInfo>('/system');
  return (
    <Async state={system}>
      {(s) => (
        <div className="settings-columns">
          <Panel title="Detection engines">
            <EngineList engines={s.engines} />
          </Panel>
          <Panel title="Server">
            <dl className="kv">
              <div>
                <dt>Version</dt>
                <dd className="mono">{s.version}</dd>
              </div>
              <div>
                <dt>Running for</dt>
                <dd>{formatUptime(s.uptime_sec)}</dd>
              </div>
            </dl>
          </Panel>
          <Panel title="Programs">
            <p className="muted">Repository types need their own program on the server. Plain folders need none.</p>
            <ul className="count-list">
              {Object.entries(s.tools)
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([name, ok]) => (
                  <li key={name}>
                    <span className="mono">{name}</span>
                    <span className={ok ? undefined : 'muted'}>{ok ? 'Installed' : 'Not installed'}</span>
                  </li>
                ))}
            </ul>
          </Panel>
        </div>
      )}
    </Async>
  );
}

const AUDIT_PAGE = 50;

function Audit() {
  const [offset, setOffset] = useState(0);
  const audit = useApi<AuditEntry[]>(`/audit${query({ limit: AUDIT_PAGE, offset })}`);
  return (
    <>
      <SectionHead>Sign-ins and every change made through the interface or the API.</SectionHead>
      <Async state={audit}>
        {(list) => (
          <>
            {list.length > 0 && (
              <div className="table-wrap">
                <table className="table stackable">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Target</th>
                      <th>Address</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((e) => (
                      <tr key={e.id}>
                        <td data-label="Time">
                          <DateTime value={e.at} />
                        </td>
                        <td data-label="Actor">
                          <span className="name">{visible(e.actor)}</span>
                        </td>
                        <td data-label="Action">
                          <span className="mono">{e.action}</span>
                        </td>
                        <td data-label="Target">
                          <PathText>{e.target}</PathText>
                          {e.detail && <span className="sub path">{visible(e.detail)}</span>}
                        </td>
                        <td data-label="Address">
                          <span className="mono">{e.ip}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {list.length === 0 && <p className="muted">No further entries.</p>}
            <Pagination offset={offset} limit={AUDIT_PAGE} count={list.length} onChange={setOffset} />
          </>
        )}
      </Async>
    </>
  );
}

const sections = [
  { key: 'notifications', label: 'Notifications', admin: false, component: Notifications },
  { key: 'users', label: 'Users', admin: true, component: Users },
  { key: 'tokens', label: 'API tokens', admin: true, component: Tokens },
  { key: 'account', label: 'Account', admin: false, component: Account },
  { key: 'system', label: 'System', admin: false, component: System },
  { key: 'audit', label: 'Audit log', admin: true, component: Audit },
];

export function Settings() {
  const { section } = useParams();
  const isAdmin = useIsAdmin();
  const visible = sections.filter((s) => isAdmin || !s.admin);
  const current = visible.find((s) => s.key === section);
  if (!current) return <Navigate to="/settings/notifications" replace />;
  const Section = current.component;
  // Alerts have their own place in the main navigation.
  if (current.key === 'notifications') {
    return (
      <>
        <PageHeader
          breadcrumb={<Link to="/protection">Protection</Link>}
          title="Messages to you"
          description="Where Snaphound writes when it finds something, or when a backup is missing."
        />
        <Section />
      </>
    );
  }
  const tabs = visible.filter((s) => s.key !== 'notifications');
  return (
    <>
      <PageHeader title="Settings" documentTitle={`${current.label} settings`} />
      <TabNav
        label="Settings sections"
        items={tabs.map((s) => ({ key: s.key, label: s.label, to: `/settings/${s.key}` }))}
        current={current.key}
      />
      <Section />
    </>
  );
}
