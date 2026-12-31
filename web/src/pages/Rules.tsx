import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { KnownFile, Rule, RuleInput, RuleItem, RuleKind, SystemInfo } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconPlus } from '../components/icons';
import {
  Async,
  Button,
  ButtonLink,
  Checkbox,
  Notice,
  PageHeader,
  Panel,
  RelativeTime,
  Switch,
  TextArea,
  TextField,
} from '../components/ui';
import { formatBytes, plural } from '../lib/format';
import { feedSwitch } from '../lib/guards';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible } from '../components/text';

interface SaveResult {
  id: number;
  matches?: number;
  /** Why a list could not be loaded from its address. It is saved all the same. */
  feed_error?: string;
}

const kindText = {
  yara: {
    title: 'YARA rules',
    explain: 'New rules apply to content scanned from now on. To check older backups, use the expert search.',
    add: 'Add YARA rules',
    empty: 'No YARA rules yet.',
  },
  hashes: {
    title: 'Hash lists',
    explain: 'SHA-256 lists are checked against the whole index as soon as you save them, including older backups.',
    add: 'Add hash list',
    empty: 'No hash lists yet.',
  },
} satisfies Record<RuleKind, Record<string, string>>;

function matchText(matches: number): string {
  return matches === 0
    ? 'No new matches in the index'
    : `${plural(matches, 'indexed file version')} matched and raised ${matches === 1 ? 'a finding' : 'findings'}`;
}

function RuleTable({ rules, isAdmin, onChanged }: { rules: RuleItem[]; isAdmin: boolean; onChanged: () => Promise<void> }) {
  const { confirm, toast } = useFeedback();
  const [busy, setBusy] = useState<number | null>(null);

  const run = async (id: number, fn: () => Promise<void>) => {
    setBusy(id);
    try {
      await fn();
      await onChanged();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(null);
  };

  const update = (r: RuleItem) =>
    run(r.id, async () => {
      const { note } = await api.post<{ note: string }>('/rules/feed');
      toast(`Up to date: ${note}`);
    });

  const toggle = (r: RuleItem, enabled: boolean) =>
    run(r.id, async () => {
      let input = feedSwitch(r, enabled);
      if (!r.feed) {
        // The list leaves out rule texts, and saving replaces the whole rule.
        const { kind, name, body, note, feed_url } = await api.get<Rule>(`/rules/${r.id}`);
        input = { kind, name, body, note, enabled, feed_url };
      }
      const saved = await api.put<SaveResult>(`/rules/${r.id}`, input);
      toast(
        saved.feed_error
          ? `Enabled, but the list could not be loaded: ${saved.feed_error}`
          : enabled && saved.matches !== undefined
          ? `Hash list enabled. ${matchText(saved.matches)}.`
          : enabled
            ? 'Rule enabled'
            : 'Rule disabled',
      );
    });

  const remove = async (r: RuleItem) => {
    const ok = await confirm({
      title: r.kind === 'yara' ? 'Delete these YARA rules?' : 'Delete this hash list?',
      body: (
        <p>
          <strong className="name">{visible(r.name)}</strong> will no longer be used for scans. Findings it already raised stay.
        </p>
      ),
      action: 'Delete',
      danger: true,
    });
    if (ok) {
      await run(r.id, async () => {
        await api.del(`/rules/${r.id}`);
        toast('Deleted');
      });
    }
  };

  return (
    <table className="table stackable">
      <thead>
        <tr>
          <th>Name</th>
          <th className="right">{rules[0]?.kind === 'hashes' ? 'Hashes' : 'Size'}</th>
          <th>Updated</th>
          <th>In use</th>
          {isAdmin && (
            <th>
              <span className="visually-hidden">Actions</span>
            </th>
          )}
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <td data-label="Name">
              {r.feed ? (
                <span className="name">{visible(r.name)}</span>
              ) : (
                <Link to={`/rules/${r.id}`} className="name strong-link">
                  {visible(r.name)}
                </Link>
              )}
              {r.note && <span className="sub path">{visible(r.note)}</span>}
              {r.feed_error && <span className="sub text-warning">The last update failed: {visible(r.feed_error)}</span>}
            </td>
            <td data-label={r.kind === 'hashes' ? 'Hashes' : 'Size'} className="right num">
              {r.kind === 'hashes' ? r.entries.toLocaleString('en-US') : formatBytes(r.bytes)}
            </td>
            <td data-label="Updated">
              <RelativeTime value={r.updated_at} />
            </td>
            <td data-label="In use">
              {isAdmin ? (
                <Switch label={`Use ${r.name}`} checked={r.enabled} disabled={busy !== null} onChange={(on) => toggle(r, on)} />
              ) : r.enabled ? (
                'Yes'
              ) : (
                'No'
              )}
            </td>
            {isAdmin && (
              <td className="right actions">
                {r.feed && (
                  <Button small disabled={busy !== null} onClick={() => update(r)}>
                    Update
                  </Button>
                )}
                <Button small variant="danger" disabled={busy !== null} aria-label={`Delete ${r.name}`} onClick={() => remove(r)}>
                  Delete
                </Button>
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Rules() {
  const isAdmin = useIsAdmin();
  const rules = useApi<RuleItem[]>('/rules');
  const system = useApi<SystemInfo>('/system');
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/protection">Protection</Link>}
        title="Own rules"
        description="For experts. Snaphound works without any of this."
      />
      <Async state={rules}>
        {(list) => (
          <div className="stack-lg">
            {(['yara', 'hashes'] as const).map((kind) => {
              const own = list.filter((r) => r.kind === kind);
              const text = kindText[kind];
              return (
                <Panel
                  key={kind}
                  flush
                  title={text.title}
                  actions={
                    isAdmin && (
                      <ButtonLink small to={`/rules/new?kind=${kind}`}>
                        <IconPlus size={14} />
                        {text.add}
                      </ButtonLink>
                    )
                  }
                >
                  <div className="panel-intro">
                    <p className="muted">{text.explain}</p>
                    {kind === 'yara' && system.data && !system.data.engines.yara_available && (
                      <Notice>YARA-X is not installed on the server. Rules are stored but have no effect until it is.</Notice>
                    )}
                    {own.length === 0 && <p>{text.empty}</p>}
                  </div>
                  {own.length > 0 && <RuleTable rules={own} isAdmin={isAdmin} onChanged={rules.reload} />}
                </Panel>
              );
            })}
            <KnownFiles isAdmin={isAdmin} />
            <VirusTotal isAdmin={isAdmin} />
          </div>
        )}
      </Async>
    </>
  );
}

/** The key for asking VirusTotal about a file when a finding is checked again. Off until a key is stored. */
function VirusTotal({ isAdmin }: { isAdmin: boolean }) {
  const state = useApi<{ enabled: boolean }>('/virustotal');
  const { toast } = useFeedback();
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const store = async (value: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.put('/virustotal', { key: value });
      await state.reload();
      setKey('');
      toast(value ? 'Key stored. VirusTotal is asked when you check a finding again' : 'Key removed. VirusTotal is no longer asked');
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };

  return (
    <Panel flush title="VirusTotal">
      <Async state={state}>
        {(vt) => (
          <form
            className="panel-intro form form-wide"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              void store(key.trim());
            }}
          >
            <p className="muted">
              Off unless you store a key. With a key, <i>Check again</i> asks VirusTotal about a file whose finding still matches and
              rests on one source. Three or more scanners that flag it confirm the finding. If VirusTotal has known the file for a
              month or more, at least 30 scanners looked at it and none flags it, the finding is ruled out. Only the SHA-256 is sent,
              never a file. VirusTotal learns which hashes you ask about; malware made for you alone is unknown there, and that
              rules nothing out.
            </p>
            <p>
              <strong>{vt.enabled ? 'A key is stored.' : 'No key is stored.'}</strong>
            </p>
            {isAdmin && (
              <TextField
                label={vt.enabled ? 'Replace the key' : 'API key'}
                help="From your account at virustotal.com. A free key answers four questions a minute. It is stored encrypted and never shown again."
                mono
                type="password"
                autoComplete="off"
                value={key}
                onChange={(e) => setKey(e.target.value)}
              />
            )}
            {error && (
              <Notice tone="error" title="Not saved">
                {error}
              </Notice>
            )}
            {isAdmin && (
              <div className="button-row">
                <Button type="submit" variant="primary" busy={busy} disabled={!key.trim()}>
                  Store key
                </Button>
                {vt.enabled && (
                  <Button busy={busy} onClick={() => void store('')}>
                    Remove key
                  </Button>
                )}
              </div>
            )}
          </form>
        )}
      </Async>
    </Panel>
  );
}

const knownText = (list: KnownFile[]) => list.map((k) => (k.label ? `${k.sha256}  ${k.label}` : k.sha256)).join('\n');

/** Hashes of harmless files that a signature keeps matching. */
function KnownFiles({ isAdmin }: { isAdmin: boolean }) {
  const known = useApi<KnownFile[]>('/known-files');
  const { toast } = useFeedback();
  const [body, setBody] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.put('/known-files', { body: body ?? '' });
      await known.reload();
      setBody(null);
      toast('Saved');
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };

  return (
    <Panel flush title="Known files">
      <Async state={known}>
        {(list) => (
          <form className="panel-intro form form-wide" onSubmit={save}>
            <p className="muted">
              A harmless file that a signature keeps matching, such as an installer that ships with a package. Its findings stay listed
              as false positives and no longer count, in every machine and under every name. Only the content decides, never the path. A
              hash that is also on one of your hash lists is not excused.
            </p>
            <TextArea
              label="Hashes"
              help="One SHA-256 per line. Text after the hash is kept as its label; lines starting with # are ignored. Take a hash off the list to open its findings again."
              mono
              rows={Math.min(Math.max(list.length + 2, 4), 14)}
              wrap="off"
              readOnly={!isAdmin}
              placeholder={placeholder.hashes}
              value={body ?? knownText(list)}
              onChange={(e) => setBody(e.target.value)}
            />
            {list.length > 0 && body === null && (
              <p className="muted">
                {plural(list.length, 'hash', 'hashes')}, the newest added by{' '}
                <span className="name">{visible(list[list.length - 1]?.added_by ?? '')}</span>{' '}
                <RelativeTime value={list[list.length - 1]?.added_at ?? ''} />.
              </p>
            )}
            {error && (
              <Notice tone="error" title="Not saved">
                <pre className="verbatim-block">{error}</pre>
              </Notice>
            )}
            {isAdmin && body !== null && (
              <div className="button-row">
                <Button type="submit" variant="primary" busy={busy}>
                  Save
                </Button>
                <Button variant="ghost" onClick={() => setBody(null)}>
                  Cancel
                </Button>
              </div>
            )}
          </form>
        )}
      </Async>
    </Panel>
  );
}

const placeholder = {
  yara: 'rule example\n{\n  strings:\n    $a = "text to find"\n  condition:\n    $a\n}',
  hashes:
    '# one SHA-256 per line, an optional label after it\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty file',
};

/** Hashes from published reports; MD5 and SHA-1 lines in it are left out. */
const signatureBase = 'https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt';

function EditorForm({ kind, rule }: { kind: RuleKind; rule?: Rule }) {
  const navigate = useNavigate();
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [name, setName] = useState(rule?.name ?? '');
  const [note, setNote] = useState(rule?.note ?? '');
  const [body, setBody] = useState(rule?.body ?? '');
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [feedUrl, setFeedUrl] = useState(rule?.feed_url ?? '');
  const [feedKey, setFeedKey] = useState<string | null>(null);
  const loaded = kind === 'hashes' && feedUrl.trim() !== '';
  // The stored header is for the stored address and is not sent to another one.
  const moved = !!rule?.feed_key_set && feedUrl.trim() !== rule.feed_url;
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const input: RuleInput = { kind, name: name.trim(), body: loaded ? '' : body, enabled, note: note.trim() };
    if (loaded) {
      input.feed_url = feedUrl.trim();
      if (feedKey !== null || moved) input.feed_key = feedKey ?? '';
    }
    try {
      const saved = rule ? await api.put<SaveResult>(`/rules/${rule.id}`, input) : await api.post<SaveResult>('/rules', input);
      if (saved.feed_error) toast(`Saved, but the list could not be loaded: ${saved.feed_error}`, 'error');
      else toast(saved.matches === undefined ? 'Saved' : `Saved. ${matchText(saved.matches)}.`);
      navigate('/rules');
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <form className="form form-wide" onSubmit={submit}>
      <p className="muted">{kindText[kind].explain}</p>
      <div className="field-row">
        <TextField label="Name" required maxLength={80} readOnly={!isAdmin} value={name} onChange={(e) => setName(e.target.value)} />
        <TextField label="Note" optional maxLength={500} readOnly={!isAdmin} value={note} onChange={(e) => setNote(e.target.value)} />
      </div>
      {kind === 'hashes' && !rule && isAdmin && !loaded && body === '' && (
        <p className="muted">
          A public list to start with: hashes of malware from published reports, kept by the signature-base project.{' '}
          <button
            type="button"
            className="link-btn"
            onClick={() => {
              setName(name || 'signature-base');
              setFeedUrl(signatureBase);
            }}
          >
            Fill in its address
          </button>
          . Snaphound then asks GitHub for it once a day.
        </p>
      )}
      {kind === 'hashes' && (
        <div className="field-row">
          <TextField
            label="Load from an address"
            optional
            type="url"
            maxLength={2000}
            placeholder="https://"
            help="Loaded once a day. The list there has the format below. Leave empty to type the hashes in."
            readOnly={!isAdmin}
            value={feedUrl}
            onChange={(e) => setFeedUrl(e.target.value)}
          />
          {loaded && (
            <TextField
              label="Request header"
              optional
              type="password"
              autoComplete="off"
              maxLength={1000}
              placeholder={rule?.feed_key_set && !moved ? 'Stored. Type to replace it' : 'Auth-Key: …'}
              help={
                moved
                  ? 'The stored header belongs to the old address. Enter it again if this one needs it, or leave this empty.'
                  : 'For an address that wants a key, as “Name: value”. Stored encrypted and sent to this address only.'
              }
              readOnly={!isAdmin}
              value={feedKey ?? ''}
              onChange={(e) => setFeedKey(e.target.value)}
            />
          )}
        </div>
      )}
      {loaded ? (
        <p className="muted">
          {rule?.feed_url === feedUrl.trim() && rule.entries > 0
            ? `${plural(rule.entries, 'hash', 'hashes')} loaded from there.`
            : 'The hashes are loaded when you save.'}{' '}
          One SHA-256 per line; text after the hash is its label, lines starting with # are ignored, and so are lines with an MD5 or SHA-1.
        </p>
      ) : (
      <TextArea
        label={kind === 'yara' ? 'Rule text' : 'Hashes'}
        help={
          kind === 'yara'
            ? 'One or more YARA rules. Include directives are not allowed.'
            : 'One SHA-256 per line. Text after the hash is kept as its label; lines starting with # are ignored.'
        }
        mono
        required
        rows={18}
        wrap="off"
        readOnly={!isAdmin}
        placeholder={placeholder[kind]}
        value={body}
        onChange={(e) => setBody(e.target.value)}
      />
      )}
      {error && (
        <Notice tone="error" title="Not saved">
          <pre className="verbatim-block">{error}</pre>
        </Notice>
      )}
      {isAdmin ? (
        <>
          <Checkbox label="Use for scans" checked={enabled} onChange={setEnabled} />
          <div className="button-row">
            <Button type="submit" variant="primary" busy={busy}>
              Save
            </Button>
            <ButtonLink to="/rules" variant="ghost">
              Cancel
            </ButtonLink>
          </div>
        </>
      ) : (
        <Notice>Changing rules needs the administrator role.</Notice>
      )}
    </form>
  );
}

export function RuleEditor() {
  const { id } = useParams();
  const [params] = useSearchParams();
  const isNew = id === undefined;
  const rule = useApi<Rule>(isNew ? null : `/rules/${id}`);
  const kind: RuleKind = rule.data?.kind ?? (params.get('kind') === 'hashes' ? 'hashes' : 'yara');
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/rules">Own rules</Link>}
        title={isNew ? kindText[kind].add : rule.data ? <span className="path-title">{visible(rule.data.name)}</span> : 'Rule'}
        documentTitle={isNew ? kindText[kind].add : (rule.data?.name ?? 'Rule')}
      />
      {isNew ? <EditorForm key={kind} kind={kind} /> : <Async state={rule}>{(r) => <EditorForm kind={r.kind} rule={r} />}</Async>}
    </>
  );
}
