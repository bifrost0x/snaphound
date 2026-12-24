import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Rule, RuleInput, RuleItem, RuleKind, SystemInfo } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconPlus } from '../components/icons';
import {
  Async,
  Button,
  ButtonLink,
  Checkbox,
  CodeBox,
  Notice,
  PageHeader,
  Panel,
  RelativeTime,
  Switch,
  TextArea,
  TextField,
} from '../components/ui';
import { formatBytes, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible } from '../components/text';

interface SaveResult {
  id: number;
  matches?: number;
}

const kindText = {
  yara: {
    title: 'YARA rules',
    explain: 'New rules apply to content scanned from now on. To check older snapshots, start a hunt.',
    add: 'Add YARA rules',
    empty: 'No YARA rules yet.',
  },
  hashes: {
    title: 'Hash lists',
    explain: 'SHA-256 lists are checked against the whole index as soon as you save them, including older snapshots.',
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
      // The list leaves out rule texts, and saving replaces the whole rule.
      const full = await api.get<Rule>(`/rules/${r.id}`);
      const input: RuleInput = { kind: full.kind, name: full.name, body: full.body, note: full.note, enabled };
      const saved = await api.put<SaveResult>(`/rules/${r.id}`, input);
      toast(
        enabled && saved.matches !== undefined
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

/** Offers signatures to those who have none. Nothing is downloaded before the click. */
function Starter({ engines, feed, onChanged }: { engines: SystemInfo['engines']; feed: boolean; onChanged: () => Promise<void> }) {
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  if (feed && engines.clamav_address) return null;

  const start = async () => {
    setBusy(true);
    setError('');
    try {
      const { note } = await api.post<{ note: string }>('/rules/feed');
      toast(`In use: ${note}`);
      await onChanged();
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };

  return (
    <Panel title="Known malware">
      <div className="stack-lg">
        {!feed && engines.yara_available && (
          <section className="stack">
            <h3>Public YARA rules</h3>
            <p className="prose">
              YARA Forge Core is a selection of about 5,000 rules by many authors, chosen for few false alarms. This server downloads it from
              github.com now and once a week. Nothing about your backups is sent. Each rule keeps the license of its author, and some have
              none.
            </p>
            {error && (
              <Notice tone="error" title="The rules could not be loaded">
                <span className="verbatim">{error}</span>
              </Notice>
            )}
            <div className="button-row">
              <Button variant="primary" busy={busy} onClick={start}>
                Download and use
              </Button>
            </div>
          </section>
        )}
        {!engines.clamav_address && (
          <section className="stack">
            <h3>ClamAV</h3>
            <p className="prose">
              A virus scanner with signatures that are updated every day. It needs about 2 GB of memory. With Docker Compose run these two
              commands next to compose.yaml:
            </p>
            <CodeBox
              text={"echo 'SNAPHOUND_CLAMD=clamav:3310' >> .env\ndocker compose --profile clamav up -d"}
              copyLabel="Copy commands"
            />
          </section>
        )}
        <p className="help">
          Set this up before you add a source. Rules apply to files read from then on; older snapshots are searched only by a hunt.
        </p>
      </div>
    </Panel>
  );
}

export function Rules() {
  const isAdmin = useIsAdmin();
  const rules = useApi<RuleItem[]>('/rules');
  const system = useApi<SystemInfo>('/system');
  return (
    <>
      <PageHeader title="Rules" description="Signatures and indicators for known malware, used in addition to the built-in encryption analysis." />
      <Async state={rules}>
        {(list) => (
          <div className="stack-lg">
            {isAdmin && system.data && (
              <Starter
                engines={system.data.engines}
                feed={list.some((r) => r.feed)}
                onChanged={async () => {
                  await Promise.all([rules.reload(), system.reload()]);
                }}
              />
            )}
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
                      <Notice>YARA is not installed on the server. Rules are stored but have no effect until it is.</Notice>
                    )}
                    {own.length === 0 && <p>{text.empty}</p>}
                  </div>
                  {own.length > 0 && <RuleTable rules={own} isAdmin={isAdmin} onChanged={rules.reload} />}
                </Panel>
              );
            })}
          </div>
        )}
      </Async>
    </>
  );
}

const placeholder = {
  yara: 'rule example\n{\n  strings:\n    $a = "text to find"\n  condition:\n    $a\n}',
  hashes:
    '# one SHA-256 per line, an optional label after it\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty file',
};

function EditorForm({ kind, rule }: { kind: RuleKind; rule?: Rule }) {
  const navigate = useNavigate();
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const [name, setName] = useState(rule?.name ?? '');
  const [note, setNote] = useState(rule?.note ?? '');
  const [body, setBody] = useState(rule?.body ?? '');
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const input: RuleInput = { kind, name: name.trim(), body, enabled, note: note.trim() };
    try {
      const saved = rule ? await api.put<SaveResult>(`/rules/${rule.id}`, input) : await api.post<SaveResult>('/rules', input);
      toast(saved.matches === undefined ? 'Saved' : `Saved. ${matchText(saved.matches)}.`);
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
        breadcrumb={<Link to="/rules">Rules</Link>}
        title={isNew ? kindText[kind].add : rule.data ? <span className="path-title">{visible(rule.data.name)}</span> : 'Rule'}
        documentTitle={isNew ? kindText[kind].add : (rule.data?.name ?? 'Rule')}
      />
      {isNew ? <EditorForm key={kind} kind={kind} /> : <Async state={rule}>{(r) => <EditorForm kind={r.kind} rule={r} />}</Async>}
    </>
  );
}
