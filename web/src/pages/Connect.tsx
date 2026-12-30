import { useState } from 'react';
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom';
import { errorText } from '../api/client';
import type { Discovery, FoundSource, Source, SourceInput, SourceKind } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconCheck, IconChevronRight } from '../components/icons';
import { PBSSetup } from '../components/PBSSetup';
import { GuidedSetup } from '../components/GuidedSetup';
import { SourceForm } from '../components/SourceForm';
import { PathText, visible, visibleText } from '../components/text';
import { Async, Button, ButtonLink, Empty, PageHeader } from '../components/ui';
import { plural } from '../lib/format';
import { choices, connect, kindTitle } from '../lib/source';
import { useSetupPath } from '../lib/setupPath';
import { useApi } from '../lib/useApi';

export const titleOf = (kind: SourceKind) => (kindTitle(kind.id) === kind.id ? kind.name : kindTitle(kind.id));

function FoundRow({ item: f, name, onConnected }: { item: FoundSource; name: string; onConnected: () => Promise<void> }) {
  const { toast } = useFeedback();
  const { base } = useSetupPath();
  const [busy, setBusy] = useState(false);
  const start = async () => {
    setBusy(true);
    try {
      const input: SourceInput = {
        name: f.name.slice(0, 80),
        kind: f.kind,
        values: f.values,
        interval_sec: 3600,
        backfill: 30,
        enabled: true,
      };
      await connect(input);
      toast(`${visibleText(f.name)} is connected. The first scan starts now.`);
      await onConnected();
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };
  return (
    <li className="found">
      <div>
        <strong className="name">{visible(f.name)}</strong>
        <span className="muted">
          {f.snapshots ? plural(f.snapshots, 'backup') : name} in <PathText>{f.path}</PathText>
        </span>
        {f.same_name && <span className="muted">A datastore with this name is connected already. It may be this one.</span>}
      </div>
      {f.connected ? (
        <span className="found-done">
          <IconCheck size={18} /> Connected
        </span>
      ) : f.kind === 'dir' || f.kind === 'vzdump' ? (
        <Button variant="primary" busy={busy} disabled={busy} onClick={start}>
          Connect
        </Button>
      ) : (
        <ButtonLink to={`${base}?kind=${f.kind}`} state={{ preset: f.values }} variant={f.same_name ? 'default' : 'primary'}>
          {f.kind === 'pbs' ? 'Connect' : 'Enter password'}
        </ButtonLink>
      )}
    </li>
  );
}

function Picker({ kinds, onConnected }: { kinds: SourceKind[]; onConnected?: () => void }) {
  const { base } = useSetupPath();
  const discovery = useApi<Discovery>('/sources/discover');
  const known = choices.filter((c) => kinds.some((k) => k.id === c.id));
  const found = [...(discovery.data?.found ?? [])].sort(
    (a, b) => Number(a.connected || !!a.same_name) - Number(b.connected || !!b.same_name),
  );
  const roots = (discovery.data?.roots ?? []).join(', ');
  return (
    <div className="connect">
      <section aria-labelledby="found-title">
        <h2 id="found-title">Found on this server</h2>
        {discovery.error ? (
          <p className="text-warning">The search failed: {errorText(discovery.error)}</p>
        ) : !discovery.data ? (
          <p className="muted" role="status">
            Looking for backups
          </p>
        ) : found.length === 0 ? (
          <p className="prose muted">
            Nothing in <PathText>{roots}</PathText>. If your backups are on this server, make their folder available there. With Docker that
            is the variable <code>SNAPHOUND_BACKUPS</code>. For backups on another machine choose the program below.
          </p>
        ) : (
          <ul className="found-list">
            {found.map((f) => (
              <FoundRow key={f.path} item={f} name={kindTitle(f.kind)} onConnected={async () => {
                  onConnected?.();
                  await discovery.reload();
                }} />
            ))}
          </ul>
        )}
        {discovery.data?.partial && (
          <p className="help">There are too many folders to look at all of them. Choose the kind if yours is missing.</p>
        )}
      </section>
      <section aria-labelledby="kind-title">
        <h2 id="kind-title">{found.length > 0 ? 'Somewhere else' : 'What do you back up with?'}</h2>
        <ul className="choices">
          {known.map((c) => (
            <li key={c.id}>
              <Link to={`${base}?kind=${c.id}`} className="choice">
                <span>
                  <strong>{c.title}</strong>
                  <span className="muted">{c.text}</span>
                </span>
                <IconChevronRight size={20} />
              </Link>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

export const intro: Record<string, string> = {
  pbs: 'Three questions: the address, a token that can only read, and the datastore.',
  dir: 'Where the folder is, on this server or on another machine. Snaphound shows you what it finds there.',
  vzdump: 'Where the dumps are, on this server or on another machine. Snaphound shows you what it finds there.',
  restic: 'Where the repository is, then the password you use with restic.',
  borg: 'Where the repository is, then the passphrase you use with Borg.',
  kopia: 'Where the repository is, then the password you use with Kopia.',
};

export function SourceNew() {
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const [params] = useSearchParams();
  const selected = params.get('kind');
  const kind = kinds.data?.find((k) => k.id === selected);
  return (
    <>
      <PageHeader
        breadcrumb={kind ? <Link to="/sources/new">Connect a backup</Link> : <Link to="/sources">Connected backups</Link>}
        title={kind ? titleOf(kind) : 'Connect a backup'}
        documentTitle={kind ? titleOf(kind) : 'Connect a backup'}
        description={kind ? (intro[kind.id] ?? kind.description) : 'Snaphound only reads. It never changes or deletes a backup.'}
      />
      <Connecting />
    </>
  );
}

/** Finds or asks for a backup and connects it. Which kind is in the address. */
export function Connecting({ onConnected }: { onConnected?: () => void }) {
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const [params] = useSearchParams();
  const location = useLocation();
  const preset = (location.state as { preset?: Record<string, string> } | null)?.preset;
  return (
    <Async state={kinds}>
      {(list) => {
        const kind = list.find((k) => k.id === params.get('kind'));
        if (!kind) return <Picker kinds={list} onConnected={onConnected} />;
        const Setup = kind.id === 'pbs' ? PBSSetup : GuidedSetup;
        return <Setup key={location.key} kind={kind} preset={preset} />;
      }}
    </Async>
  );
}

export function SourceEdit() {
  const { id } = useParams();
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const sources = useApi<Source[]>('/sources');
  const source = sources.data?.find((s) => String(s.id) === id);
  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/sources">Connected backups</Link>}
        title={source ? visible(source.name) : 'Edit backup'}
        documentTitle={source ? `Edit ${source.name}` : 'Edit backup'}
      />
      <Async state={sources}>
        {() => (
          <Async state={kinds}>
            {(list) => {
              const kind = list.find((k) => k.id === source?.kind);
              if (!source || !kind) {
                return (
                  <Empty title="This backup is not connected" action={<ButtonLink to="/sources">Show connected backups</ButtonLink>}>
                    It may have been removed.
                  </Empty>
                );
              }
              return <SourceForm kind={kind} source={source} />;
            }}
          </Async>
        )}
      </Async>
    </>
  );
}
