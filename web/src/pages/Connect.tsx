import { useState, type ReactNode } from 'react';
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom';
import { errorText } from '../api/client';
import type { Discovery, FoundSource, Source, SourceInput, SourceKind } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconCheck, IconChevronRight } from '../components/icons';
import { Hound } from '../components/Hound';
import { PBSSetup } from '../components/PBSSetup';
import { Scene } from '../components/Scene';
import { SourceForm } from '../components/SourceForm';
import { PathText, visible, visibleText } from '../components/text';
import { Async, Button, ButtonLink, Empty, PageTitle } from '../components/ui';
import { plural } from '../lib/format';
import { connect } from '../lib/source';
import type { Look } from '../lib/hound';
import { useApi } from '../lib/useApi';

/** A small version of the scene on the home page, with a hound still without stripes. */
function ConnectHeader({
  back,
  title,
  text,
  documentTitle,
}: {
  back: ReactNode;
  title: ReactNode;
  text?: ReactNode;
  documentTitle: string;
}) {
  return (
    <Scene tone="none">
      <PageTitle>{documentTitle}</PageTitle>
      <div className="scene-small">
        <div>
          <nav className="breadcrumb" aria-label="Breadcrumb">
            {back}
          </nav>
          <h1 className="stage-title">{title}</h1>
          {text && <p className="stage-lead">{text}</p>}
        </div>
        <Hound looks={blank} className="hound-connect" />
      </div>
    </Scene>
  );
}

/** The kinds in the words of somebody who makes backups, the most common first. */
const choices: { id: string; title: string; text: string }[] = [
  { id: 'pbs', title: 'Proxmox Backup Server', text: 'Virtual machines, containers and hosts' },
  { id: 'dir', title: 'Folders and snapshots', text: 'rsnapshot, rsync, ZFS, Btrfs, Snapper' },
  { id: 'restic', title: 'restic', text: 'Also Backrest, Autorestic and resticprofile' },
  { id: 'borg', title: 'Borg', text: 'Also Vorta and borgmatic' },
  { id: 'kopia', title: 'Kopia', text: 'Folder, S3, B2 or SFTP' },
];

const titleOf = (kind: SourceKind) => choices.find((c) => c.id === kind.id)?.title ?? kind.name;
const blank: Look[] = Array.from({ length: 6 }, () => 'waiting');

function FoundRow({ item: f, name, onConnected }: { item: FoundSource; name: string; onConnected: () => Promise<void> }) {
  const { toast } = useFeedback();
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
          {f.snapshots ? plural(f.snapshots, 'snapshot') : name} in <PathText>{f.path}</PathText>
        </span>
      </div>
      {f.connected ? (
        <span className="found-done">
          <IconCheck size={18} /> Connected
        </span>
      ) : f.kind === 'dir' ? (
        <Button variant="primary" busy={busy} disabled={busy} onClick={start}>
          Connect
        </Button>
      ) : (
        <ButtonLink to={`/sources/new?kind=${f.kind}`} state={{ preset: f.values }} variant="primary">
          {f.kind === 'pbs' ? 'Connect' : 'Enter password'}
        </ButtonLink>
      )}
    </li>
  );
}

function Picker({ kinds }: { kinds: SourceKind[] }) {
  const discovery = useApi<Discovery>('/sources/discover');
  const known = choices.filter((c) => kinds.some((k) => k.id === c.id));
  const found = [...(discovery.data?.found ?? [])].sort((a, b) => Number(a.connected) - Number(b.connected));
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
            is the variable <code>SNAPHOUND_BACKUPS</code>.
          </p>
        ) : (
          <ul className="found-list">
            {found.map((f) => (
              <FoundRow key={f.path} item={f} name={choices.find((c) => c.id === f.kind)?.title ?? f.kind} onConnected={discovery.reload} />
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
              <Link to={`/sources/new?kind=${c.id}`} className="choice">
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

const intro: Record<string, string> = {
  pbs: 'Three questions: the address, a token that can only read, and the datastore.',
  dir: 'The folder that has one subfolder per snapshot.',
  restic: 'The location and password you use with restic.',
  borg: 'The location and passphrase you use with Borg.',
  kopia: 'The location and password you use with Kopia.',
};

export function SourceNew() {
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const [params] = useSearchParams();
  const location = useLocation();
  const selected = params.get('kind');
  const preset = (location.state as { preset?: Record<string, string> } | null)?.preset;
  const kind = kinds.data?.find((k) => k.id === selected);
  return (
    <>
      <ConnectHeader
        back={kind ? <Link to="/sources/new">Connect a backup</Link> : <Link to="/sources">Connected backups</Link>}
        title={kind ? titleOf(kind) : 'Connect a backup'}
        documentTitle={kind ? titleOf(kind) : 'Connect a backup'}
        text={kind ? (intro[kind.id] ?? kind.description) : 'Snaphound only reads. It never changes or deletes a backup.'}
      />
      <Async state={kinds}>
        {(list) =>
          !kind ? (
            <Picker kinds={list} />
          ) : kind.id === 'pbs' ? (
            <PBSSetup key={location.key} kind={kind} preset={preset} />
          ) : (
            <SourceForm key={location.key} kind={kind} preset={preset} />
          )
        }
      </Async>
    </>
  );
}

export function SourceEdit() {
  const { id } = useParams();
  const kinds = useApi<SourceKind[]>('/source-kinds');
  const sources = useApi<Source[]>('/sources');
  const source = sources.data?.find((s) => String(s.id) === id);
  return (
    <>
      <ConnectHeader
        back={<Link to="/sources">Connected backups</Link>}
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
