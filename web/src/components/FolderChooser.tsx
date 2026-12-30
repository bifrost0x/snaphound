import { useState } from 'react';
import type { Folders, FoundSource, SourceKind } from '../api/types';
import { plural } from '../lib/format';
import { kindTitle } from '../lib/source';
import { IconCheck } from './icons';
import { PathText, visible } from './text';
import { Button, Notice, TextField } from './ui';

const focus = (e: HTMLElement | null) => e?.focus();

/** What the folder is asked for, in the words of each program. */
const folderQuestion: Record<string, { title: string; text: string }> = {
  dir: { title: 'Which folder holds the backups?', text: 'The one that has a subfolder per backup, such as daily.0, daily.1 or 2026-12-01.' },
  vzdump: { title: 'Which folder holds the dumps?', text: 'The one with the vzdump-qemu-… and vzdump-lxc-… files. Proxmox VE calls it dump.' },
  restic: { title: 'Which folder is the repository?', text: 'The one with config, data, index, keys and snapshots in it.' },
  borg: { title: 'Which folder is the repository?', text: 'The one with config and data in it.' },
  kopia: { title: 'Which folder is the repository?', text: 'The one with the file kopia.repository in it.' },
};

const holds = (f: Pick<FoundSource, 'kind' | 'snapshots'>) =>
  f.snapshots ? `${kindTitle(f.kind)}, ${plural(f.snapshots, 'backup')}` : `${kindTitle(f.kind)} repository`;

export interface ChooserProps {
  kind: SourceKind;
  pathKey: string;
  onChoose: (values: Record<string, string>) => void;
}

/**
 * Walks through folders. A folder that holds what is looked for is offered
 * as it is; any other can be opened or taken anyway.
 */
export function FolderChooser({
  kind,
  pathKey,
  onChoose,
  list: d,
  error,
  onOpen,
  machine,
}: ChooserProps & {
  list: Folders | undefined;
  error: string;
  /** Lists another folder; an empty path stands for the first one. */
  onOpen: (path: string) => void;
  /** The other machine the folders are on. */
  machine?: string;
}) {
  const [typed, setTyped] = useState('');
  const ask = folderQuestion[kind.id] ?? { title: 'Which folder is it?', text: '' };
  const here = d?.found?.kind === kind.id ? d.found : undefined;
  // The folder handed to the container is empty, or none was handed to it.
  const nothing = !!d && !machine && !d.parent && !here && d.folders.length === 0;
  const elsewhere = kind.places?.some((p) => p.id === 'sftp');
  const choose = (values: Record<string, string>) => {
    // What was recognised in another folder must not stay behind.
    const rest = kind.fields.filter((f) => f.key === 'name' || f.key === 'subdir').map((f) => [f.key, '']);
    onChoose({ ...Object.fromEntries(rest), ...values });
  };
  return (
    <section className="confirm folders" aria-labelledby="folders-title">
      <h2 id="folders-title" tabIndex={-1} ref={focus}>
        {ask.title}
      </h2>
      <p>{ask.text}</p>
      {error && (
        <Notice
          tone="error"
          title="The folder cannot be read"
          action={
            !d && (
              <Button small onClick={() => onOpen('')}>
                Back to the first folder
              </Button>
            )
          }
        >
          <span className="verbatim">{error}</span>
        </Notice>
      )}
      {!d ? (
        !error && (
          <p className="muted" role="status">
            Reading the folders
          </p>
        )
      ) : (
        <>
          {d.path && (
            <p className="folders-path">
              <PathText>{d.path}</PathText>
              {d.parent && (
                <Button small onClick={() => onOpen(d.parent)}>
                  Up
                </Button>
              )}
            </p>
          )}
          {here && !d.connected.includes(d.path) && (
            <p className="folders-here">
              <span>This folder holds {here.snapshots ? plural(here.snapshots, 'backup') : 'the repository'}.</span>
              <Button variant="primary" onClick={() => choose(here.values)}>
                Use this folder
              </Button>
            </p>
          )}
          {nothing ? (
            <div className="prose stack">
              <p>
                This server sees no folder with backups. Snaphound runs in a container and sees only the folder that was handed to it. Set
                the variable <code>SNAPHOUND_BACKUPS</code> of the stack to the folder on the host, start it again and come back.
              </p>
              {elsewhere && <p>Are the backups on a NAS or another server? Then choose the other machine above; nothing has to be set for that.</p>}
            </div>
          ) : d.folders.length > 0 ? (
            <ul className="folder-list">
              {d.folders.map((f) => {
                const match = f.found?.kind === kind.id;
                return (
                  <li key={f.path}>
                    <button type="button" className="folder-open" onClick={() => onOpen(f.path)}>
                      <strong className="name">{visible(f.name)}</strong>
                      {f.found && <span className="muted">{holds(f.found)}</span>}
                    </button>
                    {d.connected.includes(f.path) ? (
                      <span className="found-done">
                        <IconCheck size={18} /> Connected
                      </span>
                    ) : match ? (
                      <Button variant={here ? 'default' : 'primary'} onClick={() => choose(f.found!.values)}>
                        Choose
                      </Button>
                    ) : (
                      <Button onClick={() => onOpen(f.path)}>Open</Button>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            !here && <p className="muted">No folders in here.</p>
          )}
          {d.cut && <p className="help">There are more folders than are listed here. Enter the path below if yours is missing.</p>}
          {d.path && d.path !== '/' && !here && !nothing && (
            <p>
              <Button onClick={() => choose({ [pathKey]: d.path })}>Use this folder anyway</Button>
            </p>
          )}
        </>
      )}
      <details className="more">
        <summary>
          Enter the path <span>as {machine ? visible(machine) : 'this server'} sees it</span>
        </summary>
        <div className="answer-row">
          <TextField
            label="Path"
            autoComplete="off"
            spellCheck={false}
            placeholder={machine ? '/srv/…' : '/backups/…'}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
          <Button disabled={!typed.trim().startsWith('/')} onClick={() => choose({ [pathKey]: typed.trim() })}>
            Use
          </Button>
        </div>
      </details>
    </section>
  );
}
