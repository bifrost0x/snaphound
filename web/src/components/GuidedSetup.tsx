import { useState, type FormEvent } from 'react';
import { errorText } from '../api/client';
import type { Folders, FoundSource, SourceKind } from '../api/types';
import { plural } from '../lib/format';
import { fieldsAt, kindTitle, placeOf } from '../lib/source';
import { useSetupPath } from '../lib/setupPath';
import { useApi } from '../lib/useApi';
import { DynamicFields } from './DynamicFields';
import { IconCheck } from './icons';
import { MoreOptions, SaveProblem, useSourceDraft } from './SourceForm';
import { PathText, visible } from './text';
import { Button, ButtonLink, Notice, TextField } from './ui';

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

/**
 * Walks through the folders this server may read. A folder that holds what
 * is looked for is offered as it is; any other can be opened or taken anyway.
 */
function FolderChooser({ kind, pathKey, onChoose }: { kind: SourceKind; pathKey: string; onChoose: (values: Record<string, string>) => void }) {
  const [path, setPath] = useState('');
  const list = useApi<Folders>(`/sources/browse${path ? `?path=${encodeURIComponent(path)}` : ''}`);
  const [typed, setTyped] = useState('');
  const ask = folderQuestion[kind.id] ?? { title: 'Which folder is it?', text: '' };
  const d = list.data;
  const here = d?.found?.kind === kind.id ? d.found : undefined;
  return (
    <section className="confirm folders" aria-labelledby="folders-title">
      <h2 id="folders-title" tabIndex={-1} ref={focus}>
        {ask.title}
      </h2>
      <p>{ask.text}</p>
      {list.error ? (
        <Notice
          tone="error"
          title="The folder cannot be read"
          action={
            path && (
              <Button small onClick={() => setPath('')}>
                Back to the first folder
              </Button>
            )
          }
        >
          <span className="verbatim">{errorText(list.error)}</span>
        </Notice>
      ) : !d ? (
        <p className="muted" role="status">
          Reading the folders
        </p>
      ) : (
        <>
          {d.path && (
            <p className="folders-path">
              <PathText>{d.path}</PathText>
              {d.parent && (
                <Button small onClick={() => setPath(d.parent)}>
                  Up
                </Button>
              )}
            </p>
          )}
          {here && !d.connected.includes(d.path) && (
            <p className="folders-here">
              <span>This folder holds {here.snapshots ? plural(here.snapshots, 'backup') : 'the repository'}.</span>
              <Button variant="primary" onClick={() => onChoose(here.values)}>
                Use this folder
              </Button>
            </p>
          )}
          {d.folders.length > 0 ? (
            <ul className="folder-list">
              {d.folders.map((f) => {
                const match = f.found?.kind === kind.id;
                return (
                  <li key={f.path}>
                    <button type="button" className="folder-open" onClick={() => setPath(f.path)}>
                      <strong className="name">{visible(f.name)}</strong>
                      {f.found && <span className="muted">{holds(f.found)}</span>}
                    </button>
                    {d.connected.includes(f.path) ? (
                      <span className="found-done">
                        <IconCheck size={18} /> Connected
                      </span>
                    ) : match ? (
                      <Button variant={here ? 'default' : 'primary'} onClick={() => onChoose(f.found!.values)}>
                        Choose
                      </Button>
                    ) : (
                      <Button onClick={() => setPath(f.path)}>Open</Button>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : d.path && !here ? (
            <p className="muted">No folders in here.</p>
          ) : (
            !d.path && (
              <p className="prose">
                This server sees no folder with backups. Snaphound runs in a container and sees only the folder that was handed to it. Set
                the variable <code>SNAPHOUND_BACKUPS</code> of the stack to the folder on the host, start it again and come back.
              </p>
            )
          )}
          {d.cut && <p className="help">There are more folders than are listed here. Enter the path below if yours is missing.</p>}
          {d.path && !here && (
            <p>
              <Button onClick={() => onChoose({ [pathKey]: d.path })}>Use this folder anyway</Button>
            </p>
          )}
        </>
      )}
      <details className="more">
        <summary>
          Enter the path <span>as this server sees it</span>
        </summary>
        <div className="answer-row">
          <TextField label="Path" autoComplete="off" spellCheck={false} placeholder="/backups/…" value={typed} onChange={(e) => setTyped(e.target.value)} />
          <Button disabled={!typed.trim().startsWith('/')} onClick={() => onChoose({ [pathKey]: typed.trim() })}>
            Use
          </Button>
        </div>
      </details>
    </section>
  );
}

/**
 * Connects a backup in the order somebody would explain it: where it is,
 * which folder or address, then the password. Folders are chosen from what
 * the server sees and are never typed from memory.
 */
export function GuidedSetup({ kind, preset }: { kind: SourceKind; preset?: Record<string, string> }) {
  const state = useSourceDraft(kind, undefined, preset);
  const { base } = useSetupPath();
  const { draft, setValue, save, busy } = state;
  const place = placeOf(kind, draft.values);
  const key = kind.place_field;
  const isSelect = kind.fields.find((f) => f.key === key)?.type === 'select';
  const pathKey = kind.fields.some((f) => f.key === 'repository') ? 'repository' : 'path';
  const local = !kind.places?.length || place?.id === 'folder' || place?.id === 'filesystem';
  const folder = local ? (draft.values[pathKey] ?? '') : '';
  const ready = !local || folder !== '';
  const fields = fieldsAt(kind, place)
    .filter((f) => !f.more && !(isSelect && f.key === key) && !(local && f.key === pathKey))
    .map((f) => (f.key === key && place?.placeholder ? { ...f, label: 'Address', placeholder: place.placeholder, help: `For example ${place.placeholder}` } : f));

  return (
    <form
      className="form"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        if (ready) void save();
      }}
    >
      {!kind.available && (
        <Notice tone="warning" title={`${kind.name} is missing on this server`}>
          Install the program where Snaphound runs, or use the container image, which includes it.
        </Notice>
      )}
      {key && (
        <fieldset className="fieldset">
          <legend>Where is it?</legend>
          <div className="segmented">
            {(kind.places ?? []).map((p) => (
              <label key={p.id}>
                <input
                  type="radio"
                  name="place"
                  checked={p.id === place?.id}
                  onChange={() => {
                    if (isSelect) setValue(pathKey, '');
                    setValue(key, isSelect ? p.id : (p.prefix ?? ''));
                  }}
                />
                <span>{p.label}</span>
              </label>
            ))}
          </div>
        </fieldset>
      )}
      {local &&
        (folder ? (
          <div className="answer-row">
            <TextField label="Folder" readOnly value={folder} />
            <Button onClick={() => setValue(pathKey, '')}>Change</Button>
          </div>
        ) : (
          <FolderChooser
            kind={kind}
            pathKey={pathKey}
            onChoose={(values) => {
              for (const [k, v] of Object.entries(values)) setValue(k, v);
            }}
          />
        ))}
      {ready && (
        <>
          {fields.length > 0 && (
            <div className="form-fields">
              <DynamicFields fields={fields} values={draft.values} secretSet={[]} onChange={setValue} />
            </div>
          )}
          <MoreOptions kind={kind} state={state} />
          <SaveProblem state={state} />
        </>
      )}
      <div className="button-row">
        {ready && (
          <Button type="submit" variant="primary" busy={busy} disabled={busy || !kind.available}>
            {busy ? 'Opening the backup' : 'Check and connect'}
          </Button>
        )}
        <ButtonLink to={base} variant="ghost">
          Back
        </ButtonLink>
      </div>
    </form>
  );
}
