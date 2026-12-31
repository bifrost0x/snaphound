import { useState, type FormEvent } from 'react';
import { errorText } from '../api/client';
import type { Folders, SourceKind } from '../api/types';
import { fieldsAt, placeOf } from '../lib/source';
import { useSetupPath } from '../lib/setupPath';
import { useApi } from '../lib/useApi';
import { DynamicFields } from './DynamicFields';
import { FolderChooser, type ChooserProps } from './FolderChooser';
import { SFTPSetup } from './SFTPSetup';
import { MoreOptions, SaveProblem, useSourceDraft } from './SourceForm';
import { Button, ButtonLink, Notice, TextField } from './ui';

/** The folders this server may read. */
function LocalFolders(props: ChooserProps) {
  const [path, setPath] = useState('');
  const list = useApi<Folders>(`/sources/browse${path ? `?path=${encodeURIComponent(path)}` : ''}`);
  return <FolderChooser {...props} list={list.data} error={list.error ? errorText(list.error) : ''} onOpen={setPath} />;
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

  const where = key && (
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
                if (p.id === place?.id) return;
                if (isSelect) setValue(pathKey, '');
                setValue(key, isSelect ? p.id : (p.prefix ?? ''));
              }}
            />
            <span>{p.label}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );

  if (place?.id === 'sftp' && kind.fields.some((f) => f.key === 'host_key')) {
    return (
      <SFTPSetup kind={kind} state={state} back={base}>
        {where}
      </SFTPSetup>
    );
  }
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
      {where}
      {local &&
        (folder ? (
          <div className="answer-row">
            <TextField label="Folder" readOnly value={folder} />
            <Button onClick={() => setValue(pathKey, '')}>Change</Button>
          </div>
        ) : (
          <LocalFolders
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
