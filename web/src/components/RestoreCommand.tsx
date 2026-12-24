import { useState, type FormEvent } from 'react';
import { query } from '../api/client';
import { useApi } from '../lib/useApi';
import { Async, Button, CodeBox, Skeleton, TextField } from './ui';

export function RestoreCommand({ snapshotId, initialPath = '' }: { snapshotId: number; initialPath?: string }) {
  const [input, setInput] = useState(initialPath);
  const [path, setPath] = useState(initialPath);
  const hint = useApi<{ command: string }>(`/snapshots/${snapshotId}/restore-hint${query({ path })}`);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setPath(input.trim());
  };

  return (
    <div className="stack">
      <p className="prose">
        Run this on a machine that can reach the backup repository. Snaphound only reads backups and never restores anything itself.
      </p>
      <Async state={hint} skeleton={<Skeleton rows={1} tall />}>
        {(h) => <CodeBox text={h.command} copyLabel="Copy command" />}
      </Async>
      <form className="inline-form" onSubmit={submit}>
        <TextField
          mono
          optional
          label="Path to restore"
          help="Leave empty to restore the whole snapshot."
          placeholder="/projects/2026/report-001.txt"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <Button type="submit">Update command</Button>
      </form>
    </div>
  );
}
