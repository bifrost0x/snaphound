import { useState, type FormEvent } from 'react';
import { query } from '../api/client';
import type { DownloadSize } from '../api/types';
import { formatBytes, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { Async, Button, CodeBox, Skeleton, TextField } from './ui';

function Download({ snapshotId, path }: { snapshotId: number; path: string }) {
  const params = query({ path });
  const size = useApi<DownloadSize>(`/snapshots/${snapshotId}/download-size${params}`);
  return (
    <Async state={size} skeleton={<Skeleton rows={1} />}>
      {({ files, bytes, flagged }) => (
        <div className="stack">
          {files > 0 && (
            <div className="button-row">
              <a className="btn btn-primary" href={`/api/v1/snapshots/${snapshotId}/download${params}`} download>
                Download {plural(files, 'file')} ({formatBytes(bytes)})
              </a>
            </div>
          )}
          {flagged > 0 && (
            <p className="text-warning">
              {plural(flagged, 'infected or encrypted file')} {flagged === 1 ? 'is' : 'are'} left out.
            </p>
          )}
          <p className="help">
            You get a ZIP archive without owners, permissions and links. Every file is compared with the scan; whatever cannot be read is
            listed in SNAPHOUND-INCOMPLETE.txt inside.
          </p>
        </div>
      )}
    </Async>
  );
}

export function RestoreCommand({ snapshotId, initialPath = '', image }: { snapshotId: number; initialPath?: string; image: boolean }) {
  const isAdmin = useIsAdmin();
  const [input, setInput] = useState(initialPath);
  const [path, setPath] = useState(initialPath);
  const hint = useApi<{ command: string }>(`/snapshots/${snapshotId}/restore-hint${query({ path })}`);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setPath(input.trim());
  };

  return (
    <div className="stack">
      <form className="inline-form" onSubmit={submit}>
        <TextField
          mono
          optional
          label="File or folder to restore"
          help="Leave empty to restore the whole backup."
          placeholder="/projects/2026/report-001.txt"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <Button type="submit">Show for this path</Button>
      </form>
      {isAdmin && !image && (
        <section className="stack">
          <h3>Download the files</h3>
          <Download snapshotId={snapshotId} path={path} />
        </section>
      )}
      <section className="stack">
        <h3>Restore with the backup program</h3>
        <p className="prose">
          For whole machines and for owners and permissions. Run this on a machine that can reach the backup repository; Snaphound never
          writes to one.
        </p>
        <Async state={hint} skeleton={<Skeleton rows={1} tall />}>
          {(h) =>
            h.command ? (
              <CodeBox text={h.command} copyLabel="Copy command" />
            ) : (
              <p className="prose">
                The backup program has no command for this path. For a file inside a virtual machine, an administrator can download it
                here, or you use File Restore in Proxmox VE. In other backups the path starts with the archive, as in{' '}
                <code>/root.pxar/etc/hosts</code>.
              </p>
            )
          }
        </Async>
      </section>
    </div>
  );
}
