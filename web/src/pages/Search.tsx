import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { errorText, query } from '../api/client';
import type { FileVersion, Workload } from '../api/types';
import { IconChevronRight, IconSearch } from '../components/icons';
import { Async, Button, DateTime, Notice, PageHeader, Pagination } from '../components/ui';
import { formatBytes, plural } from '../lib/format';
import { machinesOf } from '../lib/machines';
import { hashFile } from '../lib/sha256';
import { useApi } from '../lib/useApi';
import { PathText, visible } from '../components/text';

const PAGE = 100;
const SHOWN = 8;
const isHash = (s: string) => /^[0-9a-f]{64}$/i.test(s);

/** The files found in one machine, each with the time it was there. */
function Machine({ id, files }: { id: number; files: FileVersion[] }) {
  const [all, setAll] = useState(false);
  return (
    <section className="hits">
      <h3>
        <Link to={`/workloads/${id}`} className="name">
          {visible(files[0]?.workload_name ?? `Machine ${id}`)}
        </Link>
      </h3>
      <ul>
        {(all ? files : files.slice(0, SHOWN)).map((f) => (
          <li key={f.id}>
            <PathText>{f.path}</PathText>
            <span className="muted">
              {f.first_seen ? (
                <>
                  since the backup of <DateTime value={f.first_seen} />
                </>
              ) : (
                'since an older backup'
              )}
              {f.last_seq === null ? (
                ', still in the newest'
              ) : f.last_seen ? (
                <>
                  , last in the one of <DateTime value={f.last_seen} />
                </>
              ) : (
                ', no longer in the newest'
              )}
              , {formatBytes(f.size)}
            </span>
          </li>
        ))}
      </ul>
      {files.length > SHOWN && (
        <Button small onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `Show all ${files.length}`}
        </Button>
      )}
    </section>
  );
}

function Answer({ files, more, name, byContent }: { files: FileVersion[]; more: boolean; name: string; byContent: boolean }) {
  const all = useApi<Workload[]>('/workloads');
  // The disks of a virtual machine count as the machine that has its files.
  const owner = new Map(machinesOf(all.data ?? []).flatMap((m) => (m.disks ? [[m.disks.id, m.id] as const] : [])));
  const machines = new Map<number, FileVersion[]>();
  for (const f of files) {
    const id = owner.get(f.workload_id) ?? f.workload_id;
    machines.set(id, [...(machines.get(id) ?? []), f]);
  }
  if (files.length === 0) {
    return (
      <div className="answer">
        <h2>No</h2>
        <p>
          {byContent ? (
            <>
              No scanned backup has a file with the content of <strong className="name">{visible(name)}</strong>. Files that Snaphound did
              not read are known by name only.{' '}
              {!isHash(name) && <Link to={`/search?q=${encodeURIComponent(name)}`}>Search for the name</Link>}
            </>
          ) : (
            <>
              No file in a scanned backup has <strong className="name">{visible(name)}</strong> in its name or folder.
            </>
          )}
        </p>
      </div>
    );
  }
  return (
    <div className="answer answer-yes">
      <h2>Yes, in {plural(machines.size, 'machine')}</h2>
      <p>
        {more ? `The first ${files.length} matches` : plural(files.length, 'match', 'matches')} for{' '}
        <strong className="name">{visible(name)}</strong>. Finding a file says nothing about whether it is harmful.
      </p>
      {[...machines].map(([id, list]) => (
        <Machine key={id} id={id} files={list} />
      ))}
    </div>
  );
}

/** Takes a file, computes its hash here and hands it on. */
function DropFile({ onHash }: { onHash: (hash: string, name: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const abort = useRef<AbortController | null>(null);
  const [over, setOver] = useState(false);
  const [progress, setProgress] = useState<{ name: string; share: number } | null>(null);
  const [error, setError] = useState('');
  useEffect(() => () => abort.current?.abort(), []);

  const take = async (file: File | undefined) => {
    if (!file) return;
    abort.current?.abort();
    const mine = new AbortController();
    abort.current = mine;
    setError('');
    setProgress({ name: file.name, share: 0 });
    try {
      const hash = await hashFile(file, (share) => !mine.signal.aborted && setProgress({ name: file.name, share }), mine.signal);
      if (!mine.signal.aborted) onHash(hash, file.name);
    } catch (err) {
      if (mine.signal.aborted) return;
      setError(errorText(err));
    }
    setProgress(null);
  };

  return (
    <div
      className={over ? 'drop is-over' : 'drop'}
      onDragOver={(e: DragEvent) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e: DragEvent) => {
        e.preventDefault();
        setOver(false);
        void take(e.dataTransfer.files[0]);
      }}
    >
      <h2>You have the file?</h2>
      <p>Drop it here. Snaphound finds it under any name. The file stays on your computer, only its fingerprint is compared.</p>
      {progress ? (
        <div className="progress-block" role="status">
          <progress max={1} value={progress.share} aria-label="Reading the file" />
          <span className="muted">Reading {visible(progress.name)}</span>
        </div>
      ) : (
        <Button onClick={() => input.current?.click()}>Choose a file</Button>
      )}
      <input
        ref={input}
        type="file"
        hidden
        aria-label="File to look for"
        onChange={(e) => {
          void take(e.target.files?.[0]);
          e.target.value = '';
        }}
      />
      {error && <Notice tone="error">{error}</Notice>}
    </div>
  );
}

export function Search() {
  const [params, setParams] = useSearchParams();
  const q = params.get('q') ?? '';
  const name = params.get('name') ?? q;
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const [input, setInput] = useState(q);
  useEffect(() => setInput(isHash(q) ? '' : q), [q]);
  const usable = q.trim().length >= 3;
  const results = useApi<FileVersion[]>(usable ? `/search${query({ q, offset, limit: PAGE })}` : null);

  return (
    <>
      <PageHeader
        title="Was it ever in my backups?"
        documentTitle="Search"
        description="A file you deleted, a download you do not trust: Snaphound looks through every backup it has read."
      />
      <div className="stack-lg">
        <div className="ask">
          <form
            role="search"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              setParams({ q: input.trim() });
            }}
          >
            <h2>
              <label htmlFor="ask">You know the name?</label>
            </h2>
            <p>A part of it is enough, also of the folder.</p>
            <div className="ask-row">
              <input
                id="ask"
                className="input"
                type="search"
                required
                minLength={3}
                maxLength={512}
                autoFocus
                spellCheck={false}
                placeholder="invoice.exe"
                value={input}
                onChange={(e) => setInput(e.target.value)}
              />
              <Button type="submit" variant="primary">
                <IconSearch />
                Search
              </Button>
            </div>
          </form>
          <DropFile onHash={(hash, file) => setParams({ q: hash, name: file })} />
        </div>
        {q && !usable && <p className="muted">Enter at least three characters.</p>}
        {usable && (
          <Async state={results}>
            {(files) =>
              files.length === 0 && offset > 0 ? (
                <p className="muted">There are no further matches.</p>
              ) : (
                <Answer files={files} more={files.length === PAGE || offset > 0} name={name} byContent={isHash(q.trim())} />
              )
            }
          </Async>
        )}
        {usable && results.data && (offset > 0 || results.data.length === PAGE) && (
          <Pagination
            offset={offset}
            limit={PAGE}
            count={results.data.length}
            onChange={(o) => setParams({ q, ...(name !== q ? { name } : {}), ...(o ? { offset: String(o) } : {}) })}
          />
        )}
        <div className="choices">
          {' '}
          <Link to="/hunts" className="choice choice-quiet">
            <span>
              <strong>Expert search</strong>
              <span className="muted">Lists of hashes, name patterns, or a YARA rule that looks inside the files</span>
            </span>
            <IconChevronRight size={20} />
          </Link>
        </div>
      </div>
    </>
  );
}
