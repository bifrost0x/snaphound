import { useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { query } from '../api/client';
import type { FileVersion } from '../api/types';
import { Async, Button, ButtonLink, CopyButton, DateTime, Empty, PageHeader, Pagination, Panel, TextField } from '../components/ui';
import { formatBytes, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { PathText, visible } from '../components/text';

const PAGE = 100;
const isHash = (s: string) => /^[0-9a-f]{64}$/i.test(s);

function Results({ files, q }: { files: FileVersion[]; q: string }) {
  const groups = new Map<number, FileVersion[]>();
  for (const f of files) {
    const list = groups.get(f.workload_id);
    if (list) list.push(f);
    else groups.set(f.workload_id, [f]);
  }
  return (
    <div className="stack-lg">
      {[...groups].map(([id, list]) => (
        <Panel
          key={id}
          flush
          title={
            <Link to={`/workloads/${id}`} className="path">
              {visible(list[0]?.workload_name ?? `Workload ${id}`)}
            </Link>
          }
          actions={<span className="muted">{plural(list.length, 'file version')}</span>}
        >
          <table className="table stackable search-table">
            <thead>
              <tr>
                <th>Path</th>
                <th className="right">Size</th>
                <th>First seen</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {list.map((f) => (
                <tr key={f.id}>
                  <td data-label="Path">
                    <PathText>{f.path}</PathText>
                    {f.sha256 && !isHash(q) && (
                      <span className="sub hash" title={f.sha256}>
                        {f.sha256.slice(0, 16)}… <CopyButton text={f.sha256} label="Copy hash" />
                      </span>
                    )}
                  </td>
                  <td data-label="Size" className="right num">
                    {formatBytes(f.size)}
                  </td>
                  <td data-label="First seen">{f.first_seen ? <DateTime value={f.first_seen} /> : '–'}</td>
                  <td data-label="Last seen">
                    {f.last_seq === null ? 'Newest scan' : f.last_seen ? <DateTime value={f.last_seen} /> : '–'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      ))}
    </div>
  );
}

export function Search() {
  const [params, setParams] = useSearchParams();
  const isAdmin = useIsAdmin();
  const q = params.get('q') ?? '';
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const [input, setInput] = useState(q);
  useEffect(() => setInput(q), [q]);
  const usable = q.trim().length >= 3;
  const results = useApi<FileVersion[]>(usable ? `/search${query({ q, offset, limit: PAGE })}` : null);

  return (
    <>
      <PageHeader title="Search" description="Find a file in every indexed snapshot by part of its path or by its exact SHA-256 hash." />
      <div className="stack-lg">
        <form
          className="search-form"
          role="search"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            setParams({ q: input.trim() });
          }}
        >
          <TextField
            label="Path fragment or SHA-256"
            type="search"
            mono
            required
            minLength={3}
            maxLength={512}
            autoFocus
            placeholder="invoice_viewer.exe"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          <Button type="submit" variant="primary">
            Search
          </Button>
        </form>
        {q && !usable && <p className="muted">Enter at least three characters.</p>}
        {usable && (
          <Async state={results}>
            {(files) =>
              files.length === 0 ? (
                <Empty title={offset ? 'No further results' : 'No indexed file matches'}>
                  {offset
                    ? 'Go back to the previous page.'
                    : 'Only scanned snapshots are searched. Paths are matched anywhere in the name, hashes must be complete.'}
                </Empty>
              ) : (
                <Results files={files} q={q} />
              )
            }
          </Async>
        )}
        {usable && results.data && (
          <Pagination
            offset={offset}
            limit={PAGE}
            count={results.data.length}
            onChange={(o) => setParams({ q, ...(o ? { offset: String(o) } : {}) })}
          />
        )}
        {usable && isAdmin && isHash(q.trim()) && <ButtonLink to={`/hunts/new?hash=${q.trim()}`}>Start a hunt for this hash</ButtonLink>}
      </div>
    </>
  );
}
