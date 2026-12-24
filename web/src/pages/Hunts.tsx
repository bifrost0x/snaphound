import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, errorText, query } from '../api/client';
import type { EngineStatus, Hunt, HuntResult, SystemInfo, Workload } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { IconPlus } from '../components/icons';
import {
  Async,
  Button,
  ButtonLink,
  Checkbox,
  DateTime,
  Empty,
  HuntStateTag,
  Notice,
  PageHeader,
  Pagination,
  RelativeTime,
  TextArea,
  TextField,
} from '../components/ui';
import { formatBytes, formatNumber, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { PathText, visible } from '../components/text';

const isActive = (h: Hunt) => h.state === 'queued' || h.state === 'running';

function describe(h: Hunt): string {
  const parts = [];
  const { hashes, paths, yara } = h.spec;
  if (hashes?.length) parts.push(plural(hashes.length, 'hash', 'hashes'));
  if (paths?.length) parts.push(plural(paths.length, 'path pattern'));
  if (yara) parts.push('YARA rule');
  return parts.join(', ');
}

export function Hunts() {
  const isAdmin = useIsAdmin();
  const hunts = useApi<Hunt[]>('/hunts', { poll: (list) => (list?.some(isActive) ? 2_000 : 20_000) });
  const newHunt = isAdmin && (
    <ButtonLink to="/hunts/new" variant="primary">
      <IconPlus />
      New hunt
    </ButtonLink>
  );
  return (
    <>
      <PageHeader
        title="Hunts"
        description="Look for indicators across the whole backup history, for example after reading about a new campaign."
        actions={hunts.data && hunts.data.length > 0 && newHunt}
      />
      <Async state={hunts}>
        {(list) =>
          list.length === 0 ? (
            <Empty title="No hunts so far" action={newHunt}>
              A hunt answers “was this file ever in one of my backups, and since when?”. Hashes and path patterns are answered from the
              index within seconds; YARA rules read the backed-up content.
            </Empty>
          ) : (
            <div className="table-wrap">
              <table className="table stackable">
                <thead>
                  <tr>
                    <th>Hunt</th>
                    <th>State</th>
                    <th className="right">Matches</th>
                    <th>Started by</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((h) => (
                    <tr key={h.id}>
                      <td data-label="Hunt">
                        <Link to={`/hunts/${h.id}`} className="strong-link verbatim">
                          {visible(h.name)}
                        </Link>
                        <span className="sub">{describe(h)}</span>
                      </td>
                      <td data-label="State">
                        <HuntStateTag state={h.state} />
                      </td>
                      <td data-label="Matches" className="right num">
                        {formatNumber(h.matches)}
                      </td>
                      <td data-label="Started by">
                        <span className="name">{visible(h.created_by)}</span>
                      </td>
                      <td data-label="Created">
                        <RelativeTime value={h.created_at} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Async>
    </>
  );
}

const lines = (text: string) =>
  text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

export function HuntForm() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const workloads = useApi<Workload[]>('/workloads');
  const system = useApi<SystemInfo>('/system');
  const engines: EngineStatus | undefined = system.data?.engines;
  const [name, setName] = useState('');
  const [hashes, setHashes] = useState(params.get('hash') ?? '');
  const [paths, setPaths] = useState('');
  const [yara, setYara] = useState('');
  const [scope, setScope] = useState<number[]>([]);
  const [raise, setRaise] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const spec = { hashes: lines(hashes), paths: lines(paths), yara: yara.trim() ? yara : '', workload_ids: scope, raise_findings: raise };
    if (spec.hashes.length === 0 && spec.paths.length === 0 && !spec.yara) {
      setError('Enter at least one hash, path pattern or YARA rule.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const { id } = await api.post<{ id: number }>('/hunts', { name: name.trim(), spec });
      navigate(`/hunts/${id}`);
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader breadcrumb={<Link to="/hunts">Hunts</Link>} title="New hunt" />
      <form className="form" onSubmit={submit}>
        <TextField
          label="Name"
          required
          maxLength={80}
          placeholder="LockBit droppers, December"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <TextArea
          label="SHA-256 hashes"
          optional
          mono
          rows={5}
          help="One per line."
          value={hashes}
          onChange={(e) => setHashes(e.target.value)}
        />
        <TextArea
          label="Path patterns"
          optional
          mono
          rows={4}
          help={
            <>
              One per line, case-sensitive. <code>*</code> matches any text including slashes, <code>?</code> one character,{' '}
              <code>[a-z]</code> a range. Without wildcards the text is matched anywhere in the path.
            </>
          }
          placeholder={'*.lockbit\n/home/*/Downloads/*.exe'}
          value={paths}
          onChange={(e) => setPaths(e.target.value)}
        />
        <TextArea
          label="YARA rule"
          optional
          mono
          rows={8}
          disabled={engines && !engines.yara_available}
          help={
            engines && !engines.yara_available
              ? 'YARA is not installed on the server, so content hunts are not possible.'
              : 'Content hunts read the backed-up data from the repository. On large repositories this can take hours.'
          }
          value={yara}
          onChange={(e) => setYara(e.target.value)}
        />
        <fieldset className="fieldset">
          <legend>Workloads</legend>
          <p className="help">
            {scope.length === 0
              ? 'All workloads are searched. Select some to narrow the hunt.'
              : `${plural(scope.length, 'workload')} selected.`}
          </p>
          <div className="check-grid">
            {workloads.data?.map((w) => (
              <Checkbox
                key={w.id}
                label={<span className="name">{visible(w.name)}</span>}
                checked={scope.includes(w.id)}
                onChange={(on) => setScope((prev) => (on ? [...prev, w.id] : prev.filter((x) => x !== w.id)))}
              />
            ))}
          </div>
        </fieldset>
        <Checkbox
          label="Raise findings for matches"
          help="Hash and YARA matches then mark the affected snapshots as infected."
          checked={raise}
          onChange={setRaise}
        />
        {error && (
          <Notice tone="error" title="The hunt was not started">
            <pre className="verbatim-block">{error}</pre>
          </Notice>
        )}
        <div className="button-row">
          <Button type="submit" variant="primary" busy={busy}>
            Start hunt
          </Button>
          <ButtonLink to="/hunts" variant="ghost">
            Cancel
          </ButtonLink>
        </div>
      </form>
    </>
  );
}

const RESULTS = 200;

export function HuntDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const isAdmin = useIsAdmin();
  const { confirm, toast } = useFeedback();
  const [offset, setOffset] = useState(0);
  const hunt = useApi<{ hunt: Hunt; results: HuntResult[] }>(`/hunts/${id}${query({ limit: RESULTS, offset })}`, {
    poll: (d) => (d && isActive(d.hunt) ? 2_000 : 0),
  });
  const h = hunt.data?.hunt;

  const cancel = async () => {
    try {
      await api.post(`/hunts/${id}/cancel`);
      toast('Hunt cancelled');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    await hunt.reload();
  };

  const remove = async () => {
    if (
      !(await confirm({
        title: 'Delete this hunt?',
        body: <p>The hunt and its result list are removed. Findings it raised stay.</p>,
        action: 'Delete hunt',
        danger: true,
      }))
    )
      return;
    try {
      await api.del(`/hunts/${id}`);
      toast('Hunt deleted');
      navigate('/hunts');
    } catch (err) {
      toast(errorText(err), 'error');
    }
  };

  return (
    <>
      <PageHeader
        breadcrumb={<Link to="/hunts">Hunts</Link>}
        title={h ? <span className="verbatim">{visible(h.name)}</span> : 'Hunt'}
        documentTitle={h?.name ?? 'Hunt'}
        badge={h && <HuntStateTag state={h.state} />}
        description={
          h && (
            <>
              {describe(h)}. Started by <span className="name">{visible(h.created_by)}</span> <RelativeTime value={h.created_at} />.{' '}
              {h.spec.raise_findings ? 'Matches raise findings.' : 'Matches are listed here only.'}
            </>
          )
        }
        actions={
          h &&
          isAdmin &&
          (isActive(h) ? (
            <Button onClick={cancel}>Cancel hunt</Button>
          ) : (
            <Button variant="danger" onClick={remove}>
              Delete
            </Button>
          ))
        }
      />
      <Async state={hunt}>
        {({ hunt: x, results }) => (
          <div className="stack-lg">
            {isActive(x) && (
              <div className="progress-block">
                <progress max={x.total || 1} value={x.total ? x.progress : undefined} aria-label="Hunt progress" />
                <span className="muted num">
                  {x.state === 'queued'
                    ? 'Waiting for its turn'
                    : x.total
                      ? `${formatNumber(x.progress)} of ${formatNumber(x.total)} snapshots read`
                      : 'Searching the index'}
                </span>
              </div>
            )}
            {x.error && (
              <Notice tone="error" title="The hunt failed">
                <pre className="verbatim-block">{x.error}</pre>
              </Notice>
            )}
            {results.length > 0 ? (
              <section>
                <h2 className="section-title">{plural(x.matches, 'match', 'matches')}</h2>
                <div className="table-wrap">
                  <table className="table stackable">
                    <thead>
                      <tr>
                        <th>Path</th>
                        <th>Workload</th>
                        <th>Matched by</th>
                        <th>First seen</th>
                        <th>Last seen</th>
                        <th className="right">Snapshots</th>
                      </tr>
                    </thead>
                    <tbody>
                      {results.map((r, i) => (
                        <tr key={`${r.workload_id}-${r.first_seq}-${r.path}-${i}`}>
                          <td data-label="Path">
                            <PathText>{r.path}</PathText>
                            <span className="sub hash" title={r.sha256}>
                              {formatBytes(r.size)}
                              {r.sha256 && `, ${r.sha256.slice(0, 16)}…`}
                            </span>
                          </td>
                          <td data-label="Workload">
                            <Link to={`/workloads/${r.workload_id}`} className="name">
                              {visible(r.workload_name)}
                            </Link>
                          </td>
                          <td data-label="Matched by">
                            <PathText muted>{r.indicator.startsWith('sha256:') ? 'SHA-256' : r.indicator.replace(/^path:/, '')}</PathText>
                          </td>
                          <td data-label="First seen">
                            <DateTime value={r.first_seen} />
                          </td>
                          <td data-label="Last seen">{r.last_seen ? <DateTime value={r.last_seen} /> : 'Newest scan'}</td>
                          <td data-label="Snapshots" className="right num">
                            {formatNumber(r.snapshots)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pagination offset={offset} limit={RESULTS} count={results.length} total={x.matches} onChange={setOffset} />
              </section>
            ) : (
              !isActive(x) &&
              !x.error && (
                <Empty title="No matches">
                  None of the indicators was found in the scanned snapshots{x.spec.workload_ids?.length ? ' of the selected workloads' : ''}
                  .
                </Empty>
              )
            )}
            <details className="disclosure">
              <summary>What was searched for</summary>
              <div className="stack">
                {x.spec.hashes?.length ? <pre className="verbatim-block">{x.spec.hashes.join('\n')}</pre> : null}
                {x.spec.paths?.length ? <pre className="verbatim-block">{x.spec.paths.join('\n')}</pre> : null}
                {x.spec.yara ? <pre className="verbatim-block">{x.spec.yara}</pre> : null}
              </div>
            </details>
          </div>
        )}
      </Async>
    </>
  );
}
