import { useState, type FormEvent, type ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { query } from '../api/client';
import {
  FLAG_ANALYSED,
  FLAG_ENCRYPTED,
  FLAG_SKIPPED,
  type FileVersion,
  type Finding,
  type Page,
  type Reported,
  type Snapshot,
  type SnapshotDetail,
  type WorkloadDetail,
} from '../api/types';
import { CheckedPanel } from '../components/Checked';
import { CheckButton, CheckList, useCommand } from '../components/Checks';
import { FindingDrawer, RuleName, presence } from '../components/FindingDrawer';
import { IconCheck, IconChevronLeft, IconChevronRight, IconClock, IconInfected, IconUnknown, IconWarning } from '../components/icons';
import { RestoreCommand } from '../components/RestoreCommand';
import {
  ImageScopeNote,
  Async,
  Button,
  ButtonLink,
  CopyButton,
  DateTime,
  Notice,
  PageHeader,
  Pagination,
  Panel,
  RelativeTime,
  SelectField,
  SeverityBadge,
  Skeleton,
  SnapshotBadge,
  StatusTag,
  TabNav,
  TextField,
} from '../components/ui';
import { formatBytes, formatDuration, formatNumber, formatShare, plural } from '../lib/format';
import { kindLabel } from '../lib/labels';
import { Dots } from '../components/Trail';
import { trailOf, timezone } from '../lib/hound';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { PathText, visible } from '../components/text';

const FINDINGS_LIMIT = 500;

function VerdictBanner({
  snapshot: sn,
  image,
  findings,
  history,
  reported,
  onScan,
  onStop,
  busy,
}: {
  snapshot: Snapshot;
  image: boolean;
  findings: Finding[] | undefined;
  /** All findings of the workload, to name the event a carried-over verdict comes from. */
  history: Finding[] | undefined;
  /** The report that calls the machine compromised, if the snapshot was taken after it. */
  reported?: Reported | null;
  onScan?: () => void;
  onStop?: () => void;
  busy: boolean;
}) {
  const reasons = sn.stats.reasons ?? [];
  const open = (findings ?? []).filter((f) => f.status === 'open');
  const signatures = open.filter((f) => f.kind === 'malware' || f.kind === 'ioc');

  let tone: string = sn.verdict;
  let Icon = IconUnknown;
  let title: string;
  let body: ReactNode = null;

  if (sn.state !== 'scanned') {
    tone = 'unknown';
    Icon = sn.state === 'failed' ? IconWarning : IconClock;
    title = { pending: 'Waiting for its scan', scanning: 'Scan in progress', failed: 'The scan failed', skipped: 'Not scanned' }[sn.state];
    body = <p className="verbatim">{sn.error || 'The verdict appears here once the scan has finished.'}</p>;
  } else if (sn.verdict === 'infected') {
    Icon = IconInfected;
    title = 'This backup contains known malicious content';
    body = signatures.length > 0 && (
      <ul>
        {signatures.slice(0, 5).map((f) => (
          <li key={f.id}>
            <PathText>{f.path}</PathText> matches <PathText>{f.rule}</PathText>
          </li>
        ))}
        {signatures.length > 5 && <li>{formatNumber(signatures.length - 5)} more, listed below</li>}
      </ul>
    );
  } else if (sn.verdict === 'suspicious') {
    Icon = IconWarning;
    // An acknowledged finding still decides the verdict.
    const mine = (findings ?? []).filter((f) => f.kind === 'anomaly' && f.status !== 'false_positive' && f.snapshot_id === sn.id);
    const own = mine.length > 0;
    const origin = history
      ?.filter((f) => f.kind === 'anomaly' && f.status !== 'false_positive' && f.snapshot_time < sn.taken_at)
      .sort((a, b) => b.snapshot_time.localeCompare(a.snapshot_time))[0];
    const cause = own ? mine : origin ? [origin] : [];
    const deletion = cause.length > 0 && cause.every((f) => f.rule === 'mass-deletion');
    const told = cause.length === 0 && findings !== undefined && !!reported;
    const canary = own && mine.every((f) => f.rule === 'canary-file');
    title = told
      ? 'The machine was reported as compromised when this backup was taken'
      : canary
        ? 'A canary file was changed or is gone in this backup'
        : deletion
      ? own
        ? 'Many files disappeared from this backup'
        : 'The files that disappeared are still missing'
      : own || findings === undefined
        ? 'This backup looks like files were encrypted'
        : 'This backup still contains files that look encrypted';
    body = told ? (
      <p>
        Since <DateTime value={reported.since} />, says <span className="name">{visible(reported.by)}</span>
        {reported.note && <>: {visible(reported.note)}</>}. The scan itself found nothing in this backup.
      </p>
    ) : deletion ? (
      <p>
        {origin && !own && (
          <>
            They have been missing since{' '}
            <Link to={`/snapshots/${origin.snapshot_id}`}>
              the backup of <DateTime value={origin.snapshot_time} />
            </Link>
            .{' '}
          </>
        )}
        They were deleted, or a drive was not mounted during the backup. If this was intended, open the finding and say so.
      </p>
    ) : (
      !own &&
      findings !== undefined && (
        <p>
          They come from{' '}
          {origin ? (
            <Link to={`/snapshots/${origin.snapshot_id}`}>
              the backup of <DateTime value={origin.snapshot_time} />
            </Link>
          ) : (
            'an earlier backup'
          )}
          . Encrypted files do not become clean by being backed up again.
        </p>
      )
    );
  } else if (sn.verdict === 'clean') {
    Icon = IconCheck;
    const unseen = !!sn.coverage && sn.coverage.files > 0 && sn.coverage.yara + sn.coverage.clamav === 0;
    title = image
      ? 'No unusual change or encryption pattern'
      : unseen
        ? 'No sign of encryption, not checked for malware'
        : 'No sign of malware or encryption';
    body = sn.stats.first ? (
      <p>This is the first backup Snaphound read of this machine. Changes are compared from the next one on.</p>
    ) : (
      reasons.length === 0 && <p>{image ? 'The' : 'No open signature or hash match, and the'} changes fit the history of this machine.</p>
    );
  } else if (sn.verify === 'failed') {
    title = 'Damaged: the backup server found data that is missing or does not match';
    body = <p>Its own check of this backup failed, so a restore may not work. Look at the verify task on the backup server.</p>;
  } else {
    title = 'Incomplete: parts of this backup could not be read';
    body = <p>It is not called clean, because the unread parts were not checked.</p>;
  }

  return (
    <section className={`banner verdict-${tone}`}>
      <Icon size={22} />
      <div className="banner-body">
        <h2>{title}</h2>
        {body}
        {reasons.length > 0 && (
          <ul>
            {reasons.map((r, i) => (
              <li key={i} className="verbatim">
                {visible(r)}
              </li>
            ))}
          </ul>
        )}
      </div>
      {(sn.state === 'failed' || sn.state === 'pending') && !sn.gone && onScan && (
        <Button busy={busy} onClick={onScan}>
          {sn.state === 'failed' ? 'Scan again' : 'Scan now'}
        </Button>
      )}
      {sn.state === 'scanning' && onStop && (
        <Button busy={busy} onClick={onStop}>
          Stop the scan
        </Button>
      )}
    </section>
  );
}

function StatStrip({ snapshot: sn, image }: { snapshot: Snapshot; image: boolean }) {
  const s = sn.stats;
  const stats: [string, string, string?][] = [
    [image ? 'Blocks' : 'Files', formatNumber(s.files)],
    ['Added', formatNumber(s.added)],
    ['Modified', formatNumber(s.modified)],
    ...(image ? [] : ([['Renamed', formatNumber(s.renamed)]] as [string, string][])),
    ['Removed', formatNumber(s.removed)],
    ['Look encrypted', formatNumber(s.encrypted)],
    ['Files changed', s.first ? '–' : formatShare(s.churn), s.first ? undefined : `usual ${formatShare(s.baseline_churn)}`],
    ['Data changed', formatBytes(s.bytes_changed)],
  ];
  return (
    <>
      <dl className="stats">
        {stats.map(([label, value, note]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <span className="num">{value}</span>
              {note && <span className="muted">{note}</span>}
            </dd>
          </div>
        ))}
      </dl>
      <details className="disclosure">
        <summary>Technical details</summary>
        <p className="muted">
          Risk score {sn.score} of 100. The scan took {formatDuration(s.duration_ms)}.
        </p>
      </details>
    </>
  );
}

function FindingsTab({
  snapshot: sn,
  findings,
  total,
  headSeq,
  onChanged,
}: {
  snapshot: Snapshot;
  findings: Finding[];
  total: number;
  headSeq: number;
  onChanged: () => void;
}) {
  const [selected, setSelected] = useState<number | null>(null);
  return (
    <div className="stack">
      {total > FINDINGS_LIMIT && (
        <Notice tone="warning">
          This machine has {formatNumber(total)} findings; the {FINDINGS_LIMIT} most severe were checked for this backup.{' '}
          <Link to={`/findings?workload=${sn.workload_id}&status=any`}>Show all findings of the machine</Link>
        </Notice>
      )}
      {findings.length === 0 ? (
        <p className="muted">No findings in this backup.</p>
      ) : (
        <div className="table-wrap">
          <table className="table stackable">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>First seen</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td data-label="Severity">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td data-label="Finding">
                    <button type="button" className="link-btn" onClick={() => setSelected(f.id)}>
                      {f.path ? <span className="path">{visible(f.path)}</span> : <RuleName finding={f} />}
                    </button>
                    <span className="sub">
                      {kindLabel[f.kind] ?? f.kind}
                      {f.path && (
                        <>
                          , <RuleName finding={f} />
                        </>
                      )}
                    </span>
                  </td>
                  <td data-label="First seen">
                    {f.snapshot_id === sn.id ? 'This backup' : <DateTime value={f.snapshot_time} />}
                    {f.first_seq !== null && <span className="sub">in {presence(f, headSeq)}</span>}
                  </td>
                  <td data-label="Status">
                    <StatusTag status={f.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected !== null && <FindingDrawer id={selected} headSeq={() => headSeq} onClose={() => setSelected(null)} onChanged={onChanged} />}
    </div>
  );
}

const CHANGES_PAGE = 100;

function ChangesTab({ snapshot: sn }: { snapshot: Snapshot }) {
  const [params, setParams] = useSearchParams();
  const kind = params.get('kind') ?? '';
  const q = params.get('q') ?? '';
  const [input, setInput] = useState(q);
  const [offset, setOffset] = useState(0);
  const changes = useApi<Page<FileVersion>>(`/snapshots/${sn.id}/changes${query({ kind, q, limit: CHANGES_PAGE, offset })}`);

  const update = (key: string, value: string) => {
    setOffset(0);
    setParams(
      (prev) => {
        if (value) prev.set(key, value);
        else prev.delete(key);
        return prev;
      },
      { replace: true },
    );
  };

  return (
    <div className="stack">
      <form
        className="filters"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          update('q', input.trim());
        }}
      >
        <SelectField label="Change" value={kind} onChange={(e) => update('kind', e.target.value)}>
          <option value="">All changes</option>
          <option value="added">Added or modified</option>
          <option value="removed">Removed or replaced</option>
          <option value="encrypted">Look encrypted</option>
        </SelectField>
        <TextField label="Path contains" type="search" mono value={input} onChange={(e) => setInput(e.target.value)} />
        <Button type="submit">Filter</Button>
      </form>
      <Async state={changes}>
        {(page) => {
          // A modified file is listed twice: its new version and the one it replaced.
          const modified = new Set(page.items.filter((v) => v.change === 'modified').map((v) => v.path));
          return page.items.length === 0 ? (
            <p className="muted">{kind || q ? 'No changes match this filter.' : 'Nothing changed compared with the previous backup.'}</p>
          ) : (
            <>
              <div className="table-wrap">
                <table className="table stackable">
                  <thead>
                    <tr>
                      <th>Change</th>
                      <th>Path</th>
                      <th className="right">Size</th>
                      <th className="right">Randomness, 0 to 8</th>
                      <th>Type</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((v) => (
                      <tr key={v.id}>
                        <td data-label="Change">
                          <span className="tag-row">
                            <span className={`tag change-${v.change}`}>
                              {v.change === 'removed' && modified.has(v.path) ? 'replaced' : v.change}
                            </span>
                            {(v.flags & FLAG_ENCRYPTED) !== 0 && <span className="tag tag-encrypted">looks encrypted</span>}
                          </span>
                        </td>
                        <td data-label="Path">
                          <PathText>{v.path}</PathText>
                        </td>
                        <td data-label="Size" className="right num">
                          {formatBytes(v.size)}
                        </td>
                        <td data-label="Randomness" className="right num">
                          {v.flags & FLAG_ANALYSED ? (
                            v.entropy.toFixed(2)
                          ) : (
                            <span className="muted">{v.flags & FLAG_SKIPPED ? 'not read' : '–'}</span>
                          )}
                        </td>
                        <td data-label="Type" className="nowrap">
                          {v.type ? <PathText>{v.type}</PathText> : <span className="muted">unknown</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="help">Randomness is the entropy of the content in bits per byte. Values close to 8 mean compressed or encrypted content.</p>
              <Pagination offset={offset} limit={CHANGES_PAGE} count={page.items.length} total={page.total} onChange={setOffset} />
            </>
          );
        }}
      </Async>
    </div>
  );
}

export function SnapshotPage() {
  const { id } = useParams();
  const isAdmin = useIsAdmin();
  const [params] = useSearchParams();
  const tab = params.get('tab') ?? 'findings';
  const detail = useApi<SnapshotDetail>(`/snapshots/${id}`, {
    poll: (d) => {
      if (!d) return 0;
      if (d.checks.some((c) => c.state === 'queued' || c.state === 'running')) return 3_000;
      return d.snapshot.state === 'pending' || d.snapshot.state === 'scanning' ? 5_000 : 0;
    },
  });
  const { busy, run } = useCommand(detail.reload);
  const workloadId = detail.data?.snapshot.workload_id;
  const scanned = detail.data?.snapshot.state === 'scanned';
  // Findings are stored with the snapshot that introduced the file, so what
  // this backup contains is derived from the presence range.
  const findings = useApi<Page<Finding>>(workloadId && scanned ? `/findings?workload=${workloadId}&limit=${FINDINGS_LIMIT}` : null);

  const workload = useApi<WorkloadDetail>(workloadId ? `/workloads/${workloadId}?tz=${timezone()}` : null);

  if (!detail.data) {
    return (
      <>
        <PageHeader title="Backup" />
        <Async state={detail} skeleton={<Skeleton rows={3} tall />}>
          {() => null}
        </Async>
      </>
    );
  }

  const { snapshot: sn, workload: w, previous_id: previous, next_id: next } = detail.data;
  const present = findings.data?.items.filter(
    (f) =>
      f.snapshot_id === sn.id ||
      (sn.seq !== null && f.first_seq !== null && f.first_seq <= sn.seq && (f.last_seq === null || f.last_seq >= sn.seq)),
  );

  const steps = workload.data ? trailOf(workload.data, workload.data.nights) : [];
  const place = steps.findIndex((r) => r.id === sn.id);

  const checkable = w.kind === 'files' && !sn.gone && sn.state !== 'pending' && sn.state !== 'scanning';

  const tabs = [
    { key: 'findings', label: 'Findings', count: present?.length, to: `/snapshots/${sn.id}` },
    { key: 'changes', label: 'Changes', to: `/snapshots/${sn.id}?tab=changes` },
    { key: 'restore', label: 'Restore', to: `/snapshots/${sn.id}?tab=restore` },
  ];

  return (
    <>
      <PageHeader
        breadcrumb={
          <>
            <Link to="/workloads">Machines</Link>
            <IconChevronRight size={12} />
            <Link to={`/workloads/${w.id}`} className="name">
              {visible(w.name)}
            </Link>
          </>
        }
        title={<DateTime value={sn.taken_at} />}
        documentTitle={`Backup of ${w.name}`}
        badge={<SnapshotBadge state={sn.state} verdict={sn.verdict} />}
        description={
          <span className="snapshot-meta">
            <span>
              Taken <RelativeTime value={sn.taken_at} />
              {sn.scanned_at && (
                <>
                  , scanned <RelativeTime value={sn.scanned_at} />
                </>
              )}
            </span>
            <span className="with-action">
              <PathText muted>{sn.name}</PathText>
              <CopyButton text={sn.name} label="Copy ID" />
            </span>
            {place >= 0 && <Dots looks={steps.map((r) => r.look)} place={place} />}
          </span>
        }
        actions={
          <>
            {checkable && <CheckButton scope="snapshot" id={sn.id} indexed={sn.seq !== null} onStarted={detail.reload}>{sn.seq === null && detail.data.checks.length === 0 ? 'Check this backup' : 'Check again'}</CheckButton>}
            {previous && (
              <ButtonLink to={`/snapshots/${previous}`}>
                <IconChevronLeft />
                Previous
              </ButtonLink>
            )}
            {next && (
              <ButtonLink to={`/snapshots/${next}`}>
                Next
                <IconChevronRight />
              </ButtonLink>
            )}
          </>
        }
      />
      <div className="stack-lg">
        {sn.gone && (
          <Notice>This backup is no longer in the repository. Its scan results are kept as history, but it cannot be restored.</Notice>
        )}
        <VerdictBanner
          snapshot={sn}
          image={w.kind === 'image'}
          findings={present}
          history={findings.data?.items}
          reported={workload.data?.reported && sn.taken_at >= workload.data.reported.since ? workload.data.reported : null}
          onScan={isAdmin ? () => void run(`/snapshots/${sn.id}/scan`, 'It is scanned now, after the older ones that wait') : undefined}
          onStop={isAdmin ? () => void run(`/snapshots/${sn.id}/stop`, 'The scan is being stopped') : undefined}
          busy={!!busy}
        />
        {detail.data.checks.length > 0 && (
          <Panel title="Checks on request">
            <CheckList checks={detail.data.checks} progress={detail.data.progress} onChanged={() => Promise.all([detail.reload(), findings.reload()])} />
          </Panel>
        )}
        {(sn.owner || sn.crypt) && (
          <p className="muted">
            On the backup server:{sn.owner && <> owned by <span className="name">{visible(sn.owner)}</span></>}
            {sn.owner && sn.crypt && ','}
            {sn.crypt === 'none' ? ' not encrypted' : sn.crypt && <> encrypted with the key <span className="mono">{visible(sn.crypt.slice(0, 23))}…</span></>}
            . An alert follows when a backup differs in this from the one before it.
          </p>
        )}
        {scanned && (
          <div className="stack">
            <StatStrip snapshot={sn} image={w.kind === 'image'} />
            {w.kind === 'image' && <ImageScopeNote />}
            {sn.coverage && <CheckedPanel coverage={sn.coverage} first={!!sn.stats.first} />}
            {w.kind === 'files' && (sn.stats.not_analysed ?? 0) > 0 && (
              <p className="help">
                {plural(sn.stats.not_analysed ?? 0, 'changed file')} {sn.stats.not_analysed === 1 ? 'was' : 'were'} not analysed, because of
                the size limit or because the content could not be read.
              </p>
            )}
            {(sn.stats.unchecked ?? 0) > 0 && (
              <p className="help">
                {plural(sn.stats.unchecked ?? 0, 'changed file')} {sn.stats.unchecked === 1 ? 'was' : 'were'} too large for the signature
                engines and not checked for malware.
              </p>
            )}
          </div>
        )}
        <section>
          <TabNav label="Backup details" items={tabs} current={tab} />
          {tab === 'changes' ? (
            scanned ? (
              <ChangesTab snapshot={sn} />
            ) : (
              <p className="muted">Changes are known once the backup has been scanned.</p>
            )
          ) : tab === 'restore' ? (
            <RestoreCommand snapshotId={sn.id} image={w.kind === 'image'} />
          ) : scanned ? (
            <Async state={findings}>
              {(page) => (
                <FindingsTab
                  snapshot={sn}
                  findings={present ?? []}
                  total={page.total}
                  headSeq={w.head_seq}
                  onChanged={() => {
                    void findings.reload();
                    void detail.reload();
                  }}
                />
              )}
            </Async>
          ) : (
            <p className="muted">Findings appear once the backup has been scanned.</p>
          )}
        </section>
      </div>
    </>
  );
}
