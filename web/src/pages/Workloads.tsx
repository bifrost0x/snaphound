import { Fragment, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Expected, Scans, Snapshot, Workload, WorkloadDetail } from '../api/types';
import { CheckedCell } from '../components/Checked';
import { CheckButton, CheckList, MachineActions, useCommand } from '../components/Checks';
import { ChurnChart } from '../components/ChurnChart';
import { Dialog, useFeedback } from '../components/Dialog';
import { AutoScanPanel, CanaryPanel, CopiesPanel, DrillPanel, HoldsMalwarePanel, IncidentPanel, ReadTestPanel, ReportedPanel, SchedulePanel } from '../components/Protection';
import { RestoreCommand } from '../components/RestoreCommand';
import { VerdictDots } from '../components/Trail';
import { Stage } from '../components/Stage';
import {
  Async,
  Button,
  ButtonLink,
  DateTime,
  Notice,
  Empty,
  PageHeader,
  PageTitle,
  Pagination,
  Panel,
  Skeleton,
  SnapshotBadge,
  TabNav,
  TextArea,
  ImageScopeNote,
  WorkloadBadge,
} from '../components/ui';
import { formatDayShort, formatNumber, plural } from '../lib/format';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { LastClean } from './Overview';
import { visible } from '../components/text';
import { carriedFrom, foldClean, timezone } from '../lib/hound';
import { copiesOf } from '../lib/copies';
import { verdictLabel } from '../lib/labels';
import { machinesOf } from '../lib/machines';

/**
 * The machines that should have a backup. One that no connected backup holds
 * is the case nothing else notices: a backup that was never set up.
 */
function ExpectedMachines() {
  const isAdmin = useIsAdmin();
  const { toast } = useFeedback();
  const list = useApi<Expected[]>('/expected', { poll: 60_000 });
  const [text, setText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const names = list.data ?? [];
  const missing = names.filter((e) => !e.covered);

  const save = async () => {
    setBusy(true);
    try {
      await api.put('/expected', { names: (text ?? '').split('\n') });
      await list.reload();
      setText(null);
      toast('Saved');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };

  return (
    <>
      {missing.length > 0 && (
        <Notice tone="error" title={`${plural(missing.length, 'machine')} on your list ${missing.length === 1 ? 'has' : 'have'} no backup`}>
          <span className="name">{visible(missing.map((e) => e.name).join(', '))}</span>. No connected backup holds a machine of this name.
        </Notice>
      )}
      <Panel
        title="Machines that should have a backup"
        actions={
          isAdmin &&
          text === null && (
            <Button small onClick={() => setText(names.map((e) => e.name).join('\n'))}>
              {names.length ? 'Edit' : 'Add'}
            </Button>
          )
        }
      >
        <div className="stack">
          <p className="help">
            Snaphound only knows the machines it finds in a backup. Name the ones you expect, and it tells you when one of them has no
            backup at all. For a Proxmox machine the ID or the name will do: vm/121 or webserver.
          </p>
          {text !== null ? (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                void save();
              }}
            >
              <TextArea label="Names" rows={6} spellCheck={false} help="One per line." value={text} onChange={(e) => setText(e.target.value)} />
              <div className="button-row">
                <Button variant="primary" type="submit" busy={busy}>
                  Save
                </Button>
                <Button onClick={() => setText(null)}>Cancel</Button>
              </div>
            </form>
          ) : names.length === 0 ? (
            <p className="muted">No list yet.</p>
          ) : (
            <p className="muted">
              {names.length - missing.length} of {plural(names.length, 'machine')} on the list {names.length - missing.length === 1 ? 'has' : 'have'} a backup.
            </p>
          )}
        </div>
      </Panel>
    </>
  );
}

export function Workloads() {
  const workloads = useApi<Workload[]>('/workloads', { poll: 15_000 });
  const isAdmin = useIsAdmin();
  const [filter, setFilter] = useState('');
  const needle = filter.trim().toLowerCase();

  return (
    <>
      <PageHeader
        title="Machines"
        description="Everything your backups cover: computers, containers, virtual machines and folders."
        actions={
          <>
            <ButtonLink to="/scans">Scan or check again</ButtonLink>
            <ButtonLink to="/sources">Connected backups</ButtonLink>
          </>
        }
      />
      <Async state={workloads}>
        {(raw) => {
          const list = machinesOf(raw);
          if (list.length === 0) {
            return (
              <Empty
                title="No machines yet"
                action={
                  isAdmin && (
                    <ButtonLink to="/sources/new" variant="primary">
                      Connect a backup
                    </ButtonLink>
                  )
                }
              >
                They appear as soon as a connected backup has been read.
              </Empty>
            );
          }
          const shown = list.filter((w) => `${w.name}\n${w.source_name}`.toLowerCase().includes(needle));
          return (
            <div className="stack">
              {list.length > 8 && (
                <input
                  className="input filter-input"
                  type="search"
                  aria-label="Filter machines"
                  placeholder="Filter by name or source"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              )}
              <div className="table-wrap">
                <table className="table stackable">
                  <thead>
                    <tr>
                      <th>Machine</th>
                      <th>Result</th>
                      <th>Last clean backup</th>
                      <th>Checked for malware</th>
                      <th>Recent scans</th>
                      <th className="right">Open findings</th>
                      <th className="right">Backups</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((w) => (
                      <tr key={w.id}>
                        <td data-label="Machine">
                          <Link to={`/workloads/${w.id}`} className="name strong-link">
                            {visible(w.name)}
                          </Link>
                          {w.source_name !== w.name && <span className="sub path">{visible(w.source_name)}</span>}
                        </td>
                        <td data-label="Result">
                          <WorkloadBadge workload={w} />
                        </td>
                        <td data-label="Last clean">
                          <span className="two-line">
                            <LastClean workload={w} />
                          </span>
                        </td>
                        <td data-label="Checked for malware">
                          <CheckedCell coverage={w.coverage} />
                        </td>
                        <td data-label="Recent scans">
                          <VerdictDots verdicts={w.recent} />
                        </td>
                        <td data-label="Open findings" className="right num">
                          {w.open_findings > 0 ? <Link to={`/findings?workload=${w.id}`}>{formatNumber(w.open_findings)}</Link> : '0'}
                        </td>
                        <td data-label="Backups" className="right num">
                          {formatNumber(w.snapshots)}
                          {w.scanning > 0 && <span className="sub">{formatNumber(w.scanning)} scanning</span>}
                          {w.pending > w.scanning && <span className="sub">{formatNumber(w.pending - w.scanning)} waiting</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {shown.length === 0 && <p className="muted">No machine matches “{filter}”.</p>}
              <ExpectedMachines />
            </div>
          );
        }}
      </Async>
    </>
  );
}

const PAGE = 100;

function SnapshotRow({
  snapshot: sn,
  carried,
  reportedSince,
  image,
  isAdmin,
  onChanged,
}: {
  snapshot: Snapshot;
  carried: Snapshot | null | undefined;
  /** Since when the machine is reported as compromised. */
  reportedSince?: string;
  image: boolean;
  isAdmin: boolean;
  onChanged: () => Promise<unknown>;
}) {
  const { busy, run } = useCommand(onChanged);
  const s = sn.stats;
  const scanned = sn.state === 'scanned';
  const changed = (s.added ?? 0) + (s.modified ?? 0) + (s.renamed ?? 0) + (s.removed ?? 0);

  return (
    <tr>
      <td data-label="Taken">
        <Link to={`/snapshots/${sn.id}`} className="strong-link">
          <DateTime value={sn.taken_at} />
        </Link>
        {sn.label && <span className="sub path">{visible(sn.label)}</span>}
        {sn.gone && <span className="sub">no longer in the repository</span>}
      </td>
      <td data-label="Result">
        <SnapshotBadge state={sn.state} verdict={sn.verdict} />
        {carried !== undefined && (
          <span className="sub">
            {carried
              ? `carried over from ${formatDayShort(carried.taken_at)}`
              : reportedSince && sn.taken_at >= reportedSince
                ? 'reported as compromised'
                : 'carried over from an earlier one'}
          </span>
        )}
      </td>
      {scanned ? (
        <>
          {!image && (
            <td data-label="Checked for malware">
              <CheckedCell coverage={sn.coverage} />
            </td>
          )}
          <td data-label="Files" className="right num">
            {formatNumber(s.files)}
          </td>
          <td data-label="Changed" className="right num">
            {s.first ? (
              <span className="muted">first backup read</span>
            ) : (
              formatNumber(changed)
            )}
          </td>
          <td data-label="Look encrypted" className="right num">
            {s.encrypted ? <strong>{formatNumber(s.encrypted)}</strong> : '0'}
          </td>
        </>
      ) : (
        <td colSpan={image ? 3 : 4} className="row-note">
          <span className="verbatim muted">
            {sn.error ||
              (sn.state === 'pending' ? 'Waiting in the scan queue' : sn.state === 'scanning' ? 'Scan in progress' : 'No details recorded')}
          </span>
          {isAdmin && !sn.gone && (
            <span className="button-row">
              {(sn.state === 'failed' || sn.state === 'pending') && (
                <Button small busy={!!busy} onClick={() => run(`/snapshots/${sn.id}/scan`, 'It is scanned now, after the older ones that wait')}>
                  {sn.state === 'failed' ? 'Scan again' : 'Scan now'}
                </Button>
              )}
              {sn.state === 'scanning' && (
                <Button small busy={!!busy} onClick={() => run(`/snapshots/${sn.id}/stop`, 'The scan is being stopped')}>
                  Stop
                </Button>
              )}
              {sn.state === 'skipped' && !image && (
                <CheckButton small scope="snapshot" id={sn.id} indexed={false} onStarted={onChanged}>
                  Check on its own
                </CheckButton>
              )}
            </span>
          )}
        </td>
      )}
    </tr>
  );
}

export function WorkloadPage() {
  const { id } = useParams();
  const isAdmin = useIsAdmin();
  const [offset, setOffset] = useState(0);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [unfolded, setUnfolded] = useState<number[]>([]);
  const [params] = useSearchParams();
  const tab = params.get('tab') === 'checks' ? 'checks' : 'backups';
  const workload = useApi<WorkloadDetail>(`/workloads/${id}?tz=${timezone()}`, { poll: 12_000 });
  const base = `/workloads/${id}/snapshots?limit=${PAGE}`;
  const snapshots = useApi<Snapshot[]>(offset ? `${base}&offset=${offset}` : base, { poll: 12_000 });
  const all = useApi<Workload[]>('/workloads', { poll: 60_000 });

  const scans = useApi<Scans>('/scans', { poll: (s) => (s && s.checks_open > 0 ? 3_000 : 15_000) });
  const changed = () => Promise.all([snapshots.reload(), workload.reload(), scans.reload()]);

  const w = workload.data;
  const twin = all.data?.find((t) => t.id === w?.twin_id);
  const checks = (scans.data?.checks ?? []).filter((c) => c.workload_id === w?.id || (w?.twin_id && c.workload_id === w.twin_id)).slice(0, 3);
  // The files and the disks of a virtual machine go by the name of the machine.
  const name = w && twin?.kind === 'image' ? twin.name : w?.name;
  return (
    <>
      {w ? (
        <PageTitle>{name!}</PageTitle>
      ) : (
        <PageHeader breadcrumb={<Link to="/workloads">Machines</Link>} title="Machine" documentTitle="Machine" />
      )}
      <div className="stack-lg">
        <Async state={workload} skeleton={<Skeleton rows={1} tall />}>
          {(wl) => (
            <div className="stack">
              <Stage
                workload={{ ...wl, name: name ?? wl.name }}
                nights={wl.nights}
                breadcrumb={<Link to="/workloads">Machines</Link>}
                note={
                  <>
                    {wl.kind === 'image' ? 'Disk image' : 'Files'} from <span className="name">{visible(wl.source_name)}</span>,{' '}
                    {plural(wl.snapshots, 'backup')}
                    {twin && (
                      <>
                        .{' '}
                        {twin.kind === 'image' ? (
                          <>
                            Its disks, compared block by block, are{' '}
                            <Link to={`/workloads/${twin.id}`}>
                              {(twin.latest_id === null ? 'not scanned yet' : verdictLabel[twin.verdict]).toLowerCase()}
                            </Link>
                          </>
                        ) : (
                          <>
                            This is the comparison of its disks; <Link to={`/workloads/${twin.id}`}>the files inside them</Link> are read
                            as well
                          </>
                        )}
                      </>
                    )}
                  </>
                }
              />
              {wl.unscanned && (
                <Notice tone="warning" title="The newest backup has no result">
                  <p>
                    <Link to={`/snapshots/${wl.unscanned.id}`}>
                      <DateTime value={wl.unscanned.taken_at} />
                    </Link>
                    : {visible(wl.unscanned.error)}{wl.latest_id === null ? '.' : '. The result shown here is that of an older one.'}
                  </p>
                </Notice>
              )}
              {wl.reported && <ReportedPanel workload={wl} onChanged={workload.reload} />}
              {wl.holds_malware && (
                <Notice title="This machine is marked as a honeypot or malware lab">
                  <p>
                    What YARA, ClamAV and the hash lists find in its backups does not count and is listed under{' '}
                    <Link to={`/findings?view=ruled&workload=${wl.id}`}>Findings → Ruled out</Link>. The result above speaks of unusual
                    changes only.
                  </p>
                </Notice>
              )}
              <IncidentPanel workload={wl} onRestore={() => setRestoreOpen(true)} />
              <MachineActions id={wl.id} auto={wl.auto} scanned={wl.latest_id !== null || (!!twin && twin.latest_id !== null)} waiting={wl.pending - wl.scanning + (twin ? twin.pending - twin.scanning : 0)} control={scans.data?.control} onChanged={changed} />
              {checks.length > 0 && (
                <Panel title="Checks on request">
                  <CheckList checks={checks} progress={scans.data!.progress} named onChanged={changed} />
                </Panel>
              )}
              {wl.kind === 'image' && <ImageScopeNote />}
              <TabNav
                label="This machine"
                current={tab}
                items={[
                  { key: 'backups', label: 'Backups', count: wl.snapshots, to: `/workloads/${wl.id}` },
                  { key: 'checks', label: 'Checks and settings', to: `/workloads/${wl.id}?tab=checks` },
                ]}
              />
              {tab === 'checks' && (
                <>
                  <div className="panel-pair">
                    <AutoScanPanel workload={wl} onChanged={workload.reload} />
                    <DrillPanel workload={wl} onChanged={workload.reload} />
                    <SchedulePanel workload={wl} onChanged={workload.reload} />
                    <ReadTestPanel workload={wl} onChanged={workload.reload} />
                    <CanaryPanel workload={wl} />
                    <HoldsMalwarePanel workload={wl} onChanged={workload.reload} />
                    <CopiesPanel copies={copiesOf(wl, all.data ?? [])} />
                  </div>
                  {!wl.reported && <ReportedPanel workload={wl} onChanged={workload.reload} />}
                </>
              )}
            </div>
          )}
        </Async>
        {workload.data && tab === 'backups' && (
          <Async state={snapshots}>
            {(list) => (
              <div className="stack-lg">
                <section>
                  {list.length === 0 ? (
                    <p className="muted">No backups recorded.</p>
                  ) : (
                    <div className="table-wrap">
                      <table className="table stackable">
                        <thead>
                          <tr>
                            <th>Taken</th>
                            <th>Result</th>
                            {w?.kind !== 'image' && <th>Checked for malware</th>}
                            <th className="right">{w?.kind === 'image' ? 'Blocks' : 'Files'}</th>
                            <th className="right">Changed</th>
                            <th className="right">Look encrypted</th>
                          </tr>
                        </thead>
                        <tbody>
                          {foldClean(list).map((run) => {
                            const first = list[run.from]!;
                            const last = list[run.to - 1]!;
                            if (run.folded && !unfolded.includes(first.id)) {
                              return (
                                <tr key={`run-${first.id}`} className="row-run">
                                  <td colSpan={w?.kind === 'image' ? 5 : 6}>
                                    <Button variant="ghost" small onClick={() => setUnfolded((u) => [...u, first.id])}>
                                      Show {run.to - run.from} more clean backups, {formatDayShort(last.taken_at)} to {formatDayShort(first.taken_at)}
                                    </Button>
                                  </td>
                                </tr>
                              );
                            }
                            return (
                              <Fragment key={first.id}>
                                {list.slice(run.from, run.to).map((sn, k) => (
                                  <SnapshotRow
                                    key={sn.id}
                                    snapshot={sn}
                                    carried={carriedFrom(list, run.from + k)}
                                    reportedSince={w?.reported?.since}
                                    image={w?.kind === 'image'}
                                    isAdmin={isAdmin}
                                    onChanged={changed}
                                  />
                                ))}
                              </Fragment>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <Pagination offset={offset} limit={PAGE} count={list.length} total={w?.snapshots} onChange={setOffset} />
                </section>
                <Panel title="How much changed from backup to backup">
                  <p className="help chart-help">
                    Share of the previous backup’s {w?.kind === 'image' ? 'blocks' : 'files'} that were modified, renamed or removed. New
                    ones do not count.
                  </p>
                  <ChurnChart snapshots={list} />
                </Panel>
              </div>
            )}
          </Async>
        )}
      </div>
      {restoreOpen && w?.last_clean_id && w.last_clean_at && (
        <Dialog title="Restore the last clean backup" onClose={() => setRestoreOpen(false)}>
          <RestoreCommand snapshotId={w.last_clean_id} image={w.kind === 'image'} />
        </Dialog>
      )}
    </>
  );
}
