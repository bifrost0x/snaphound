import { useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorText, query } from '../api/client';
import type { Finding, FindingStatus, Overview, Page, Workload } from '../api/types';
import { useFeedback } from '../components/Dialog';
import { FindingDrawer, RuleName, askedText, checkAgain, presence, ruledOutReason, secondCheck } from '../components/FindingDrawer';
import {
  Async,
  Button,
  DateTime,
  Empty,
  PageHeader,
  Pagination,
  SelectField,
  SeverityBadge,
  StatusTag,
  TabNav,
  TextField,
} from '../components/ui';
import { formatNumber, plural } from '../lib/format';
import { kindLabel, sensitiveLabel, severities, severityLabel } from '../lib/labels';
import { machinesOf } from '../lib/machines';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { visible } from '../components/text';

const PAGE = 50;

function matchCount(f: Finding): number {
  if (typeof f.detail !== 'object' || f.detail === null) return 0;
  return Object.values(f.detail).reduce<number>((n, v) => n + (typeof v === 'number' ? v : 0), 0);
}

export function Findings() {
  const [params, setParams] = useSearchParams();
  const sensitive = params.get('view') === 'sensitive';
  // Findings that were ruled out, by a person or by a check, have a list of their own.
  const ruled = !sensitive && (params.get('view') === 'ruled' || params.get('status') === 'false_positive');
  // Matches of rules that only call something unusual. They change no verdict.
  const weak = !sensitive && !ruled && params.get('view') === 'weak';
  const status = ruled ? 'false_positive' : (params.get('status') ?? 'open');
  const kind = params.get('kind') ?? '';
  const severity = params.get('severity') ?? '';
  const workload = params.get('workload') ?? '';
  const q = params.get('q') ?? '';
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const selected = Number(params.get('finding')) || null;
  const [input, setInput] = useState(q);
  useEffect(() => setInput(q), [q]);
  const isAdmin = useIsAdmin();
  const { confirm, toast } = useFeedback();
  const [picked, setPicked] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  // A choice belongs to the list it was made in.
  useEffect(() => setPicked([]), [params.get('view'), status, kind, severity, workload, q, offset]);

  const workloads = useApi<Workload[]>('/workloads');
  const overview = useApi<Overview>('/overview', { poll: 20_000 });
  const findings = useApi<Page<Finding>>(
    `/findings${query({
      kind: sensitive ? 'sensitive' : kind,
      status: status === 'any' ? '' : status,
      severity: sensitive ? '' : severity,
      weak: weak ? '1' : sensitive || ruled ? '' : '0',
      machine: workload,
      q,
      offset,
      limit: PAGE,
    })}`,
    { poll: 20_000 },
  );

  const update = (changes: Record<string, string | number | null>, keepOffset = false) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (!keepOffset) next.delete('offset');
        for (const [key, value] of Object.entries(changes)) {
          if (value === null || value === '' || value === 0) next.delete(key);
          else next.set(key, String(value));
        }
        return next;
      },
      { replace: true },
    );

  // The heading covers everything that is open, whatever the filters below say.
  const counts = overview.data?.summary.open_findings;
  // Before the first scan there is nothing to be calm about.
  const open = counts && overview.data!.summary.scanned > 0 ? severities.reduce((n, s) => n + (counts[s] ?? 0), 0) : undefined;

  /** Sets the chosen findings one by one and says how many it reached. */
  const setAll = async (to: FindingStatus) => {
    if (
      to === 'false_positive' &&
      !(await confirm({
        title: `Mark ${plural(picked.length, 'finding')} as false positive?`,
        body: <p>They no longer count, so their backups can turn clean again. Each one can be opened again under Ruled out.</p>,
        action: 'Mark false positive',
      }))
    )
      return;
    setBusy(true);
    let done = 0;
    let failure = '';
    for (const id of picked) {
      try {
        await api.post(`/findings/${id}/status`, { status: to, same_rule: false, same_file: false });
        done++;
      } catch (err) {
        failure = errorText(err);
      }
    }
    await findings.reload();
    setPicked([]);
    setBusy(false);
    const what = to === 'false_positive' ? 'marked as false positive' : 'marked as seen';
    if (failure) toast(`${done} of ${plural(picked.length, 'finding')} ${what}. The rest failed: ${failure}`, 'error');
    else toast(`${plural(done, 'finding')} ${what}`);
  };

  /** Reads the files of the chosen findings again and says what came of it. */
  const checkAll = async () => {
    setBusy(true);
    try {
      const { outcomes, asked } = await checkAgain(picked);
      const count = (o: string) => outcomes.filter((x) => x === o).length;
      const parts = [
        count('ruled_out') > 0 && `${count('ruled_out')} ruled out`,
        count('matched') > 0 && `${count('matched')} still match and stay`,
        count('unread') > 0 && `${count('unread')} could not be read`,
        count('no_file') > 0 && `${count('no_file')} have no file to read again`,
      ].filter(Boolean);
      await findings.reload();
      setPicked([]);
      toast(`Checked again: ${parts.join(', ')}.${askedText[asked]}`);
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(false);
  };

  const machines = machinesOf(workloads.data ?? []);
  // A link may name either half of a virtual machine.
  const chosen = String(machines.find((m) => String(m.id) === workload || String(m.disks?.id) === workload)?.id ?? workload);
  const headSeq = (id: number) => workloads.data?.find((w) => w.id === id)?.head_seq;
  const filtered = Boolean(kind || severity || workload || q || (!ruled && status !== 'open'));
  const choosable = isAdmin && status === 'open';
  const scope = workload ? `&workload=${encodeURIComponent(workload)}` : '';

  return (
    <>
      <PageHeader
        title={
          open === undefined
            ? 'Findings'
            : open === 0
              ? 'Nothing needs a look'
              : `${plural(open, 'finding')} need${open === 1 ? 's' : ''} a look`
        }
        documentTitle="Findings"
        description="What Snaphound noticed in your backups. You decide whether it is a problem."
      />
      <TabNav
        label="Finding types"
        current={sensitive ? 'sensitive' : ruled ? 'ruled' : weak ? 'weak' : 'alerts'}
        items={[
          { key: 'alerts', label: 'Alerts', to: `/findings${scope && `?${scope.slice(1)}`}` },
          { key: 'weak', label: 'Weak matches', to: `/findings?view=weak${scope}` },
          { key: 'ruled', label: 'Ruled out', to: `/findings?view=ruled${scope}` },
          { key: 'sensitive', label: 'Sensitive data', to: `/findings?view=sensitive${scope}` },
        ]}
      />
      {sensitive && (
        <p className="page-intro">
          Files whose content looks like passwords, keys or personal data. They do not change whether a backup counts as clean; they show what somebody would get who
          stole a backup. Only the number of matches is stored, never the text itself.
        </p>
      )}
      {weak && (
        <p className="page-intro">
          Matches of rules that only call a file unusual, or that recognise a tool administrators use as well, such as socat or nmap.
          They do not change whether a backup counts as clean, raise no alert and are not counted as open findings. Worth a look when something else is wrong with the
          machine.
        </p>
      )}
      {ruled && (
        <p className="page-intro">
          Findings that do not count: marked as a false positive by somebody, on the list of known files, on a machine that holds malware
          on purpose, or read again without a rule of today matching. They no longer count against a backup and can be opened again.
        </p>
      )}
      <div className="stack">
        <form
          className="filters"
          role="search"
          aria-label="Filter findings"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            update({ q: input.trim() });
          }}
        >
          {!ruled && (
            <SelectField
              label="Status"
              value={status}
              onChange={(e) => update({ status: e.target.value === 'open' ? null : e.target.value })}
            >
              <option value="open">Open</option>
              <option value="acknowledged">Seen</option>
              <option value="any">Any status</option>
            </SelectField>
          )}
          {!sensitive && !weak && (
            <>
              <SelectField label="Kind" value={kind} onChange={(e) => update({ kind: e.target.value })}>
                <option value="">All kinds</option>
                {(['malware', 'ioc', 'anomaly', 'indicator'] as const).map((k) => (
                  <option key={k} value={k}>
                    {kindLabel[k]}
                  </option>
                ))}
              </SelectField>
              <SelectField label="Severity" value={severity} onChange={(e) => update({ severity: e.target.value })}>
                <option value="">All severities</option>
                {severities.map((s) => (
                  <option key={s} value={s}>
                    {severityLabel[s]}
                  </option>
                ))}
              </SelectField>
            </>
          )}
          <SelectField label="Machine" value={chosen} onChange={(e) => update({ workload: e.target.value })}>
            <option value="">All machines</option>
            {machines.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name}
              </option>
            ))}
          </SelectField>
          <TextField label="Path, rule or hash" type="search" value={input} onChange={(e) => setInput(e.target.value)} />
          <Button type="submit">Search</Button>
        </form>
        <Async state={findings}>
          {(page) =>
            page.items.length === 0 ? (
              filtered ? (
                <Empty
                  title="No findings match these filters"
                  action={
                    <Button
                      onClick={() => setParams(sensitive ? { view: 'sensitive' } : ruled ? { view: 'ruled' } : weak ? { view: 'weak' } : {}, { replace: true })}
                    >
                      Clear filters
                    </Button>
                  }
                />
              ) : sensitive ? (
                <Empty title="No sensitive data found">
                  Private keys, access tokens, IBANs and payment card numbers in scanned files would be listed here.
                </Empty>
              ) : weak ? (
                <Empty title="No weak matches">Hits of rules that only call a file unusual would be listed here.</Empty>
              ) : ruled ? (
                <Empty title="Nothing was ruled out">Findings that turn out to be harmless are listed here, with the reason.</Empty>
              ) : (
                <Empty title="No open findings">Nothing in the scanned backups needs a decision from you.</Empty>
              )
            ) : (
              <>
                {picked.length > 0 ? (
                  <div className="bulk" role="group" aria-label="Chosen findings">
                    <strong>{picked.length} chosen</strong>
                    <Button small busy={busy} onClick={checkAll}>
                      Check again
                    </Button>
                    <Button small disabled={busy} onClick={() => setAll('acknowledged')}>
                      Mark as seen
                    </Button>
                    <Button small disabled={busy} onClick={() => setAll('false_positive')}>
                      Mark false positive
                    </Button>
                    <Button small variant="ghost" disabled={busy} onClick={() => setPicked([])}>
                      Clear
                    </Button>
                  </div>
                ) : (
                  <p className="result-count">{sensitive ? plural(page.total, 'file') : plural(page.total, 'finding')}</p>
                )}
                <div className="table-wrap">
                  <table className="table stackable findings-table">
                    <thead>
                      <tr>
                        {choosable && (
                          <th className="pick">
                            <label>
                              <input
                                type="checkbox"
                                aria-label="Choose all on this page"
                                checked={page.items.length > 0 && page.items.every((f) => picked.includes(f.id))}
                                onChange={(e) => setPicked(e.target.checked ? page.items.map((f) => f.id) : [])}
                              />
                            </label>
                          </th>
                        )}
                        {sensitive ? <th>Data</th> : <th>Severity</th>}
                        <th>{sensitive ? 'File' : 'Finding'}</th>
                        <th>Machine</th>
                        <th>{sensitive ? 'First seen' : 'Backup'}</th>
                        {ruled ? <th>Ruled out because</th> : status !== 'open' && <th>Status</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {page.items.map((f) => (
                        <tr key={f.id}>
                          {choosable && (
                            <td className="pick">
                              <label>
                                <input
                                  type="checkbox"
                                  aria-label={`Choose ${f.path || f.rule}`}
                                  checked={picked.includes(f.id)}
                                  onChange={(e) => setPicked((p) => (e.target.checked ? [...p, f.id] : p.filter((id) => id !== f.id)))}
                                />
                              </label>
                            </td>
                          )}
                          {sensitive ? (
                            <td data-label="Data">
                              {sensitiveLabel[f.rule] ?? f.rule}
                              <span className="sub">{plural(matchCount(f), 'match', 'matches')}</span>
                            </td>
                          ) : (
                            <td data-label="Severity">
                              <SeverityBadge severity={f.severity} />
                            </td>
                          )}
                          <td data-label={sensitive ? 'File' : 'Finding'}>
                            <button type="button" className="link-btn" onClick={() => update({ finding: f.id }, true)}>
                              {f.path ? <span className="path">{visible(f.path)}</span> : <RuleName finding={f} />}
                            </button>
                            {!sensitive && (
                              <span className="sub">
                                {kindLabel[f.kind] ?? f.kind}
                                {f.path && (
                                  <>
                                    , <RuleName finding={f} />
                                  </>
                                )}
                              </span>
                            )}
                            {!ruled && secondCheck(f) && <span className="sub">{visible(secondCheck(f)!.text)}</span>}
                          </td>
                          <td data-label="Machine">
                            <Link to={`/workloads/${f.workload_id}`} className="name">
                              {visible(f.workload_name)}
                            </Link>
                          </td>
                          <td data-label={sensitive ? 'First seen' : 'Backup'}>
                            <Link to={`/snapshots/${f.snapshot_id}`}>
                              <DateTime value={f.snapshot_time} />
                            </Link>
                            {f.first_seq !== null && <span className="sub">in {presence(f, headSeq(f.workload_id))}</span>}
                          </td>
                          {ruled ? (
                            <td data-label="Ruled out because">{visible(ruledOutReason(f))}</td>
                          ) : (
                            status !== 'open' && (
                              <td data-label="Status">
                                <StatusTag status={f.status} />
                              </td>
                            )
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pagination
                  offset={offset}
                  limit={PAGE}
                  count={page.items.length}
                  total={page.total}
                  onChange={(o) => update({ offset: o }, true)}
                />
              </>
            )
          }
        </Async>
        {findings.data && offset >= findings.data.total && offset > 0 && (
          <Button onClick={() => update({})}>Back to the first of {formatNumber(findings.data.total)}</Button>
        )}
      </div>
      {selected !== null && (
        <FindingDrawer
          key={selected}
          id={selected}
          headSeq={headSeq}
          onClose={() => update({ finding: null }, true)}
          onChanged={() => void findings.reload()}
        />
      )}
    </>
  );
}
