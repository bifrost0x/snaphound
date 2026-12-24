import { useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { query } from '../api/client';
import type { Finding, Page, Workload } from '../api/types';
import { FindingDrawer, RuleName, presence } from '../components/FindingDrawer';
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
  const status = params.get('status') ?? 'open';
  const kind = params.get('kind') ?? '';
  const severity = params.get('severity') ?? '';
  const workload = params.get('workload') ?? '';
  const q = params.get('q') ?? '';
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const selected = Number(params.get('finding')) || null;
  const [input, setInput] = useState(q);
  useEffect(() => setInput(q), [q]);

  const workloads = useApi<Workload[]>('/workloads');
  const findings = useApi<Page<Finding>>(
    `/findings${query({
      kind: sensitive ? 'sensitive' : kind,
      status: status === 'any' ? '' : status,
      severity: sensitive ? '' : severity,
      workload,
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

  const headSeq = (id: number) => workloads.data?.find((w) => w.id === id)?.head_seq;
  const filtered = Boolean(kind || severity || workload || q || status !== 'open');
  const scope = workload ? `&workload=${encodeURIComponent(workload)}` : '';

  return (
    <>
      <PageHeader
        title="Findings"
        description={
          sensitive
            ? 'An inventory of files whose content looks like credentials or personal data. These are not alerts and do not affect any verdict; they show what a leaked backup would expose. Only the number of matches is stored, never the matched text.'
            : 'Signature and hash matches, encryption anomalies and other indicators found in your snapshots.'
        }
      />
      <TabNav
        label="Finding types"
        current={sensitive ? 'sensitive' : 'alerts'}
        items={[
          { key: 'alerts', label: 'Alerts', to: `/findings${scope && `?${scope.slice(1)}`}` },
          { key: 'sensitive', label: 'Sensitive data', to: `/findings?view=sensitive${scope}` },
        ]}
      />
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
          <SelectField
            label="Status"
            value={status}
            onChange={(e) => update({ status: e.target.value === 'open' ? null : e.target.value })}
          >
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="false_positive">False positive</option>
            <option value="any">Any status</option>
          </SelectField>
          {!sensitive && (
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
          <SelectField label="Workload" value={workload} onChange={(e) => update({ workload: e.target.value })}>
            <option value="">All workloads</option>
            {workloads.data?.map((w) => (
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
                    <Button onClick={() => setParams(sensitive ? { view: 'sensitive' } : {}, { replace: true })}>Clear filters</Button>
                  }
                />
              ) : sensitive ? (
                <Empty title="No sensitive data found">
                  Private keys, access tokens, IBANs and payment card numbers in scanned files would be listed here.
                </Empty>
              ) : (
                <Empty title="No open findings">Nothing in the scanned snapshots needs a decision from you.</Empty>
              )
            ) : (
              <>
                <p className="result-count">{sensitive ? plural(page.total, 'file') : plural(page.total, 'finding')}</p>
                <div className="table-wrap">
                  <table className="table stackable findings-table">
                    <thead>
                      <tr>
                        {sensitive ? <th>Data</th> : <th>Severity</th>}
                        <th>{sensitive ? 'File' : 'Finding'}</th>
                        <th>Workload</th>
                        <th>{sensitive ? 'First seen' : 'Snapshot'}</th>
                        {status !== 'open' && <th>Status</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {page.items.map((f) => (
                        <tr key={f.id}>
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
                          </td>
                          <td data-label="Workload">
                            <Link to={`/workloads/${f.workload_id}`} className="name">
                              {visible(f.workload_name)}
                            </Link>
                          </td>
                          <td data-label={sensitive ? 'First seen' : 'Snapshot'}>
                            <Link to={`/snapshots/${f.snapshot_id}`}>
                              <DateTime value={f.snapshot_time} />
                            </Link>
                            {f.first_seq !== null && <span className="sub">in {presence(f, headSeq(f.workload_id))}</span>}
                          </td>
                          {status !== 'open' && (
                            <td data-label="Status">
                              <StatusTag status={f.status} />
                            </td>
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
