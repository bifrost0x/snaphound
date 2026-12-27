import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Finding, FindingStatus } from '../api/types';
import { formatNumber, formatShare, humanize, plural } from '../lib/format';
import { kindLabel, sensitiveLabel } from '../lib/labels';
import { useIsAdmin } from '../lib/session';
import { useApi } from '../lib/useApi';
import { Dialog, useFeedback } from './Dialog';
import { Async, Button, Checkbox, CopyButton, DateTime, Notice, RelativeTime, SeverityBadge, StatusTag } from './ui';
import { PathText, visible } from './text';

/** The snapshots that contain the affected file version. */
export function presence(f: Finding, headSeq: number | undefined): string {
  if (f.first_seq === null) return '';
  const last = f.last_seq ?? headSeq;
  if (last === undefined) return f.last_seq === null ? 'still present' : '';
  const count = Math.max(1, last - f.first_seq + 1);
  return `${plural(count, 'backup')}${f.last_seq === null ? ', still present' : ''}`;
}

export function ruleName(f: Finding): string {
  if (f.kind === 'sensitive') return sensitiveLabel[f.rule] ?? f.rule;
  if (f.engine === 'anomaly' && f.rule === 'encryption-pattern') return 'Encryption pattern';
  if (f.engine === 'anomaly' && f.rule === 'mass-deletion') return 'Many files disappeared';
  if (f.engine === 'anomaly' && f.rule === 'canary-file') return 'Canary file touched';
  if (f.engine === 'names' && f.rule === 'ransom-note-name') return 'Named like a ransom note';
  if (f.engine === 'integrity' && f.rule === 'incomplete-file') return 'File is not whole';
  return f.rule;
}

/** Our own names read as prose; rule names from outside are shown verbatim. */
export function RuleName({ finding: f }: { finding: Finding }) {
  const name = ruleName(f);
  return name === f.rule ? <span className="path">{visible(name)}</span> : <>{name}</>;
}

function DetailValue({ name, value }: { name: string; value: unknown }) {
  if (value === null || value === undefined || value === '') return <span className="muted">–</span>;
  if (typeof value === 'number') {
    return <span className="num">{name === 'churn' || name === 'baseline_churn' ? formatShare(value) : formatNumber(value)}</span>;
  }
  if (typeof value === 'boolean') return <>{value ? 'Yes' : 'No'}</>;
  if (Array.isArray(value)) {
    return (
      <ul className="detail-list">
        {value.slice(0, 200).map((v, i) => (
          <li key={i}>
            <DetailValue name={name} value={v} />
          </li>
        ))}
      </ul>
    );
  }
  if (typeof value === 'object') return <DetailList detail={value} />;
  if (name === 'reasons' || name === 'problem') return <span className="verbatim">{visible(String(value))}</span>;
  if (name === 'excerpt') return <code className="excerpt">{visible(String(value))}</code>;
  return <PathText>{String(value)}</PathText>;
}

/** Labels of known detail fields, in display order. */
const detailLabel: Record<string, string> = {
  ...sensitiveLabel,
  excerpt: 'Place, value masked',
  reasons: 'Reasons',
  files_before: 'Files before',
  files_now: 'Files now',
  encrypted: 'Look encrypted',
  churn: 'Files changed',
  baseline_churn: 'Usual change',
  churn_deviation: 'Deviation from usual',
  appended_ext: 'Appended extension',
  appended_count: 'Files with that extension',
  ransom_notes: 'Ransom notes',
  ransom_exts: 'Known ransomware extensions',
  samples: 'Example files',
  label: 'Label in the hash list',
  format: 'What it is',
  problem: 'What is wrong',
  hunt: 'Raised by hunt',
};

function DetailList({ detail }: { detail: object }) {
  const order = Object.keys(detailLabel);
  const rank = (key: string) => (order.includes(key) ? order.indexOf(key) : order.length);
  const entries = Object.entries(detail)
    .filter(([, v]) => v !== '' && v !== null && !(Array.isArray(v) && v.length === 0))
    .sort(([a], [b]) => rank(a) - rank(b));
  if (entries.length === 0) return null;
  return (
    <dl className="kv">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{Object.hasOwn(detailLabel, key) ? detailLabel[key] : humanize(key)}</dt>
          <dd>
            <DetailValue name={key} value={value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** Why a finding that was ruled out does not count. */
export function ruledOutReason(f: Finding): string {
  if (f.status_by.startsWith('known files: ')) return 'Its hash is on the list of known files';
  if (f.status_by === 'machine holds malware on purpose') return 'The machine is a honeypot or malware lab';
  if (f.status_by.startsWith('recheck: ')) return 'Read again: no rule of today matches the file any more';
  return f.status_by ? `Marked by ${f.status_by}` : 'Marked as a false positive';
}

/** What a second source says about a signature finding; null for other findings. */
export function secondCheck(f: Finding): { confirmed: boolean; text: string } | null {
  const e = f.evidence;
  if (!e) return null;
  const by: string[] = [];
  if (e.hash_list) by.push(f.engine === 'hashlist' ? 'its hash is on a hash list' : `its hash is on the hash list ${e.hash_list}`);
  if (e.both_engines) by.push('YARA and ClamAV both flag it');
  if (e.unusual) by.push('the same backup has unusual changes');
  return e.confirmed
    ? { confirmed: true, text: `Confirmed: ${by.join(', ')}` }
    : { confirmed: false, text: 'Only one source: one rule of one engine, and its hash is on no hash list' };
}

export type RecheckOutcome = 'matched' | 'ruled_out' | 'unread' | 'no_file';

/** Reads the files of findings from their backups again now. */
export async function checkAgain(ids: number[]): Promise<RecheckOutcome[]> {
  const res = await api.post<{ results: { id: number; outcome: RecheckOutcome }[] }>('/findings/recheck', { ids });
  return res.results.map((r) => r.outcome);
}

const outcomeText: Record<RecheckOutcome, string> = {
  matched: 'Read again: a rule of today still matches, so the finding stays',
  ruled_out: 'Read again: no rule of today matches any more. The finding is ruled out',
  unread: 'The file could not be read from its backup. Nothing changed',
  no_file: 'Nothing to read again: its rule is switched off',
};

function Triage({ finding: f, onChanged }: { finding: Finding; onChanged: () => Promise<void> }) {
  const { toast } = useFeedback();
  const [sameRule, setSameRule] = useState(false);
  // On a phone the two options would cover a third of the screen.
  const [wide] = useState(() => window.matchMedia('(min-width: 761px)').matches);
  const [sameFile, setSameFile] = useState(false);
  const knowable = f.kind === 'malware' && !!f.sha256;
  const known = f.status === 'false_positive' && f.status_by.startsWith('known files: ');
  const held = f.status === 'false_positive' && f.status_by === 'machine holds malware on purpose';
  const [busy, setBusy] = useState<FindingStatus | null>(null);
  const deletion = f.rule === 'mass-deletion';
  const [checking, setChecking] = useState(false);
  const readable = (f.engine === 'yara' || f.engine === 'clamav') && !!f.sha256 && !known && !held;

  const again = async () => {
    setChecking(true);
    try {
      const [outcome] = await checkAgain([f.id]);
      await onChanged();
      toast(outcomeText[outcome ?? 'unread'], outcome === 'unread' ? 'error' : 'success');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setChecking(false);
  };

  const set = async (status: FindingStatus, message: string) => {
    setBusy(status);
    try {
      const fp = status === 'false_positive';
      await api.post(`/findings/${f.id}/status`, { status, same_rule: fp && sameRule && !sameFile, same_file: fp && sameFile });
      await onChanged();
      toast(message);
    } catch (err) {
      toast(errorText(err), 'error');
    }
    setBusy(null);
  };

  return (
    <div className="triage">
      {f.status !== 'false_positive' && (!deletion || knowable) && (
        <details className="more" open={wide}>
          <summary>Apply to more than this finding</summary>
          {!deletion && (
            <Checkbox
              label="Apply “false positive” to all findings of this rule on this machine"
              checked={sameRule && !sameFile}
              disabled={sameFile}
              onChange={setSameRule}
            />
          )}
          {knowable && (
            <Checkbox label="This file is harmless everywhere: put its SHA-256 on the list of known files" checked={sameFile} onChange={setSameFile} />
          )}
        </details>
      )}
      {known && (
        <p className="help">
          Its hash is on the list of <Link to="/rules">known files</Link>. Take it off there to open this finding again.
        </p>
      )}
      {held && (
        <p className="help">
          <Link to={`/workloads/${f.workload_id}`}>This machine</Link> is marked as a honeypot or malware lab. Take the mark away there to
          open its findings again.
        </p>
      )}
      <div className="button-row">
        {readable && (
          <Button busy={checking} onClick={again}>
            Check again
          </Button>
        )}
        {f.status !== 'open' && !known && !held && (
          <Button busy={busy === 'open'} onClick={() => set('open', 'Finding reopened')}>
            Reopen
          </Button>
        )}
        {f.status === 'open' && (
          <Button busy={busy === 'acknowledged'} onClick={() => set('acknowledged', 'Finding marked as seen')}>
            Mark as seen
          </Button>
        )}
        {f.status !== 'false_positive' && (
          <Button
            busy={busy === 'false_positive'}
            onClick={() =>
              set(
                'false_positive',
                sameFile
                  ? 'File put on the list of known files'
                  : sameRule
                    ? 'All findings of this rule marked as false positive'
                    : 'Finding marked as false positive',
              )
            }
          >
            {deletion ? 'This was intended' : 'Mark false positive'}
          </Button>
        )}
      </div>
      <p className="help">
        {deletion
          ? 'If it was intended, the backups can turn clean again.'
          : 'A false positive no longer counts, so its backups can turn clean again.'}{' '}
        Marking it as seen only takes it off the open list; the backup stays as it is.
      </p>
    </div>
  );
}

export function FindingDrawer({
  id,
  headSeq,
  onClose,
  onChanged,
}: {
  id: number;
  headSeq?: (workloadId: number) => number | undefined;
  onClose: () => void;
  onChanged: () => void;
}) {
  const finding = useApi<Finding>(`/findings/${id}`);
  const isAdmin = useIsAdmin();
  const f = finding.data;

  const changed = async () => {
    await finding.reload();
    onChanged();
  };

  return (
    <Dialog
      variant="drawer"
      title={f ? <RuleName finding={f} /> : 'Finding'}
      onClose={onClose}
      footer={f && isAdmin && <Triage finding={f} onChanged={changed} />}
    >
      <Async state={finding}>
        {(x) => (
          <div className="stack">
            <div className="tag-row">
              <SeverityBadge severity={x.severity} />
              <span className="tag">{kindLabel[x.kind] ?? x.kind}</span>
              <StatusTag status={x.status} />
            </div>
            <dl className="kv">
              {x.path && (
                <div>
                  <dt>Path</dt>
                  <dd>
                    <PathText>{x.path}</PathText>
                  </dd>
                </div>
              )}
              {x.sha256 && (
                <div>
                  <dt>SHA-256</dt>
                  <dd className="with-action">
                    <PathText>{x.sha256}</PathText>
                    <CopyButton text={x.sha256} label="Copy hash" />
                  </dd>
                </div>
              )}
              <div>
                <dt>Machine</dt>
                <dd>
                  <Link to={`/workloads/${x.workload_id}`} className="name">
                    {visible(x.workload_name)}
                  </Link>
                </dd>
              </div>
              <div>
                <dt>{x.kind === 'anomaly' ? 'Backup' : 'First seen in'}</dt>
                <dd>
                  <Link to={`/snapshots/${x.snapshot_id}`}>
                    <DateTime value={x.snapshot_time} />
                  </Link>
                </dd>
              </div>
              {x.first_seq !== null && (
                <div>
                  <dt>Present in</dt>
                  <dd>{presence(x, headSeq?.(x.workload_id))}</dd>
                </div>
              )}
              <div>
                <dt>Detected by</dt>
                <dd>
                  <PathText>{`${x.engine} / ${x.rule}`}</PathText>
                </dd>
              </div>
              <div>
                <dt>Recorded</dt>
                <dd>
                  <DateTime value={x.created_at} />
                </dd>
              </div>
              {x.status === 'false_positive' ? (
                <div>
                  <dt>Ruled out</dt>
                  <dd>
                    {visible(ruledOutReason(x))}
                    {x.status_at && (
                      <>
                        , <RelativeTime value={x.status_at} />
                      </>
                    )}
                  </dd>
                </div>
              ) : (
                x.status_by &&
                x.status_at && (
                  <div>
                    <dt>Status set by</dt>
                    <dd>
                      <span className="name">{visible(x.status_by)}</span>, <RelativeTime value={x.status_at} />
                    </dd>
                  </div>
                )
              )}
              {secondCheck(x) && (
                <div>
                  <dt>Second check</dt>
                  <dd>{visible(secondCheck(x)!.text)}</dd>
                </div>
              )}
              {x.evidence && (x.engine === 'yara' || x.engine === 'clamav') && (
                <div>
                  <dt>Read again</dt>
                  <dd>
                    {x.evidence.read_again ? (
                      <>
                        <RelativeTime value={x.evidence.read_again} />, from the backup, and checked with the rules of that day
                      </>
                    ) : (
                      'Not yet. The file is read from its backup again whenever the rules change.'
                    )}
                  </dd>
                </div>
              )}
            </dl>
            {typeof x.detail === 'object' && x.detail !== null && Object.keys(x.detail).length > 0 && (
              <section>
                <h3>{x.kind === 'sensitive' ? 'Matches in this file' : 'Details'}</h3>
                <DetailList detail={x.detail} />
              </section>
            )}
            {!isAdmin && <Notice>Changing the status of a finding needs the administrator role.</Notice>}
          </div>
        )}
      </Async>
    </Dialog>
  );
}
