import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorText } from "../api/client";
import type { Finding, FindingStatus } from "../api/types";
import { formatNumber, formatShare, humanize, plural } from "../lib/format";
import { kindLabel, sensitiveLabel } from "../lib/labels";
import { useIsAdmin } from "../lib/session";
import { useApi } from "../lib/useApi";
import { Dialog, useFeedback } from "./Dialog";
import {
  Async,
  Button,
  Checkbox,
  CopyButton,
  DateTime,
  Notice,
  RelativeTime,
  SeverityBadge,
  StatusTag,
} from "./ui";
import { PathText, visible } from "./text";

/** The snapshots that contain the affected file version. */
export function presence(f: Finding, headSeq: number | undefined): string {
  if (f.first_seq === null) return "";
  const last = f.last_seq ?? headSeq;
  if (last === undefined) return f.last_seq === null ? "still present" : "";
  const count = Math.max(1, last - f.first_seq + 1);
  return `${plural(count, "snapshot")}${f.last_seq === null ? ", still present" : ""}`;
}

export function ruleName(f: Finding): string {
  if (f.kind === "sensitive") return sensitiveLabel[f.rule] ?? f.rule;
  if (f.engine === "anomaly" && f.rule === "encryption-pattern")
    return "Encryption pattern";
  if (f.engine === "anomaly" && f.rule === "mass-deletion")
    return "Many files disappeared";
  if (f.engine === "names" && f.rule === "ransom-note-name")
    return "Named like a ransom note";
  return f.rule;
}

/** Our own names read as prose; rule names from outside are shown verbatim. */
export function RuleName({ finding: f }: { finding: Finding }) {
  const name = ruleName(f);
  return name === f.rule ? (
    <span className="path">{visible(name)}</span>
  ) : (
    <>{name}</>
  );
}

function DetailValue({ name, value }: { name: string; value: unknown }) {
  if (value === null || value === undefined || value === "")
    return <span className="muted">–</span>;
  if (typeof value === "number") {
    return (
      <span className="num">
        {name === "churn" || name === "baseline_churn"
          ? formatShare(value)
          : formatNumber(value)}
      </span>
    );
  }
  if (typeof value === "boolean") return <>{value ? "Yes" : "No"}</>;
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
  if (typeof value === "object") return <DetailList detail={value} />;
  if (name === "reasons")
    return <span className="verbatim">{visible(String(value))}</span>;
  if (name === "excerpt")
    return <code className="excerpt">{visible(String(value))}</code>;
  return <PathText>{String(value)}</PathText>;
}

/** Labels of known detail fields, in display order. */
const detailLabel: Record<string, string> = {
  ...sensitiveLabel,
  excerpt: "Place, value masked",
  reasons: "Reasons",
  files_before: "Files before",
  files_now: "Files now",
  encrypted: "Look encrypted",
  churn: "Files changed",
  baseline_churn: "Usual change",
  churn_deviation: "Deviation from usual",
  appended_ext: "Appended extension",
  appended_count: "Files with that extension",
  ransom_notes: "Ransom notes",
  ransom_exts: "Known ransomware extensions",
  samples: "Example files",
  label: "Label in the hash list",
  hunt: "Raised by hunt",
};

function DetailList({ detail }: { detail: object }) {
  const order = Object.keys(detailLabel);
  const rank = (key: string) =>
    order.includes(key) ? order.indexOf(key) : order.length;
  const entries = Object.entries(detail)
    .filter(
      ([, v]) =>
        v !== "" && v !== null && !(Array.isArray(v) && v.length === 0),
    )
    .sort(([a], [b]) => rank(a) - rank(b));
  if (entries.length === 0) return null;
  return (
    <dl className="kv">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>
            {Object.hasOwn(detailLabel, key) ? detailLabel[key] : humanize(key)}
          </dt>
          <dd>
            <DetailValue name={key} value={value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Triage({
  finding: f,
  onChanged,
}: {
  finding: Finding;
  onChanged: () => Promise<void>;
}) {
  const { toast } = useFeedback();
  const [sameRule, setSameRule] = useState(false);
  const [sameFile, setSameFile] = useState(false);
  const knowable = f.kind === "malware" && !!f.sha256;
  const known =
    f.status === "false_positive" && f.status_by.startsWith("known files: ");
  const [busy, setBusy] = useState<FindingStatus | null>(null);
  const deletion = f.rule === "mass-deletion";

  const set = async (status: FindingStatus, message: string) => {
    setBusy(status);
    try {
      const fp = status === "false_positive";
      await api.post(`/findings/${f.id}/status`, {
        status,
        same_rule: fp && sameRule && !sameFile,
        same_file: fp && sameFile,
      });
      await onChanged();
      toast(message);
    } catch (err) {
      toast(errorText(err), "error");
    }
    setBusy(null);
  };

  return (
    <div className="triage">
      {f.status !== "false_positive" && !deletion && (
        <Checkbox
          label="Apply “false positive” to all findings of this rule in this workload"
          checked={sameRule && !sameFile}
          disabled={sameFile}
          onChange={setSameRule}
        />
      )}
      {f.status !== "false_positive" && knowable && (
        <Checkbox
          label="This file is harmless everywhere: put its SHA-256 on the list of known files"
          checked={sameFile}
          onChange={setSameFile}
        />
      )}
      {known && (
        <p className="help">
          Its hash is on the list of <Link to="/rules">known files</Link>. Take
          it off there to open this finding again.
        </p>
      )}
      <div className="button-row">
        {f.status !== "open" && !known && (
          <Button
            busy={busy === "open"}
            onClick={() => set("open", "Finding reopened")}
          >
            Reopen
          </Button>
        )}
        {f.status === "open" && (
          <Button
            variant="primary"
            busy={busy === "acknowledged"}
            onClick={() => set("acknowledged", "Finding acknowledged")}
          >
            Acknowledge
          </Button>
        )}
        {f.status !== "false_positive" && (
          <Button
            busy={busy === "false_positive"}
            onClick={() =>
              set(
                "false_positive",
                sameFile
                  ? "File put on the list of known files"
                  : sameRule
                    ? "All findings of this rule marked as false positive"
                    : "Finding marked as false positive",
              )
            }
          >
            {deletion ? "This was intended" : "Mark false positive"}
          </Button>
        )}
      </div>
      <p className="help">
        {deletion
          ? "If it was intended, the snapshots can turn clean again."
          : "A false positive no longer counts, so its snapshots can turn clean again."}{" "}
        Acknowledging keeps the verdict.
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
      title={f ? <RuleName finding={f} /> : "Finding"}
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
                <dt>{x.kind === "anomaly" ? "Snapshot" : "First seen in"}</dt>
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
              {x.status_by && x.status_at && (
                <div>
                  <dt>Status set by</dt>
                  <dd>
                    <span className="name">{visible(x.status_by)}</span>,{" "}
                    <RelativeTime value={x.status_at} />
                  </dd>
                </div>
              )}
            </dl>
            {typeof x.detail === "object" &&
              x.detail !== null &&
              Object.keys(x.detail).length > 0 && (
                <section>
                  <h3>
                    {x.kind === "sensitive"
                      ? "Matches in this file"
                      : "Details"}
                  </h3>
                  <DetailList detail={x.detail} />
                </section>
              )}
            {!isAdmin && (
              <Notice>
                Changing the status of a finding needs the administrator role.
              </Notice>
            )}
          </div>
        )}
      </Async>
    </Dialog>
  );
}
