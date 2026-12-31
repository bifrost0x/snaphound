export type Role = 'admin' | 'viewer';
export type Verdict = 'clean' | 'suspicious' | 'infected' | 'unknown';
export type SnapshotState = 'pending' | 'scanning' | 'scanned' | 'failed' | 'skipped';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingKind = 'malware' | 'ioc' | 'anomaly' | 'indicator' | 'sensitive';
export type FindingStatus = 'open' | 'acknowledged' | 'false_positive';
export type HuntState = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';

export interface User {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  /** The sign-in asks for a code from an authenticator app. */
  second_factor: boolean;
}

export interface Session {
  user: User;
  csrf: string;
  version: string;
  /** An administrator requires a second factor of everybody. */
  require_second_factor: boolean;
  /** This user has to set one up before anything else. */
  must_set_second_factor: boolean;
}

export interface SetupState {
  needed: boolean;
  version: string;
  /** Only while the setup is pending. */
  in_container?: boolean;
  /** The short ID of the container, where the host name still is that. */
  container?: string;
}

/** A machine somebody said should have a backup. */
export interface Expected {
  name: string;
  /** False while no connected backup holds a machine of this name. */
  covered: boolean;
}

/** A file of a machine that must stay as it is. */
export interface Canary {
  path: string;
  /** False while the newest scanned backup does not hold the file. */
  present: boolean;
}

/** A machine that a person or another program called compromised. */
export interface Reported {
  since: string;
  note: string;
  by: string;
}

/** How many files of a backup each engine has seen, and how many it could check and has not. */
export interface Coverage {
  files: number;
  yara: number;
  yara_open: number;
  clamav: number;
  clamav_open: number;
}

export interface Workload {
  id: number;
  source_id: number;
  key: string;
  name: string;
  kind: 'files' | 'image';
  head_seq: number;
  /** The machine keeps malware on purpose; its signature findings are ruled out. */
  holds_malware: boolean;
  /** False if its backups are only read when somebody asks. */
  auto: boolean;
  source_name: string;
  source_kind: string;
  snapshots: number;
  /** Waiting or being scanned. */
  pending: number;
  /** The ones of pending that are read now. */
  scanning: number;
  failed: number;
  verdict: Verdict;
  /** The newest snapshot, if it has no verdict because its scan failed or was skipped. */
  unscanned: { id: number; taken_at: string; state: SnapshotState; error: string } | null;
  latest_id: number | null;
  latest_at: string | null;
  last_clean_id: number | null;
  last_clean_at: string | null;
  /** When the repository will probably delete it. Set only while the newest backup is bad. */
  last_clean_until: string | null;
  /** The verdict is about files that disappeared, not about encryption. */
  deletion: boolean;
  /** The verdict rests on a report from outside alone. */
  told: boolean;
  /** The verdict is about canary files alone. */
  canary: boolean;
  open_findings: number;
  recent: Verdict[];
  /** Whether missing backups are reported. */
  watch: boolean;
  newest_at: string | null;
  /** Usual time between backups in seconds, 0 while unknown. */
  every_sec: number;
  due_at: string | null;
  overdue: boolean;
  /** False while the source is off or cannot be read. */
  judged: boolean;
  drill: Drill | null;
  read_test: ReadTest | null;
  /** The other half of a virtual machine: its disks for the one with its files, and the other way round. */
  twin_id: number | null;
  /** The newest backup. Null for disk images and on the page of a single machine. */
  coverage: Coverage | null;
  /** How the size of the newest backup compares, once enough backups tell what is usual. */
  size: { snapshot_id: number; newest: number; usual: number; unusual: '' | 'larger' | 'smaller' } | null;
  /** Set while somebody outside calls the machine compromised. */
  reported: Reported | null;
}

/** The last time random files of the newest backup were read again. */
export interface ReadTest {
  ran_at: string;
  error: string;
  result: { snapshot?: number; files?: number; bytes?: number; bad?: number; bad_paths?: string[] | null };
}

export interface DownloadSize {
  files: number;
  bytes: number;
  flagged: number;
}

/** The snapshots of one day; the worst one stands for the day. */
export interface Night {
  id: number;
  taken_at: string;
  count: number;
  state: SnapshotState;
  verdict: Verdict;
  churn: number | null;
  files: number | null;
  gone: boolean;
  /** Files disappeared; nothing was encrypted. */
  deletion: boolean;
  /** The verdict rests on a report from outside alone. */
  told: boolean;
  /** The verdict is about canary files alone. */
  canary: boolean;
}

export interface DrillCase {
  name: 'in_place' | 'renamed' | 'smallest';
  files: number;
  detected: boolean;
  reasons: string[] | null;
}

/** The last simulated attack. */
export interface Drill {
  ran_at: string;
  error: string;
  result: { files?: number; cases?: DrillCase[] | null; smallest?: number };
}

export interface Record90 {
  days: number;
  checked: number;
  files: number;
  read: number;
  alarms: number;
  false_alarms: number;
}

export interface Incident {
  first_id: number;
  first_at: string;
  first_verdict: Verdict;
  clean_id: number | null;
  affected: number;
  newer: number;
  newer_paths: string[];
  /** Files of the last clean snapshot that are gone from the newest one. */
  missing: number;
  missing_paths: string[];
}

export interface WorkloadDetail extends Workload {
  incident: Incident | null;
  record: Record90;
  /** The last days with a snapshot, oldest first. */
  nights: Night[];
}

/** Scan statistics. Unscanned snapshots carry an empty object. */
export interface Stats {
  files?: number;
  prev_files?: number;
  added?: number;
  modified?: number;
  renamed?: number;
  removed?: number;
  bytes_changed?: number;
  encrypted?: number;
  analysed?: number;
  not_analysed?: number;
  /** Changed files that were too large for YARA or ClamAV. */
  unchecked?: number;
  unread?: number;
  high_entropy?: number;
  churn?: number;
  baseline_churn?: number;
  churn_deviation?: number;
  baseline_size?: number;
  appended_ext?: string;
  appended_count?: number;
  ransom_notes?: number;
  ransom_exts?: number;
  reasons?: string[] | null;
  duration_ms?: number;
  first?: boolean;
}

export interface Snapshot {
  id: number;
  workload_id: number;
  native_id: string;
  /** What the source calls the snapshot. */
  name: string;
  label: string;
  taken_at: string;
  size: number;
  seq: number | null;
  state: SnapshotState;
  verdict: Verdict;
  score: number;
  stats: Stats;
  attempts: number;
  error: string;
  gone: boolean;
  discovered_at: string;
  scanned_at: string | null;
  /** The backup server's own check: passed, failed, never run, or no such check. */
  verify: 'ok' | 'failed' | 'none' | '';
  /** Who the backup belongs to on the backup server, '' where that is not told. */
  owner: string;
  /** The fingerprint of the key the backup was encrypted with, 'none' or ''. */
  crypt: string;
  /** Missing for disk images and before the scan. */
  coverage?: Coverage;
}

export interface SnapshotDetail {
  snapshot: Snapshot;
  workload: Workload;
  previous_id?: number;
  next_id?: number;
  /** The last checks on request, newest first. */
  checks: CheckJob[];
  progress: CheckProgress;
}

export interface OverviewSummary {
  sources: number;
  source_errors: number;
  workloads: number;
  verdicts: Partial<Record<Verdict, number>>;
  snapshots: number;
  scanned: number;
  pending: number;
  scanning: number;
  /** The pending ones that wait for the schedule or for somebody to ask. */
  held: number;
  failed: number;
  open_findings: Partial<Record<Severity, number>>;
  files_indexed: number;
  last_scan_at: string | null;
  sensitive_files: number;
}

export interface Activity {
  snapshot_id: number;
  workload_id: number;
  workload_name: string;
  taken_at: string;
  scanned_at: string | null;
  state: SnapshotState;
  verdict: Verdict;
  score: number;
  stats: Stats;
  error: string;
}

export interface EngineStatus {
  yara_available: boolean;
  yara_version: string;
  yara_rules: number;
  clamav_address: string;
  clamav_available: boolean;
  clamav_version: string;
  /** Set when a configured engine cannot be used; scans wait until it can. */
  problem: string;
}

/** The regular signal to a monitor outside. */
export interface Heartbeat {
  on: boolean;
  host: string;
  last_at: string | null;
  error: string;
  trouble: string;
}

/** What the setup knows beyond what the instance shows by itself. */
export interface Guide {
  /** Steps somebody marked as not needed. */
  skipped: string[];
  /** Channels whose message somebody has seen arrive. */
  arrived: number[];
  practice: { at: string; workload: string; path: string; ok: boolean } | null;
  /** How many machines are on the list of those that should have a backup. */
  expected: number;
  /** Those of them that no connected backup holds. */
  missing: string[];
  /** The address that messages point to; a fixed one comes from the environment. */
  link: string;
  link_fixed: boolean;
}

export interface PracticeFile {
  workload_id: number;
  workload_name: string;
  snapshot_id: number;
  taken_at: string;
  path: string;
  size: number;
}

export interface Overview {
  heartbeat: Heartbeat;
  summary: OverviewSummary;
  activity: Activity[];
  workloads: Workload[];
  engines: EngineStatus;
  record: Record90;
  alerts: { channels: number; partial: number; proven: number; arrived: number; failing: number; reports: number };
  guide: Guide;
  /** Per workload ID, oldest first. */
  nights: Record<string, Night[]>;
  /** The kinds of work that go on now or ended a moment ago. */
  working: string[];
  control: Control;
}

/** The hours in which backups are read by themselves. */
export interface ScanWindow {
  /** Days it opens on, 0 for Sunday. */
  days: number[];
  from: string;
  to: string;
  zone: string;
}

/** When backups are read by themselves. */
export interface Control {
  window: ScanWindow | null;
  paused: boolean;
  /** Null for a pause that somebody has to end. */
  paused_until: string | null;
  open: boolean;
  next: string | null;
  /** How many machines somebody wants read at the same time, 0 for automatic. */
  parallel: number;
  /** How many that means now. */
  machines: number;
}

export interface CheckMatch {
  path: string;
  engine: string;
  rule: string;
  weak?: boolean;
  /** On the list of known files, or on a machine that keeps malware on purpose. */
  expected?: boolean;
}

/** What a check on request found. Empty until it has ended. */
export interface CheckResult {
  indexed: boolean;
  files: number;
  done: number;
  known: number;
  bytes: number;
  too_large: number;
  missed: number;
  unreadable: number;
  changed: number;
  bad: string[];
  recovered: number;
  unread: number;
  found: number;
  /** Matches that are neither weak nor expected. */
  serious: number;
  matches: CheckMatch[];
  duration_ms: number;
}

/** A backup that somebody wants read again. */
export interface CheckJob {
  id: number;
  snapshot_id: number;
  workload_id: number;
  workload_name: string;
  yara: boolean;
  clamav: boolean;
  taken_at: string;
  state: HuntState;
  result: Partial<CheckResult>;
  error: string;
  requested_by: string;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export type CheckProgress = Record<string, { done: number; total: number }>;

/** A backup that waits for its scan or is being scanned. */
export interface Waiting {
  snapshot_id: number;
  workload_id: number;
  workload_name: string;
  taken_at: string;
  state: SnapshotState;
  error: string;
  asked: boolean;
  auto: boolean;
  retry_at: string | null;
  source_problem: string;
}

export interface Scans {
  control: Control;
  queue: Waiting[];
  queue_total: number;
  running: { snapshot_id: number; started_at: string }[];
  checks: CheckJob[];
  checks_open: number;
  progress: CheckProgress;
  recent: Activity[];
  engines: EngineStatus;
  working: string[];
}

export interface SystemInfo {
  version: string;
  engines: EngineStatus;
  tools: Record<string, boolean>;
  uptime_sec: number;
}

export interface FileVersion {
  id: number;
  workload_id: number;
  workload_name?: string;
  path: string;
  size: number;
  mtime: string | null;
  sha256: string;
  entropy: number;
  high_frac: number;
  type: string;
  flags: number;
  first_seq: number;
  last_seq: number | null;
  first_seen?: string;
  last_seen?: string;
  change?: 'added' | 'modified' | 'removed';
}

export const FLAG_ANALYSED = 1;
export const FLAG_ENCRYPTED = 2;
export const FLAG_SKIPPED = 4;

export interface Page<T> {
  items: T[];
  total: number;
}

export interface Finding {
  id: number;
  workload_id: number;
  workload_name: string;
  snapshot_id: number;
  snapshot_time: string;
  kind: FindingKind;
  severity: Severity;
  engine: string;
  rule: string;
  path: string;
  sha256: string;
  detail: unknown;
  status: FindingStatus;
  status_by: string;
  status_at: string | null;
  created_at: string;
  first_seq: number | null;
  last_seq: number | null;
  /** Set for findings of YARA, ClamAV and hash lists. */
  evidence: Evidence | null;
}

/** What else speaks for a signature finding. */
export interface Evidence {
  confirmed: boolean;
  /** An enabled hash list that holds the content. */
  hash_list: string;
  both_engines: boolean;
  /** The same backup has a finding about unusual changes. */
  unusual: boolean;
  /** Scanners at VirusTotal that flag the content, when it was asked. */
  flagged: number;
  /** When the file was last read again and a rule still matched. */
  read_again: string | null;
}

export interface FieldSpec {
  key: string;
  label: string;
  type: 'text' | 'password' | 'textarea' | 'select' | 'bool';
  secret: boolean;
  required: boolean;
  help?: string;
  placeholder?: string;
  options?: string[];
  default?: string;
  /** Rarely needed; shown under "More options". */
  more?: boolean;
  /** Places the field belongs to; empty means all. */
  places?: string[];
}

export interface Place {
  id: string;
  label: string;
  prefix?: string;
  placeholder?: string;
}

export interface FoundSource {
  kind: string;
  path: string;
  name: string;
  snapshots?: number;
  values: Record<string, string>;
  connected: boolean;
  /** A source reads a datastore of this name, perhaps this one. */
  same_name?: boolean;
}

/** The folders of one directory, for choosing where a backup is. */
export interface Folders {
  path: string;
  /** Empty where the folders end that the server may read. */
  parent: string;
  found?: Omit<FoundSource, 'connected' | 'same_name'>;
  folders: { name: string; path: string; found?: Omit<FoundSource, 'connected' | 'same_name'> }[];
  cut: boolean;
  /** The folders shown here that are connected already. */
  connected: string[];
}

export interface Discovery {
  found: FoundSource[];
  /** The search stopped at a limit. */
  partial: boolean;
  roots: string[] | null;
}

export interface SourceKind {
  id: string;
  name: string;
  description: string;
  tools: string[] | null;
  fields: FieldSpec[];
  place_field?: string;
  places?: Place[];
  available: boolean;
  note?: string;
}

export interface Source {
  id: number;
  name: string;
  kind: string;
  config: Record<string, string>;
  secret_set: string[];
  interval_sec: number;
  backfill: number;
  enabled: boolean;
  created_at: string;
  last_sync_at: string | null;
  last_error: string;
  /** Whether the credentials could delete backups; empty while unknown. */
  can_delete: '' | 'yes' | 'no';
  /** How full the storage is; null where that cannot be told. */
  usage: { used: number; total: number; full_in_days: number | null; low: boolean } | null;
  /** Backups by the result of the backup server's own check; null where there is none. */
  checks: { ok?: number; failed?: number; none?: number } | null;
  /** Backups that wait for that check for more than two weeks. */
  stale: number;
  /** Tasks of the backup server that failed in the last days. */
  tasks: { kind: string; target: string; status: string; at: string }[];
}

export interface SourceInput {
  id?: number;
  name: string;
  kind: string;
  values: Record<string, string>;
  interval_sec: number;
  backfill: number;
  enabled: boolean;
}

export type TestResult = { ok: true } | { ok: false; error: string };
export type SyncResult = { ok: true; new: number; gone: number } | { ok: false; error: string };

export type RuleKind = 'yara' | 'hashes';

export interface KnownFile {
  sha256: string;
  label: string;
  added_by: string;
  added_at: string;
}

export interface RuleItem {
  id: number;
  kind: RuleKind;
  name: string;
  enabled: boolean;
  note: string;
  created_at: string;
  updated_at: string;
  entries: number;
  bytes: number;
  /** Set when the rules are downloaded and kept up to date. */
  feed: string;
  checked_at: string | null;
  feed_error: string;
  /** Where a hash list is loaded from; empty for one that was typed in. */
  feed_url: string;
  feed_key_set: boolean;
}

export interface Rule extends Omit<RuleItem, 'bytes'> {
  body: string;
}

export interface RuleInput {
  kind: RuleKind;
  name: string;
  body: string;
  enabled: boolean;
  note: string;
  feed_url?: string;
  /** A request header for the address; leave out to keep the stored one. */
  feed_key?: string;
}

export interface HuntSpec {
  hashes: string[] | null;
  paths: string[] | null;
  yara: string;
  workload_ids: number[] | null;
  raise_findings: boolean;
}

export interface Hunt {
  id: number;
  name: string;
  spec: HuntSpec;
  state: HuntState;
  progress: number;
  total: number;
  error: string;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  matches: number;
}

export interface HuntResult {
  workload_id: number;
  workload_name: string;
  path: string;
  sha256: string;
  size: number;
  indicator: string;
  first_seq: number;
  last_seq: number | null;
  first_seen: string;
  last_seen: string | null;
  snapshots: number;
}

export interface ChannelKind {
  id: string;
  name: string;
  /** What has to be done on the other side first. */
  setup: string[];
  fields: FieldSpec[];
}

export interface Channel {
  id: number;
  name: string;
  kind: string;
  config: Record<string, string>;
  secret_set: string[];
  min_severity: Severity;
  enabled: boolean;
  last_error: string;
  /** When the destination last accepted a message. */
  last_ok_at: string | null;
  /** Somebody has seen a message arrive. */
  arrived: boolean;
  report: ReportInterval;
  created_at: string;
}

export type ReportInterval = '' | 'weekly' | 'monthly';

export interface TelegramChat {
  id: string;
  name: string;
  type: string;
}

export interface ChannelInput {
  name: string;
  kind: string;
  values: Record<string, string>;
  min_severity: Severity;
  enabled: boolean;
  report: ReportInterval;
}

export interface APIToken {
  id: number;
  name: string;
  role: Role;
  created_by: string;
  created_at: string;
  last_used_at: string | null;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
  ip: string;
}
