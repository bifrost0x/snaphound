import type { FindingKind, FindingStatus, HuntState, Severity, SnapshotState, Verdict } from '../api/types';

// A scanned snapshot has no verdict only when parts of it could not be read.
export const verdictLabel: Record<Verdict, string> = {
  clean: 'Clean',
  suspicious: 'Suspicious',
  infected: 'Infected',
  unknown: 'Incomplete',
};

export const stateLabel: Record<SnapshotState, string> = {
  pending: 'Pending',
  scanning: 'Scanning',
  scanned: 'Scanned',
  failed: 'Failed',
  skipped: 'Skipped',
};

export const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const severityLabel: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

export const kindLabel: Record<FindingKind, string> = {
  malware: 'Malware signature',
  ioc: 'Hash indicator',
  anomaly: 'Encryption anomaly',
  indicator: 'Indicator',
  sensitive: 'Sensitive data',
};

export const statusLabel: Record<FindingStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  false_positive: 'False positive',
};

export const huntStateLabel: Record<HuntState, string> = {
  queued: 'Queued',
  running: 'Running',
  done: 'Done',
  failed: 'Failed',
  cancelled: 'Cancelled',
};

export const sensitiveLabel: Record<string, string> = {
  private_key: 'Private key',
  aws_access_key: 'AWS access key',
  github_token: 'GitHub token',
  slack_token: 'Slack token',
  iban: 'IBAN',
  payment_card: 'Payment card number',
};
