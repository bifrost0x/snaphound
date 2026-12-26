-- A machine that somebody outside reported as compromised: every backup
-- taken from that time on is not clean.
ALTER TABLE workloads ADD COLUMN reported_since INTEGER;
ALTER TABLE workloads ADD COLUMN reported_note TEXT NOT NULL DEFAULT '';
ALTER TABLE workloads ADD COLUMN reported_by TEXT NOT NULL DEFAULT '';
