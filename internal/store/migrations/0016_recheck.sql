-- holds_malware marks a machine that keeps malware on purpose, such as a
-- honeypot or a collection of samples: its signature findings are ruled out.
-- recheck_set is the rule set a signature finding was last read again under,
-- recheck_at when that reading last had a result.
ALTER TABLE workloads ADD COLUMN holds_malware INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN recheck_set TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN recheck_at INTEGER NOT NULL DEFAULT 0;
