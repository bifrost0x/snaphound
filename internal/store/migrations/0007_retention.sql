-- When a snapshot that is gone was last seen. This tells how long the
-- repository keeps its backups. 0 for those that went before this was recorded.
ALTER TABLE snapshots ADD COLUMN seen_until INTEGER NOT NULL DEFAULT 0;
-- expiry_for is the last clean snapshot whose approaching removal was
-- announced, so that it is announced once.
ALTER TABLE workloads ADD COLUMN expiry_for INTEGER NOT NULL DEFAULT 0;
