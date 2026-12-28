-- asked marks a waiting backup that somebody wants scanned now, whatever the
-- schedule says. auto_scan is off for a machine whose backups wait until
-- somebody asks.
ALTER TABLE snapshots ADD COLUMN asked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE workloads ADD COLUMN auto_scan INTEGER NOT NULL DEFAULT 1;

-- Backups that somebody wants read again. engines is a set of the flags 256
-- (YARA) and 512 (ClamAV), 0 to only read the files. batch is when the request
-- was made: content checked since then is not checked twice for it.
CREATE TABLE checks (
    id           INTEGER PRIMARY KEY,
    snapshot_id  INTEGER NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    engines      INTEGER NOT NULL,
    state        TEXT    NOT NULL DEFAULT 'queued'
                 CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    result       TEXT    NOT NULL DEFAULT '{}',
    error        TEXT    NOT NULL DEFAULT '',
    requested_by TEXT    NOT NULL DEFAULT '',
    batch        INTEGER NOT NULL,
    started_at   INTEGER,
    finished_at  INTEGER
);
CREATE INDEX checks_snapshot ON checks (snapshot_id);
CREATE INDEX checks_open ON checks (id) WHERE state IN ('queued', 'running');
