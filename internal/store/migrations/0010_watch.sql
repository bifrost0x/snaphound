-- What the backup server's own check said about a snapshot: '', 'ok',
-- 'failed', or 'none' if it was never checked.
ALTER TABLE snapshots ADD COLUMN verify TEXT NOT NULL DEFAULT '';

-- Space of the storage a source lives on, 0 while unknown.
ALTER TABLE sources ADD COLUMN used_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN total_bytes INTEGER NOT NULL DEFAULT 0;

-- One reading a day, to tell when the storage will be full.
CREATE TABLE source_usage (
    source_id INTEGER NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    day       INTEGER NOT NULL,
    used      INTEGER NOT NULL,
    total     INTEGER NOT NULL,
    PRIMARY KEY (source_id, day)
) WITHOUT ROWID;

-- Alerts that go out once per occasion, by what they were about.
CREATE TABLE announcements (
    key TEXT    PRIMARY KEY,
    at  INTEGER NOT NULL
) WITHOUT ROWID;
