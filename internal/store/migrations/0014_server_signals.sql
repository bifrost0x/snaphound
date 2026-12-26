-- Who owns a backup on the backup server and which key it was encrypted
-- with: the fingerprint of the key, 'none' for a backup that is not
-- encrypted, '' where the source does not tell.
ALTER TABLE snapshots ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE snapshots ADD COLUMN crypt TEXT NOT NULL DEFAULT '';

-- Tasks of the backup server that failed in the last days.
CREATE TABLE source_tasks (
    source_id INTEGER NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    id        TEXT    NOT NULL,
    kind      TEXT    NOT NULL,
    target    TEXT    NOT NULL,
    status    TEXT    NOT NULL,
    at        INTEGER NOT NULL,
    PRIMARY KEY (source_id, id)
) WITHOUT ROWID;
