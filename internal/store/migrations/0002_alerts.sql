-- The kinds of channels are checked by the program from now on. SQLite cannot
-- drop a CHECK, so the table is rebuilt; its waiting notifications move along,
-- because dropping the old table deletes the rows that refer to it.
CREATE TABLE channels_new (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    kind         TEXT    NOT NULL,
    config       BLOB    NOT NULL,
    min_severity TEXT    NOT NULL DEFAULT 'high',
    enabled      INTEGER NOT NULL DEFAULT 1,
    last_error   TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    -- last_ok_at is when the destination last accepted a message.
    last_ok_at   INTEGER,
    -- report is how often the channel gets a summary, report_from the time
    -- the next one starts to cover.
    report       TEXT    NOT NULL DEFAULT '' CHECK (report IN ('', 'weekly', 'monthly')),
    report_from  INTEGER NOT NULL DEFAULT 0
);
INSERT INTO channels_new (id, name, kind, config, min_severity, enabled, last_error, created_at)
    SELECT id, name, kind, config, min_severity, enabled, last_error, created_at FROM channels;
-- Sealed settings refer to the ID, which must never be handed out twice.
DELETE FROM sqlite_sequence WHERE name = 'channels_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'channels_new', seq FROM sqlite_sequence WHERE name = 'channels';

CREATE TABLE notifications_old AS SELECT * FROM notifications;
DROP TABLE notifications;
DROP TABLE channels;
ALTER TABLE channels_new RENAME TO channels;
CREATE TABLE notifications (
    id         INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    event      TEXT    NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_at    INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
INSERT INTO notifications (id, channel_id, event, attempts, next_at, created_at)
    SELECT id, channel_id, event, attempts, next_at, created_at FROM notifications_old;
DROP TABLE notifications_old;
CREATE INDEX notifications_due ON notifications (next_at);

-- watch is off for workloads that are not backed up any more on purpose.
ALTER TABLE workloads ADD COLUMN watch INTEGER NOT NULL DEFAULT 1;
-- overdue_for is the time of the newest snapshot when an alert about missing
-- ones went out, so that one outage alerts once.
ALTER TABLE workloads ADD COLUMN overdue_for INTEGER NOT NULL DEFAULT 0;

-- The last simulated attack per workload.
CREATE TABLE drills (
    workload_id INTEGER PRIMARY KEY REFERENCES workloads (id) ON DELETE CASCADE,
    ran_at      INTEGER NOT NULL,
    result      TEXT    NOT NULL DEFAULT '{}',
    error       TEXT    NOT NULL DEFAULT ''
);
