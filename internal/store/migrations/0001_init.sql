-- Tables with AUTOINCREMENT never hand out an ID twice: work in progress and
-- sealed credentials refer to these IDs and may outlive the row.
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'viewer')),
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
    token_hash BLOB    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf       TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL,
    token_hash   BLOB    NOT NULL UNIQUE,
    role         TEXT    NOT NULL CHECK (role IN ('admin', 'viewer')),
    -- A token never outlives or outranks the account that made it.
    created_by   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE sources (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    kind         TEXT    NOT NULL,
    config       TEXT    NOT NULL DEFAULT '{}',
    secret       BLOB,
    interval_sec INTEGER NOT NULL DEFAULT 3600,
    backfill     INTEGER NOT NULL DEFAULT 14,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER NOT NULL,
    last_sync_at INTEGER,
    last_error   TEXT    NOT NULL DEFAULT ''
);

-- A workload is one protected thing inside a source: a host and path set in
-- restic, a guest in Proxmox Backup Server, an archive series in Borg.
CREATE TABLE workloads (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    key       TEXT    NOT NULL,
    name      TEXT    NOT NULL,
    kind      TEXT    NOT NULL CHECK (kind IN ('files', 'image')),
    head_seq  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (source_id, key)
);

CREATE TABLE snapshots (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    workload_id   INTEGER NOT NULL REFERENCES workloads (id) ON DELETE CASCADE,
    native_id     TEXT    NOT NULL,
    label         TEXT    NOT NULL DEFAULT '',
    taken_at      INTEGER NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    -- seq orders scanned snapshots within a workload; NULL until scanned.
    seq           INTEGER,
    state         TEXT    NOT NULL DEFAULT 'pending'
                  CHECK (state IN ('pending', 'scanning', 'scanned', 'failed', 'skipped')),
    verdict       TEXT    NOT NULL DEFAULT 'unknown'
                  CHECK (verdict IN ('unknown', 'clean', 'suspicious', 'infected')),
    score         REAL    NOT NULL DEFAULT 0,
    stats         TEXT    NOT NULL DEFAULT '{}',
    attempts      INTEGER NOT NULL DEFAULT 0,
    retry_at      INTEGER NOT NULL DEFAULT 0,
    error         TEXT    NOT NULL DEFAULT '',
    gone          INTEGER NOT NULL DEFAULT 0,
    -- alert is set together with the event and cleared once the alert is
    -- queued, so that no crash in between can lose it.
    alert         TEXT    NOT NULL DEFAULT '' CHECK (alert IN ('', 'verdict', 'unscanned', 'date')),
    discovered_at INTEGER NOT NULL,
    scanned_at    INTEGER,
    UNIQUE (workload_id, native_id)
);

CREATE INDEX snapshots_workload_time ON snapshots (workload_id, taken_at);
CREATE INDEX snapshots_state ON snapshots (state, taken_at);
CREATE UNIQUE INDEX snapshots_seq ON snapshots (workload_id, seq) WHERE seq IS NOT NULL;

-- Interval index: one row per version of a file, valid from the snapshot
-- that introduced it (first_seq) through the last snapshot that still
-- contained it (last_seq, NULL while it is in the newest scanned snapshot).
-- Any snapshot's content is the set of rows whose interval covers its seq.
CREATE TABLE file_versions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    workload_id INTEGER NOT NULL REFERENCES workloads (id) ON DELETE CASCADE,
    path        TEXT    NOT NULL,
    size        INTEGER NOT NULL,
    mtime       INTEGER NOT NULL,
    content_id  TEXT    NOT NULL DEFAULT '',
    -- token changes when the file was touched even though size and mtime
    -- say otherwise; empty when the source has no such hint.
    token       TEXT    NOT NULL DEFAULT '',
    sha256      TEXT    NOT NULL DEFAULT '',
    entropy     REAL    NOT NULL DEFAULT 0,
    high_frac   REAL    NOT NULL DEFAULT 0,
    ftype       TEXT    NOT NULL DEFAULT '',
    -- flags are documented at the constants in scan.go.
    flags       INTEGER NOT NULL DEFAULT 0,
    first_seq   INTEGER NOT NULL,
    last_seq    INTEGER,
    -- incident is the seq of the snapshot in which this content was flagged,
    -- also for copies and rewrites of it in later snapshots; 0 for the rest.
    incident    INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX file_versions_live ON file_versions (workload_id, path) WHERE last_seq IS NULL;
CREATE INDEX file_versions_first ON file_versions (workload_id, first_seq);
CREATE INDEX file_versions_last ON file_versions (workload_id, last_seq) WHERE last_seq IS NOT NULL;
CREATE INDEX file_versions_sha ON file_versions (sha256) WHERE sha256 <> '';
CREATE INDEX file_versions_path ON file_versions (path);
CREATE INDEX file_versions_content ON file_versions (workload_id, content_id) WHERE content_id <> '';
CREATE INDEX file_versions_incident ON file_versions (workload_id, incident) WHERE incident > 0;
CREATE INDEX snapshots_alert ON snapshots (alert) WHERE alert <> '';
CREATE INDEX file_versions_unread ON file_versions (workload_id, first_seq) WHERE flags & 5 = 0;

CREATE TABLE findings (
    id              INTEGER PRIMARY KEY,
    workload_id     INTEGER NOT NULL REFERENCES workloads (id) ON DELETE CASCADE,
    snapshot_id     INTEGER NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    file_version_id INTEGER REFERENCES file_versions (id) ON DELETE CASCADE,
    kind            TEXT    NOT NULL CHECK (kind IN ('malware', 'ioc', 'anomaly', 'indicator', 'sensitive')),
    severity        TEXT    NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    engine          TEXT    NOT NULL,
    rule            TEXT    NOT NULL DEFAULT '',
    path            TEXT    NOT NULL DEFAULT '',
    sha256          TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '{}',
    status          TEXT    NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'acknowledged', 'false_positive')),
    status_by       TEXT    NOT NULL DEFAULT '',
    status_at       INTEGER,
    created_at      INTEGER NOT NULL
);

CREATE INDEX findings_snapshot ON findings (snapshot_id);
CREATE INDEX findings_workload ON findings (workload_id, created_at);
CREATE INDEX findings_version ON findings (file_version_id) WHERE file_version_id IS NOT NULL;
CREATE INDEX findings_open ON findings (status, severity, created_at);

-- Engine results per unique content and rule set, so identical content is
-- inspected once no matter how many snapshots or workloads carry it.
CREATE TABLE content_verdicts (
    sha256     TEXT    NOT NULL,
    ruleset    TEXT    NOT NULL,
    matches    TEXT    NOT NULL DEFAULT '[]',
    -- complete is 0 when an engine matched but another one failed.
    complete   INTEGER NOT NULL DEFAULT 1,
    scanned_at INTEGER NOT NULL,
    PRIMARY KEY (sha256, ruleset)
) WITHOUT ROWID;

CREATE TABLE rules (
    id         INTEGER PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('yara', 'hashes')),
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    body       TEXT    NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    note       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Expanded hash lists for indexed lookup.
CREATE TABLE ioc_hashes (
    sha256  TEXT    NOT NULL,
    rule_id INTEGER NOT NULL REFERENCES rules (id) ON DELETE CASCADE,
    label   TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (sha256, rule_id)
) WITHOUT ROWID;

CREATE TABLE hunts (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL,
    spec        TEXT    NOT NULL,
    state       TEXT    NOT NULL DEFAULT 'queued'
                CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    progress    INTEGER NOT NULL DEFAULT 0,
    total       INTEGER NOT NULL DEFAULT 0,
    error       TEXT    NOT NULL DEFAULT '',
    created_by  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER
);

CREATE TABLE hunt_matches (
    id              INTEGER PRIMARY KEY,
    hunt_id         INTEGER NOT NULL REFERENCES hunts (id) ON DELETE CASCADE,
    workload_id     INTEGER NOT NULL REFERENCES workloads (id) ON DELETE CASCADE,
    file_version_id INTEGER NOT NULL REFERENCES file_versions (id) ON DELETE CASCADE,
    indicator       TEXT    NOT NULL,
    UNIQUE (hunt_id, file_version_id, indicator)
);

CREATE INDEX hunt_matches_hunt ON hunt_matches (hunt_id, workload_id);

CREATE TABLE channels (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    kind         TEXT    NOT NULL CHECK (kind IN ('webhook', 'ntfy', 'smtp')),
    config       BLOB    NOT NULL,
    min_severity TEXT    NOT NULL DEFAULT 'high',
    enabled      INTEGER NOT NULL DEFAULT 1,
    last_error   TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL
);

-- Alerts wait here until the channel accepted them.
CREATE TABLE notifications (
    id         INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    event      TEXT    NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_at    INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX notifications_due ON notifications (next_at);

CREATE TABLE audit (
    id     INTEGER PRIMARY KEY,
    at     INTEGER NOT NULL,
    actor  TEXT    NOT NULL,
    action TEXT    NOT NULL,
    target TEXT    NOT NULL DEFAULT '',
    detail TEXT    NOT NULL DEFAULT '',
    ip     TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX audit_at ON audit (at);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

-- Scratch space for a scan in progress. Rows are staged here and applied to
-- file_versions in one transaction, so an interrupted scan leaves no trace.
CREATE TABLE stage_manifest (
    snapshot_id INTEGER NOT NULL,
    path        TEXT    NOT NULL,
    size        INTEGER NOT NULL,
    mtime       INTEGER NOT NULL,
    content_id  TEXT    NOT NULL DEFAULT '',
    ref         TEXT    NOT NULL DEFAULT '',
    token       TEXT    NOT NULL DEFAULT '',
    -- recheck marks an apparently unchanged file whose token differs.
    recheck     INTEGER NOT NULL DEFAULT 0,
    -- base is the path with its last extension removed, used to pair a new
    -- file with a removed one it was renamed from (report.docx.locked).
    base        TEXT    NOT NULL DEFAULT '',
    -- change: '' unchanged, 'A' added, 'M' modified, 'R' renamed from base,
    -- 'U' same as before, but read for the first time
    change      TEXT    NOT NULL DEFAULT '',
    sha256      TEXT    NOT NULL DEFAULT '',
    entropy     REAL    NOT NULL DEFAULT 0,
    high_frac   REAL    NOT NULL DEFAULT 0,
    ftype       TEXT    NOT NULL DEFAULT '',
    flags       INTEGER NOT NULL DEFAULT 0,
    incident    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_id, path)
) WITHOUT ROWID;

CREATE INDEX stage_manifest_change ON stage_manifest (snapshot_id, change);
