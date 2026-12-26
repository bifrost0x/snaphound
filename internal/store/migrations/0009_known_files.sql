-- Hashes of files the administrator knows to be harmless. A signature
-- finding on such content is kept, as a false positive.
CREATE TABLE known_files (
    sha256   TEXT    PRIMARY KEY,
    label    TEXT    NOT NULL DEFAULT '',
    added_by TEXT    NOT NULL DEFAULT '',
    added_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX findings_sha ON findings (sha256) WHERE sha256 <> '';
