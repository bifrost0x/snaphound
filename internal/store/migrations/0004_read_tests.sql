-- The last time a sample of a workload's newest backup was read again.
CREATE TABLE read_tests (
    workload_id INTEGER PRIMARY KEY REFERENCES workloads (id) ON DELETE CASCADE,
    ran_at      INTEGER NOT NULL,
    result      TEXT    NOT NULL DEFAULT '{}',
    error       TEXT    NOT NULL DEFAULT ''
);
