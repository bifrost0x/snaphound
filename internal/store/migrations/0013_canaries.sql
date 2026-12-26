-- Files of a machine that nobody has a reason to change. A backup in which
-- one of them changed or is missing is suspicious.
CREATE TABLE canaries (
    workload_id INTEGER NOT NULL REFERENCES workloads (id) ON DELETE CASCADE,
    path        TEXT    NOT NULL,
    PRIMARY KEY (workload_id, path)
) WITHOUT ROWID;
