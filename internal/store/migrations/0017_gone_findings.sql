-- gone marks a finding that no backup still in its source holds: the backups
-- with its file were all removed there. Such a finding is not shown or
-- counted, and it is back when one of the backups is.
ALTER TABLE findings ADD COLUMN gone INTEGER NOT NULL DEFAULT 0;

UPDATE findings SET gone = 1 WHERE NOT CASE WHEN file_version_id IS NOT NULL THEN EXISTS (
    SELECT 1 FROM file_versions v JOIN snapshots s ON s.workload_id = v.workload_id
    WHERE v.id = findings.file_version_id AND s.gone = 0 AND s.seq >= v.first_seq
      AND (v.last_seq IS NULL OR s.seq <= v.last_seq))
  ELSE EXISTS (
    SELECT 1 FROM snapshots a WHERE a.id = findings.snapshot_id AND (a.gone = 0 OR coalesce((
      SELECT n.verdict FROM snapshots n WHERE n.workload_id = a.workload_id AND n.gone = 0 AND n.seq > a.seq
      ORDER BY n.seq LIMIT 1), 'clean') <> 'clean')) END;
