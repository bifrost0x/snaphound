package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// ReadTests returns the last read test per workload.
func (s *Store) ReadTests(ctx context.Context) (map[int64]Drill, error) {
	return s.tests(ctx, `SELECT workload_id, ran_at, result, error FROM read_tests`)
}

// DueReadTest returns a workload whose last read test is older than maxAge,
// or than retry if it could not be finished. It waits while the workload has
// scans to do or its source does not answer.
func (s *Store) DueReadTest(ctx context.Context, maxAge, retry time.Duration, auto bool, asked []int64) (Workload, bool, error) {
	ids, err := json.Marshal(asked)
	if err != nil {
		return Workload{}, false, err
	}
	var id int64
	err = s.r.QueryRowContext(ctx,
		`SELECT w.id FROM workloads w JOIN snapshots h ON h.workload_id = w.id AND h.seq = w.head_seq AND h.gone = 0
		 JOIN sources so ON so.id = w.source_id AND so.enabled = 1 AND so.last_error = ''
		 LEFT JOIN read_tests t ON t.workload_id = w.id
		 WHERE (w.id IN (SELECT value FROM json_each(?)) OR ? AND w.auto_scan = 1
		   AND (t.ran_at IS NULL OR t.ran_at <= CASE WHEN t.error = '' THEN ? ELSE ? END)
		   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0
		                   AND sn.state IN ('pending', 'scanning') AND sn.retry_at <= ?))
		 ORDER BY t.ran_at IS NOT NULL, t.ran_at, w.id LIMIT 1`,
		string(ids), auto, now()-int64(maxAge.Seconds()), now()-int64(retry.Seconds()), now()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Workload{}, false, nil
	}
	if err != nil {
		return Workload{}, false, err
	}
	w, err := s.Workload(ctx, id)
	return w, err == nil, err
}

// SaveReadTest stores the outcome of a read test.
func (s *Store) SaveReadTest(ctx context.Context, workloadID int64, result any, errText string) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx,
		`INSERT INTO read_tests (workload_id, ran_at, result, error) SELECT id, ?, ?, ? FROM workloads WHERE id = ?
		 ON CONFLICT (workload_id) DO UPDATE SET ran_at = excluded.ran_at, result = excluded.result, error = excluded.error`,
		now(), string(raw), errText, workloadID)
	return err
}

// ForgetReadTest makes a new read test due.
func (s *Store) ForgetReadTest(ctx context.Context, workloadID int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM read_tests WHERE workload_id = ?`, workloadID)
	return err
}

// SampleFiles returns random files of the newest scanned snapshot that were
// read to the end when it was scanned.
func (s *Store) SampleFiles(ctx context.Context, workloadID, maxSize int64, limit int) ([]StoredFile, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, sha256, 0 FROM file_versions v WHERE `+liveMatch+`
		   AND v.flags & 5 = 1 AND v.sha256 <> '' AND v.size > 0 AND v.size <= ? ORDER BY random() LIMIT ?`,
		workloadID, maxSize, limit)
	if err != nil {
		return nil, err
	}
	return storedFiles(rows)
}

// PracticeFile returns a random file of the newest scanned snapshot that a
// person can open and judge, or nil.
func (s *Store) PracticeFile(ctx context.Context, workloadID, maxSize int64) (*StoredFile, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, sha256, 0 FROM file_versions v WHERE `+liveMatch+`
		   AND v.flags & 163 = 1 AND v.sha256 <> '' AND v.size BETWEEN 200 AND ?
		   AND (path LIKE '%.pdf' OR path LIKE '%.jpg' OR path LIKE '%.jpeg' OR path LIKE '%.png' OR path LIKE '%.docx'
		     OR path LIKE '%.xlsx' OR path LIKE '%.odt' OR path LIKE '%.ods' OR path LIKE '%.txt' OR path LIKE '%.md')
		   AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.file_version_id = v.id AND f.status <> 'false_positive')
		 ORDER BY path LIKE '%/usr/%' OR path LIKE '%/node_modules/%' OR path LIKE '%/.%', random() LIMIT 20`,
		workloadID, maxSize)
	if err != nil {
		return nil, err
	}
	files, err := storedFiles(rows)
	for _, f := range files {
		// A link cannot name a file whose name is no valid text.
		if err == nil && utf8.ValidString(f.Path) && !strings.ContainsRune(f.Path, utf8.RuneError) {
			return &f, nil
		}
	}
	return nil, err
}

// StoredFile is a file of a scanned snapshot, as far as a restore needs it.
type StoredFile struct {
	Path   string
	Size   int64
	SHA256 string // empty if the scan did not read the file
	// Flagged files are malware or were encrypted by an attack.
	Flagged bool
}

// SnapshotFiles returns the files of a scanned snapshot at or below path.
func (s *Store) SnapshotFiles(ctx context.Context, sn Snapshot, path string) ([]StoredFile, error) {
	if sn.Seq == nil {
		return nil, ErrNotFound
	}
	q := `SELECT v.path, v.size, CASE WHEN v.flags & 1 <> 0 THEN v.sha256 ELSE '' END,
	        (? IN ('suspicious', 'infected') AND v.incident <> 0 AND v.flags & 130 <> 0) OR EXISTS (
	          SELECT 1 FROM findings f WHERE f.file_version_id = v.id AND f.status <> 'false_positive' AND f.kind IN ('malware', 'ioc'))
	      FROM file_versions v
	      WHERE v.workload_id = ? AND v.first_seq <= ? AND (v.last_seq IS NULL OR v.last_seq >= ?)`
	args := []any{sn.Verdict, sn.WorkloadID, *sn.Seq, *sn.Seq}
	if path = strings.TrimRight(path, "/"); path != "" {
		// '0' is the character after '/'.
		q += ` AND (v.path = ? OR (v.path >= ? AND v.path < ?))`
		args = append(args, path, path+"/", path+"0")
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY v.path`, args...)
	if err != nil {
		return nil, err
	}
	return storedFiles(rows)
}

func storedFiles(rows *sql.Rows) ([]StoredFile, error) {
	defer rows.Close()
	var out []StoredFile
	for rows.Next() {
		var f StoredFile
		if err := rows.Scan(&f.Path, &f.Size, &f.SHA256, &f.Flagged); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// IncompleteBefore tells whether one of the n snapshots scanned before seq
// was incomplete as well.
func (s *Store) IncompleteBefore(ctx context.Context, workloadID, seq int64, n int) (found bool, err error) {
	err = s.r.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM snapshots WHERE workload_id = ? AND seq < ? AND seq >= ? AND verdict = 'unknown')`,
		workloadID, seq, seq-int64(n)).Scan(&found)
	return found, err
}

// UnreadFiles returns some of the files in a snapshot that could not be read,
// and their number.
func (s *Store) UnreadFiles(ctx context.Context, sn Snapshot, limit int) (paths []string, total int, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT v.path, count(*) OVER () FROM file_versions v WHERE v.workload_id = ? AND `+unreadVersion+`
		   AND v.first_seq <= ? AND (v.last_seq IS NULL OR v.last_seq >= ?) ORDER BY v.path LIMIT ?`,
		sn.WorkloadID, *sn.Seq, *sn.Seq, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p, &total); err != nil {
			return nil, 0, err
		}
		paths = append(paths, p)
	}
	return paths, total, rows.Err()
}
