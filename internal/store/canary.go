package store

import (
	"context"
	"database/sql"
	"errors"
)

// Canary is a file of a machine that must stay as it is.
type Canary struct {
	Path string `json:"path"`
	// Present is false while the newest scanned backup does not hold the file.
	Present bool `json:"present"`
}

// MaxCanaries bounds the list of one machine.
const MaxCanaries = 50

// Canaries returns the canary files of a workload.
func (s *Store) Canaries(ctx context.Context, workloadID int64) (out []Canary, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT c.path, EXISTS (SELECT 1 FROM file_versions v WHERE `+liveMatch+` AND v.path = c.path)
		 FROM canaries c WHERE c.workload_id = ? ORDER BY c.path`, workloadID, workloadID)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	out = []Canary{}
	for rows.Next() {
		var c Canary
		if err := rows.Scan(&c.Path, &c.Present); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetCanaries replaces the canary files of a workload.
func (s *Store) SetCanaries(ctx context.Context, workloadID int64, paths []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM workloads WHERE id = ?`, workloadID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM canaries WHERE workload_id = ?`, workloadID); err != nil {
			return err
		}
		for _, p := range paths {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO canaries (workload_id, path) VALUES (?, ?)`, workloadID, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// CanaryChanges compares the staged backup with the one before it and
// returns the canary files whose content is another now and those that are
// gone. A file that was never in a backup is neither, and a file that is put
// back as it was when it was first read is no change.
func (s *Store) CanaryChanges(ctx context.Context, snapshotID, workloadID int64) (changed, gone []string, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT c.path, m.path IS NULL FROM canaries c
		 LEFT JOIN stage_manifest m ON m.snapshot_id = ?1 AND m.path = c.path
		 WHERE c.workload_id = ?2 AND EXISTS (SELECT 1 FROM file_versions v
		         WHERE v.workload_id = ?2 AND v.last_seq IS NULL AND v.path = c.path)
		   AND (m.path IS NULL OR m.change = 'M' AND m.sha256 <> '' AND m.sha256 <> coalesce(
		         (SELECT v.sha256 FROM file_versions v WHERE v.id = (
		            SELECT max(p.id) FROM file_versions p WHERE p.workload_id = ?2 AND p.flags & 1 <> 0 AND p.path = c.path)), m.sha256)
		     AND m.sha256 <> coalesce(
		         (SELECT v.sha256 FROM file_versions v WHERE v.id = (
		            SELECT min(p.id) FROM file_versions p WHERE p.workload_id = ?2 AND p.flags & 1 <> 0 AND p.path = c.path)), ''))
		 ORDER BY c.path`, snapshotID, workloadID)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var path string
		var missing bool
		if err := rows.Scan(&path, &missing); err != nil {
			return nil, nil, err
		}
		if missing {
			gone = append(gone, path)
		} else {
			changed = append(changed, path)
		}
	}
	return changed, gone, rows.Err()
}
