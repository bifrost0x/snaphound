package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrNotKnowable is returned for a finding whose content cannot go on the
// list of known files.
var ErrNotKnowable = errors.New("only a signature finding on content that is on no hash list can be marked as a known file")

// KnownFile is the hash of a file the administrator knows to be harmless.
type KnownFile struct {
	SHA256  string    `json:"sha256"`
	Label   string    `json:"label"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
}

// knownBy starts the status_by of a finding that the list of known files
// settled, followed by who put the hash there.
const knownBy = "known files: "

func (s *Store) KnownFiles(ctx context.Context) ([]KnownFile, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT sha256, label, added_by, added_at FROM known_files ORDER BY added_at, sha256`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnownFile{}
	for rows.Next() {
		var k KnownFile
		var at int64
		if err := rows.Scan(&k.SHA256, &k.Label, &k.AddedBy, &at); err != nil {
			return nil, err
		}
		k.AddedAt = unix(at)
		out = append(out, k)
	}
	return out, rows.Err()
}

// SetKnownFiles replaces the list. Hashes that stay keep who added them and
// when.
func (s *Store) SetKnownFiles(ctx context.Context, files []IOC, by string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		keep := make(map[string]bool, len(files))
		for _, f := range files {
			keep[f.SHA256] = true
		}
		rows, err := tx.QueryContext(ctx, `SELECT sha256 FROM known_files`)
		if err != nil {
			return err
		}
		var gone []string
		for rows.Next() {
			var sha string
			if err := rows.Scan(&sha); err != nil {
				rows.Close()
				return err
			}
			if !keep[sha] {
				gone = append(gone, sha)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, sha := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM known_files WHERE sha256 = ?`, sha); err != nil {
				return err
			}
		}
		n := now()
		for _, f := range files {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO known_files (sha256, label, added_by, added_at) VALUES (?, ?, ?, ?)
				 ON CONFLICT (sha256) DO UPDATE SET label = excluded.label`, f.SHA256, f.Label, by, n); err != nil {
				return err
			}
		}
		return applyKnownFiles(ctx, tx, 0)
	})
}

// AddKnownFile puts the content of a finding on the list, which settles every
// signature finding on the same content, in all workloads.
func (s *Store) AddKnownFile(ctx context.Context, findingID int64, by string) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		var kind, sha, rule, path string
		if err := tx.QueryRowContext(ctx, `SELECT kind, sha256, rule, path FROM findings WHERE id = ?`, findingID).
			Scan(&kind, &sha, &rule, &path); err != nil {
			return err
		}
		if kind != KindMalware || sha == "" {
			return ErrNotKnowable
		}
		var listed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (`+listedIOC+` WHERE i.sha256 = ?)`, sha).Scan(&listed); err != nil {
			return err
		}
		if listed {
			return ErrNotKnowable
		}
		label := rule + " " + path
		if len(label) > 200 {
			label = label[:200]
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO known_files (sha256, label, added_by, added_at) VALUES (?, ?, ?, ?)`, sha, label, by, now()); err != nil {
			return err
		}
		return applyKnownFiles(ctx, tx, 0)
	}))
}

// listedIOC selects the hashes of the enabled hash lists. Content on one of
// them is never settled by the list of known files.
const listedIOC = `SELECT 1 FROM ioc_hashes i JOIN rules r ON r.id = i.rule_id AND r.enabled = 1`

// applyKnownFiles brings signature findings in line with the list of known
// files: content on the list becomes a false positive, and what the list had
// settled is open again once the hash left it or reached a hash list. Only
// the hash decides, never the path. Verdicts of the workloads it changed are
// refreshed. workloadID 0 means all workloads.
func applyKnownFiles(ctx context.Context, tx *sql.Tx, workloadID int64) error {
	scope, args := "", []any{}
	if workloadID != 0 {
		scope, args = " AND workload_id = ?", []any{workloadID}
	}
	known := `sha256 IN (SELECT sha256 FROM known_files) AND NOT EXISTS (` + listedIOC + ` WHERE i.sha256 = findings.sha256)`
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT workload_id FROM findings WHERE kind = ? AND sha256 <> ''`+scope+` AND (
		   (status <> ? AND `+known+`) OR (status = ? AND status_by LIKE ? AND NOT (`+known+`)))`,
		append([]any{KindMalware}, append(args, StatusFalsePositive, StatusFalsePositive, knownBy+"%")...)...)
	if err != nil {
		return err
	}
	var touched []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		touched = append(touched, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(touched) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE findings SET status = ?, status_by = '', status_at = NULL
		 WHERE kind = ? AND sha256 <> ''`+scope+` AND status = ? AND status_by LIKE ? AND NOT (`+known+`)`,
		append([]any{StatusOpen, KindMalware}, append(args, StatusFalsePositive, knownBy+"%")...)...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE findings SET status = ?, status_at = ?,
		   status_by = ? || (SELECT added_by FROM known_files k WHERE k.sha256 = findings.sha256)
		 WHERE kind = ? AND sha256 <> ''`+scope+` AND status <> ? AND `+known,
		append([]any{StatusFalsePositive, now(), knownBy, KindMalware}, append(args, StatusFalsePositive)...)...); err != nil {
		return err
	}
	for _, id := range touched {
		if err := recomputeVerdicts(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}
