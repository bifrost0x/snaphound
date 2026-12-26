package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Reported says that somebody outside, a person or another program, called a
// machine compromised. Backups taken from Since on are not clean, whatever
// the scan found.
type Reported struct {
	Since time.Time `json:"since"`
	Note  string    `json:"note"`
	By    string    `json:"by"`
}

// SetReported records the report for a workload, or withdraws it with nil,
// and judges the backups of the workload again.
func (s *Store) SetReported(ctx context.Context, id int64, r *Reported) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var since any
		note, by := "", ""
		if r != nil {
			since, note, by = r.Since.Unix(), r.Note, r.By
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE workloads SET reported_since = ?, reported_note = ?, reported_by = ? WHERE id = ?`, since, note, by, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return recomputeVerdicts(ctx, tx, id)
	})
}

// WorkloadsNamed returns the workloads with a name, in whatever source they
// are. Upper and lower case do not matter.
func (s *Store) WorkloadsNamed(ctx context.Context, name string) (ids []int64, err error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM workloads WHERE name = ? COLLATE NOCASE ORDER BY id`, name)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) reported(ctx context.Context) (out map[int64]*Reported, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, reported_since, reported_note, reported_by FROM workloads WHERE reported_since IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	out = map[int64]*Reported{}
	for rows.Next() {
		var (
			id    int64
			since int64
			r     Reported
		)
		if err := rows.Scan(&id, &since, &r.Note, &r.By); err != nil {
			return nil, err
		}
		r.Since = time.Unix(since, 0).UTC()
		out[id] = &r
	}
	return out, rows.Err()
}
