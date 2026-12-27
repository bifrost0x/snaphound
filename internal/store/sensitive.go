package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// ReviseSensitive applies a changed rule for sensitive data to the findings
// that are stored. still returns the categories of a finding that are still
// reported. A finding without any is removed, one with fewer keeps the rest.
func (s *Store) ReviseSensitive(ctx context.Context, still func(path string, counts map[string]int, excerpt string) map[string]int) (removed int, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, path, rule, detail FROM findings WHERE kind = ?`, KindSensitive)
		if err != nil {
			return err
		}
		type change struct {
			id           int64
			rule, detail string
		}
		var drop []int64
		var changes []change
		for rows.Next() {
			var id int64
			var path, rule, raw string
			if err := rows.Scan(&id, &path, &rule, &raw); err != nil {
				rows.Close()
				return err
			}
			detail := map[string]any{}
			if err := json.Unmarshal([]byte(raw), &detail); err != nil {
				continue
			}
			counts := map[string]int{}
			for k, v := range detail {
				if n, ok := v.(float64); ok {
					counts[k] = int(n)
				}
			}
			excerpt, _ := detail["excerpt"].(string)
			left := still(path, maps.Clone(counts), excerpt)
			switch {
			case len(left) == 0:
				drop = append(drop, id)
			case len(left) < len(counts):
				for k := range counts {
					if _, ok := left[k]; !ok {
						delete(detail, k)
					}
				}
				if _, ok := left[rule]; !ok {
					// The excerpt showed the category that is gone.
					delete(detail, "excerpt")
					rule = ""
					for _, k := range slices.Sorted(maps.Keys(left)) {
						if rule == "" || left[k] > left[rule] {
							rule = k
						}
					}
				}
				b, err := json.Marshal(detail)
				if err != nil {
					rows.Close()
					return err
				}
				changes = append(changes, change{id, rule, string(b)})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE id = ?`, id); err != nil {
				return fmt.Errorf("remove finding %d: %w", id, err)
			}
		}
		for _, c := range changes {
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET rule = ?, detail = ? WHERE id = ?`, c.rule, c.detail, c.id); err != nil {
				return fmt.Errorf("revise finding %d: %w", c.id, err)
			}
		}
		removed = len(drop)
		return nil
	})
	return removed, err
}

// EachVersionIn calls fn for every file that the backup with that sequence
// number of a workload holds.
func (s *Store) EachVersionIn(ctx context.Context, workloadID, seq int64, fn func(id int64, path string, size int64, sha string) error) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, path, size, sha256 FROM file_versions
		 WHERE workload_id = ? AND first_seq <= ? AND (last_seq IS NULL OR last_seq >= ?) AND sha256 <> ''`, workloadID, seq, seq)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, size int64
		var path, sha string
		if err := rows.Scan(&id, &path, &size, &sha); err != nil {
			return err
		}
		if err := fn(id, path, size, sha); err != nil {
			return err
		}
	}
	return rows.Err()
}
