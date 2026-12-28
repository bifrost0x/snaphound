package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Coverage tells how much of a backup the signature engines have seen. Files
// that are too large for them or could not be read are in neither count.
type Coverage struct {
	Files int64 `json:"files"`
	// Yara and Clam count the files each engine checked, YaraOpen and
	// ClamOpen the ones it could check and has not.
	Yara     int64 `json:"yara"`
	YaraOpen int64 `json:"yara_open"`
	Clam     int64 `json:"clamav"`
	ClamOpen int64 `json:"clamav_open"`
}

func (c *Coverage) add(flags int, n int64) {
	c.Files += n
	checkable := flags&FlagAnalysed != 0 && flags&FlagUnchecked == 0
	switch {
	case flags&FlagYara != 0:
		c.Yara += n
	case checkable:
		c.YaraOpen += n
	}
	switch {
	case flags&FlagClam != 0:
		c.Clam += n
	case checkable:
		c.ClamOpen += n
	}
}

// NewestCoverage returns the coverage of the newest backup of each machine
// whose files are read, by workload.
func (s *Store) NewestCoverage(ctx context.Context) (map[int64]Coverage, error) {
	out := map[int64]Coverage{}
	rows, err := s.r.QueryContext(ctx,
		`SELECT workload_id, flags, count(*) FROM file_versions WHERE last_seq IS NULL AND workload_id IN (
		   SELECT id FROM workloads WHERE kind = 'files') GROUP BY workload_id, flags`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, n int64
		var flags int
		if err := rows.Scan(&id, &flags, &n); err != nil {
			return nil, err
		}
		c := out[id]
		c.add(flags, n)
		out[id] = c
	}
	return out, rows.Err()
}

// coverageFor is how long the coverage of all machines is reused. Counting it
// takes most of a second with millions of files, and Home asks all the time.
const coverageFor = 30 * time.Second

type newestCoverage struct {
	mu sync.Mutex
	at time.Time
	by map[int64]Coverage
}

func (s *Store) recentCoverage(ctx context.Context) (map[int64]Coverage, error) {
	c := &s.coverage
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil || time.Since(c.at) > coverageFor {
		by, err := s.NewestCoverage(ctx)
		if err != nil {
			return nil, err
		}
		c.by, c.at = by, time.Now()
	}
	return c.by, nil
}

// SnapshotCoverage returns the coverage of every scanned backup of a workload,
// by sequence number.
func (s *Store) SnapshotCoverage(ctx context.Context, workloadID int64) (map[int64]Coverage, error) {
	var head int64
	if err := s.r.QueryRowContext(ctx, `SELECT head_seq FROM workloads WHERE id = ?`, workloadID).Scan(&head); err != nil {
		return nil, mapErr(err)
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT first_seq, coalesce(last_seq, ?), flags, count(*) FROM file_versions WHERE workload_id = ?
		 GROUP BY 1, 2, 3`, head, workloadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// change[i] is by how much backup i differs from the one before it.
	change := make([]Coverage, head+2)
	for rows.Next() {
		var first, last, n int64
		var flags int
		if err := rows.Scan(&first, &last, &flags, &n); err != nil {
			return nil, err
		}
		if first > last || last > head {
			continue // a scan was committed since the head was read
		}
		change[first].add(flags, n)
		change[last+1].add(flags, -n)
	}
	out := make(map[int64]Coverage, head)
	var c Coverage
	for seq := int64(1); seq <= head; seq++ {
		d := change[seq]
		c = Coverage{c.Files + d.Files, c.Yara + d.Yara, c.YaraOpen + d.YaraOpen, c.Clam + d.Clam, c.ClamOpen + d.ClamOpen}
		out[seq] = c
	}
	return out, rows.Err()
}

// EachRead calls fn for the files in the backup with that sequence number whose
// content a scan has read.
func (s *Store) EachRead(ctx context.Context, workloadID, seq int64, fn func(path string, size int64, sha string)) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, sha256 FROM file_versions
		 WHERE workload_id = ? AND first_seq <= ? AND (last_seq IS NULL OR last_seq >= ?) AND sha256 <> '' AND flags & 1 = 1`,
		workloadID, seq, seq)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var path, sha string
		var size int64
		if err := rows.Scan(&path, &size, &sha); err != nil {
			return err
		}
		fn(path, size, sha)
	}
	return rows.Err()
}

// EachUnchecked calls fn for the files in the backup with that sequence number
// that an engine out of engines, a set of FlagYara and FlagClam, could check
// and has not.
func (s *Store) EachUnchecked(ctx context.Context, workloadID, seq int64, engines int, maxSize int64, fn func(path string, size int64, sha string)) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, sha256 FROM file_versions
		 WHERE workload_id = ? AND first_seq <= ? AND (last_seq IS NULL OR last_seq >= ?)
		   AND sha256 <> '' AND flags & 17 = 1 AND flags & ? <> ? AND size <= ?`,
		workloadID, seq, seq, engines, engines, maxSize)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var path, sha string
		var size int64
		if err := rows.Scan(&path, &size, &sha); err != nil {
			return err
		}
		fn(path, size, sha)
	}
	return rows.Err()
}

// MarkChecked records that the engines have seen the content of the digests,
// wherever it is stored. ClamAV did not take the ones in refused.
func (s *Store) MarkChecked(ctx context.Context, engines int, shas, refused []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		mark := func(flags int, list []string) error {
			for _, sha := range list {
				if _, err := tx.ExecContext(ctx,
					`UPDATE file_versions SET flags = flags | ? WHERE sha256 = ? AND sha256 <> '' AND flags & 1 <> 0`, flags, sha); err != nil {
					return fmt.Errorf("mark checked files: %w", err)
				}
			}
			return nil
		}
		if err := mark(engines, shas); err != nil {
			return err
		}
		return mark(engines&^FlagClam|FlagUnchecked, refused)
	})
}

// VersionHit is a stored file whose content matched a signature.
type VersionHit struct {
	ID      int64
	Matches string // JSON list of engine matches
}

// VersionHits returns the stored files with one of the digests whose content
// matched under the rule set.
func (s *Store) VersionHits(ctx context.Context, ruleset string, shas []string) ([]VersionHit, error) {
	if len(shas) == 0 {
		return nil, nil
	}
	args := []any{ruleset}
	for _, h := range shas {
		args = append(args, h)
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT v.id, cv.matches FROM content_verdicts cv JOIN file_versions v ON v.sha256 = cv.sha256
		 WHERE cv.ruleset = ? AND cv.matches <> '[]' AND cv.sha256 <> '' AND cv.sha256 IN (?`+strings.Repeat(", ?", len(shas)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionHit
	for rows.Next() {
		var h VersionHit
		if err := rows.Scan(&h.ID, &h.Matches); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// VerdictMatches returns what the engines found in content under the rule set,
// by digest.
func (s *Store) VerdictMatches(ctx context.Context, ruleset string, shas []string) (map[string]string, error) {
	out := map[string]string{}
	if len(shas) == 0 {
		return out, nil
	}
	args := []any{ruleset}
	for _, h := range shas {
		args = append(args, h)
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT sha256, matches FROM content_verdicts
		 WHERE ruleset = ? AND matches <> '[]' AND sha256 IN (?`+strings.Repeat(", ?", len(shas)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sha, matches string
		if err := rows.Scan(&sha, &matches); err != nil {
			return nil, err
		}
		out[sha] = matches
	}
	return out, rows.Err()
}

// MarkCheckedBefore fills in, for files scanned by an earlier version, which
// engines have seen them. Verdicts do not name the engines behind them: YARA
// was one if a rule that is on now existed at the time, ClamAV is only certain
// for the rule set in use.
func (s *Store) MarkCheckedBefore(ctx context.Context, ruleset string, clam bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE file_versions SET flags = flags | ? WHERE sha256 <> '' AND flags & 1 <> 0 AND EXISTS (
			   SELECT 1 FROM content_verdicts cv WHERE cv.sha256 = file_versions.sha256 AND cv.complete = 1
			     AND cv.scanned_at >= (SELECT min(created_at) FROM rules WHERE kind = 'yara' AND enabled = 1))`, FlagYara); err != nil {
			return err
		}
		if !clam {
			return nil
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE file_versions SET flags = flags | ? WHERE sha256 <> '' AND flags & 1 <> 0 AND EXISTS (
			   SELECT 1 FROM content_verdicts cv WHERE cv.sha256 = file_versions.sha256 AND cv.complete = 1 AND cv.ruleset = ?)`,
			FlagClam, ruleset)
		return err
	})
}
