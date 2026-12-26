package store

import (
	"context"
	"database/sql"
	"time"
)

const verifyFailed = "failed"

// FailedCheck is a snapshot that the backup server's own check found damaged.
type FailedCheck struct {
	SnapshotID   int64
	WorkloadID   int64
	WorkloadName string
	SourceID     int64
	SourceName   string
	TakenAt      time.Time
}

// FailedChecks lists the damaged snapshots nobody was told about yet.
func (s *Store) FailedChecks(ctx context.Context) ([]FailedCheck, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT sn.id, w.id, w.name, so.id, so.name, sn.taken_at FROM snapshots sn
		 JOIN workloads w ON w.id = sn.workload_id JOIN sources so ON so.id = w.source_id
		 WHERE sn.verify = 'failed' AND sn.gone = 0
		   AND NOT EXISTS (SELECT 1 FROM announcements a WHERE a.key = 'verify:' || sn.id)
		 ORDER BY so.id, sn.taken_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FailedCheck
	for rows.Next() {
		var f FailedCheck
		var at int64
		if err := rows.Scan(&f.SnapshotID, &f.WorkloadID, &f.WorkloadName, &f.SourceID, &f.SourceName, &at); err != nil {
			return nil, err
		}
		f.TakenAt = unix(at)
		out = append(out, f)
	}
	return out, rows.Err()
}

// QueueOnce stores an alert and remembers what it was about, so that the
// same occasion is not announced twice.
func (s *Store) QueueOnce(ctx context.Context, channels []int64, event string, keys ...string) error {
	n := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range channels {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications (channel_id, event, next_at, created_at) VALUES (?, ?, ?, ?)`, id, event, n, n); err != nil {
				return err
			}
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO announcements (key, at) VALUES (?, ?)`, key, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// Announced tells whether an occasion was announced, and Forget makes it
// news again.
func (s *Store) Announced(ctx context.Context, key string) (bool, error) {
	var yes bool
	err := s.r.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM announcements WHERE key = ?)`, key).Scan(&yes)
	return yes, err
}

func (s *Store) Forget(ctx context.Context, key string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM announcements WHERE key = ?`, key)
	return err
}

// SetSourceUsage records how full the storage of a source is. One reading a
// day is kept, the last of the day.
func (s *Store) SetSourceUsage(ctx context.Context, id, used, total int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE sources SET used_bytes = ?, total_bytes = ? WHERE id = ?`, used, total, id); err != nil {
			return err
		}
		if total <= 0 {
			return nil
		}
		day := now() / 86400
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO source_usage (source_id, day, used, total) VALUES (?, ?, ?, ?)
			 ON CONFLICT (source_id, day) DO UPDATE SET used = excluded.used, total = excluded.total`, id, day, used, total); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM source_usage WHERE source_id = ? AND day < ?`, id, day-90)
		return err
	})
}

// Usage is how full the storage of a source is.
type Usage struct {
	Used  int64 `json:"used"`
	Total int64 `json:"total"`
	// FullInDays is when it runs full at the pace of the last two weeks, nil
	// if it does not grow or too little is known.
	FullInDays *int `json:"full_in_days"`
	// Low tells that it is nearly full or will be within two weeks.
	Low bool `json:"low"`
}

// usageWindow is how far back the pace is measured, usageMin the shortest
// span that says anything.
const (
	usageWindow = 14
	usageMin    = 3
	usageSoon   = 14
)

// forecast derives the outlook from daily readings, oldest first.
func forecast(days, used []int64, total int64) Usage {
	last := len(used) - 1
	u := Usage{Used: used[last], Total: total}
	if span := days[last] - days[0]; span >= usageMin {
		if grown := used[last] - used[0]; grown > 0 {
			left := int((total - used[last]) * span / grown)
			if left < 0 {
				left = 0
			}
			if left <= 3650 {
				u.FullInDays = &left
			}
		}
	}
	u.Low = total-u.Used < total/10 || (u.FullInDays != nil && *u.FullInDays <= usageSoon)
	return u
}

// SourceUsage returns the outlook of every source whose storage is known.
func (s *Store) SourceUsage(ctx context.Context) (map[int64]Usage, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT u.source_id, u.day, u.used, u.total FROM source_usage u
		 WHERE u.day >= (SELECT max(day) FROM source_usage m WHERE m.source_id = u.source_id) - ?
		 ORDER BY u.source_id, u.day`, usageWindow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type series struct {
		days, used []int64
		total      int64
	}
	all := map[int64]*series{}
	for rows.Next() {
		var id, day, used, total int64
		if err := rows.Scan(&id, &day, &used, &total); err != nil {
			return nil, err
		}
		if all[id] == nil {
			all[id] = &series{}
		}
		all[id].days, all[id].used, all[id].total = append(all[id].days, day), append(all[id].used, used), total
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[int64]Usage, len(all))
	for id, sr := range all {
		out[id] = forecast(sr.days, sr.used, sr.total)
	}
	return out, nil
}

// CheckCounts tells, per source, how many of its present snapshots the
// backup server checked with which result. Sources without such a check are
// left out.
func (s *Store) CheckCounts(ctx context.Context) (map[int64]map[string]int, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT w.source_id, sn.verify, count(DISTINCT sn.native_id) FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 WHERE sn.verify <> '' AND sn.gone = 0 GROUP BY w.source_id, sn.verify`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string]int{}
	for rows.Next() {
		var id int64
		var state string
		var n int
		if err := rows.Scan(&id, &state, &n); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id][state] = n
	}
	return out, rows.Err()
}
