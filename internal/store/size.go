package store

import (
	"context"
	"errors"
	"slices"
)

// SizeTrend compares the size of the newest backup of a machine with the
// ones before it.
type SizeTrend struct {
	SnapshotID int64 `json:"snapshot_id"`
	Newest     int64 `json:"newest"`
	// Usual is the median of up to seven backups before it.
	Usual int64 `json:"usual"`
	// Unusual is "larger" or "smaller" if the newest is more than twice or
	// less than half the usual size, and empty otherwise.
	Unusual string `json:"unusual"`
}

const (
	sizeSamples = 7
	// With fewer backups before it, nobody knows what is usual.
	sizeMinSamples = 3
	// Below this a backup doubles for no reason worth a word.
	sizeMinChange = 64 << 20
)

func sizeTrend(sizes []int64) (t SizeTrend, ok bool) {
	if len(sizes) < sizeMinSamples+1 {
		return t, false
	}
	before := slices.Clone(sizes[1:])
	slices.Sort(before)
	t.Newest, t.Usual = sizes[0], before[len(before)/2]
	switch diff := t.Newest - t.Usual; {
	case diff >= sizeMinChange && t.Newest > 2*t.Usual:
		t.Unusual = "larger"
	case -diff >= sizeMinChange && t.Newest < t.Usual/2:
		t.Unusual = "smaller"
	}
	return t, true
}

// SizeTrends returns the trend for every workload with enough backups of a
// known size.
func (s *Store) SizeTrends(ctx context.Context) (out map[int64]SizeTrend, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT workload_id, id, size FROM (
		   SELECT workload_id, id, size, taken_at,
		          row_number() OVER (PARTITION BY workload_id ORDER BY taken_at DESC, id DESC) AS age
		   FROM snapshots WHERE size > 0 AND state IN ('scanned', 'skipped'))
		 WHERE age <= ? ORDER BY workload_id, age`, sizeSamples+1)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	out = map[int64]SizeTrend{}
	var (
		current, newest int64
		sizes           []int64
	)
	flush := func() {
		if t, ok := sizeTrend(sizes); ok {
			t.SnapshotID = newest
			out[current] = t
		}
	}
	for rows.Next() {
		var wl, id, size int64
		if err := rows.Scan(&wl, &id, &size); err != nil {
			return nil, err
		}
		if wl != current {
			flush()
			current, newest, sizes = wl, id, sizes[:0]
		}
		sizes = append(sizes, size)
	}
	flush()
	return out, rows.Err()
}
