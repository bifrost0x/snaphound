package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// lifetimeWindow is how far back removals tell something about the retention
// in use now.
const lifetimeWindow = 60 * day

// lifetimes returns how old the snapshots of each workload were when they were
// last seen, for those removed lately.
func (s *Store) lifetimes(ctx context.Context) (own, source map[int64][]int64, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT w.id, w.source_id, sn.seen_until - sn.taken_at FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 WHERE sn.gone = 1 AND sn.seen_until > sn.taken_at AND sn.seen_until >= ?`, now()-lifetimeWindow)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	own, source = map[int64][]int64{}, map[int64][]int64{}
	for rows.Next() {
		var w, src, age int64
		if err := rows.Scan(&w, &src, &age); err != nil {
			return nil, nil, err
		}
		own[w], source[src] = append(own[w], age), append(source[src], age)
	}
	return own, source, rows.Err()
}

// expiry estimates when a snapshot will be removed: at the lowest age, beyond
// its present one, at which another was. A snapshot that has outlived all of
// them is kept for a reason nobody told Snaphound, so there is no answer.
func expiry(taken, at int64, lifetimes []int64) (int64, bool) {
	var next int64
	for _, l := range lifetimes {
		if l > at-taken && (next == 0 || l < next) {
			next = l
		}
	}
	return taken + next, next > 0
}

// addExpiry sets LastCleanUntil where the newest snapshot is bad, because only
// there the last clean one matters.
func (s *Store) addExpiry(ctx context.Context, list []WorkloadSummary) error {
	bad := func(w WorkloadSummary) bool {
		return w.LastCleanAt != nil && (w.Verdict == VerdictSuspicious || w.Verdict == VerdictInfected)
	}
	if !slices.ContainsFunc(list, bad) {
		return nil
	}
	own, source, err := s.lifetimes(ctx)
	if err != nil {
		return err
	}
	for i, w := range list {
		if !bad(w) {
			continue
		}
		seen := own[w.ID]
		if len(seen) == 0 {
			seen = source[w.SourceID]
		}
		if at, ok := expiry(w.LastCleanAt.Unix(), now(), seen); ok {
			until := unix(at)
			list[i].LastCleanUntil = &until
		}
	}
	return nil
}

// ExpiryAnnounced returns the last clean snapshot of each workload whose
// removal was announced.
func (s *Store) ExpiryAnnounced(ctx context.Context) (map[int64]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, expiry_for FROM workloads WHERE expiry_for > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, snapshot int64
		if err := rows.Scan(&id, &snapshot); err != nil {
			return nil, err
		}
		out[id] = snapshot
	}
	return out, rows.Err()
}

// QueueExpiry stores the alert about a clean snapshot that will be removed
// soon and remembers that it was sent.
func (s *Store) QueueExpiry(ctx context.Context, channels []int64, event string, workloadID, snapshotID int64) error {
	n := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range channels {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications (channel_id, event, next_at, created_at) VALUES (?, ?, ?, ?)`, id, event, n, n); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE workloads SET expiry_for = ? WHERE id = ?`, snapshotID, workloadID)
		return err
	})
}

// PresentWorkloads returns the workloads of a source that still have a
// snapshot in the repository.
func (s *Store) PresentWorkloads(ctx context.Context, sourceID int64) (map[int64]bool, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT w.id FROM workloads w WHERE w.source_id = ? AND EXISTS (
		   SELECT 1 FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0)`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// Backlog tells what waits although it should not.
type Backlog struct {
	// Undelivered is an alert that waits since the given time, or an enabled
	// channel that refused its last message and accepted none since then. An
	// alert that was given up on no longer waits.
	Undelivered bool
	// Unscanned is a snapshot that waited since then while no scan ran.
	Unscanned bool
}

func (s *Store) Backlog(ctx context.Context, undelivered, unscanned time.Time) (Backlog, error) {
	var b Backlog
	err := s.r.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM notifications n JOIN channels c ON c.id = n.channel_id
		        WHERE c.enabled = 1 AND n.created_at < ?1)
		OR EXISTS (SELECT 1 FROM channels WHERE enabled = 1 AND last_error <> '' AND coalesce(last_ok_at, created_at) < ?1),
		EXISTS (SELECT 1 FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id JOIN sources so ON so.id = w.source_id
		        WHERE sn.state = 'pending' AND sn.gone = 0 AND sn.discovered_at < ?2 AND sn.retry_at < ?2
		          AND so.enabled = 1 AND so.last_error = '')
		AND NOT EXISTS (SELECT 1 FROM snapshots WHERE state = 'scanning' OR scanned_at >= ?2)`,
		undelivered.Unix(), unscanned.Unix()).Scan(&b.Undelivered, &b.Unscanned)
	return b, err
}
