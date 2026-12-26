package store

import (
	"context"
	"database/sql"
	"time"
)

// Notification is an alert that a channel has not accepted yet.
type Notification struct {
	ID        int64
	ChannelID int64
	Event     string // JSON
	Attempts  int
}

// PendingAlert is a snapshot whose outcome has not been announced yet.
type PendingAlert struct {
	SnapshotID int64
	Kind       string // verdict, unscanned or date
	SourceName string
}

// PendingAlerts lists snapshots that may deserve an alert, oldest first.
func (s *Store) PendingAlerts(ctx context.Context) ([]PendingAlert, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT sn.id, sn.alert, so.name FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 JOIN sources so ON so.id = w.source_id WHERE sn.alert <> '' ORDER BY so.id, sn.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingAlert
	for rows.Next() {
		var a PendingAlert
		if err := rows.Scan(&a.SnapshotID, &a.Kind, &a.SourceName); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// QueueNotification stores an alert for delivery to the given channels and
// settles the snapshots it is about.
func (s *Store) QueueNotification(ctx context.Context, channels []int64, event string, settled ...int64) error {
	n := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range channels {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications (channel_id, event, next_at, created_at) VALUES (?, ?, ?, ?)`,
				id, event, n, n); err != nil {
				return err
			}
		}
		for _, id := range settled {
			if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET alert = '' WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueueOverdue stores the alert about missing backups and remembers which
// outage of each workload it was about.
func (s *Store) QueueOverdue(ctx context.Context, channels []int64, event string, newest map[int64]int64) error {
	n := now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range channels {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications (channel_id, event, next_at, created_at) VALUES (?, ?, ?, ?)`, id, event, n, n); err != nil {
				return err
			}
		}
		for id, at := range newest {
			if _, err := tx.ExecContext(ctx, `UPDATE workloads SET overdue_for = ? WHERE id = ?`, at, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// QueueReport stores a summary for one channel and starts its next period.
func (s *Store) QueueReport(ctx context.Context, channel int64, event string, from time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO notifications (channel_id, event, next_at, created_at) VALUES (?1, ?2, ?3, ?3)`,
			channel, event, now()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE channels SET report_from = ? WHERE id = ?`, from.Unix(), channel)
		return err
	})
}

// DueNotifications returns the alerts whose delivery to a channel should be
// tried now.
func (s *Store) DueNotifications(ctx context.Context, channelID int64) ([]Notification, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, channel_id, event, attempts FROM notifications WHERE channel_id = ? AND next_at <= ? ORDER BY id LIMIT 100`,
		channelID, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		if err := rows.Scan(&n.ID, &n.ChannelID, &n.Event, &n.Attempts); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeferNotification schedules another attempt.
func (s *Store) DeferNotification(ctx context.Context, id int64, wait time.Duration) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE notifications SET attempts = attempts + 1, next_at = ? WHERE id = ?`,
		now()+int64(wait.Seconds()), id)
	return err
}

// DropNotification removes an alert that was delivered or given up on.
func (s *Store) DropNotification(ctx context.Context, id int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM notifications WHERE id = ?`, id)
	return err
}

// Rules of the anomaly findings.
const (
	RuleEncryption = "encryption-pattern"
	RuleDeletion   = "mass-deletion"
	RuleCanary     = "canary-file"
	// EngineIntegrity and RuleIncomplete mark a file that is not whole.
	EngineIntegrity = "integrity"
	RuleIncomplete  = "incomplete-file"
)

// NewThreats returns the kinds of open findings a scan of the snapshot added
// that deserve an alert.
func (s *Store) NewThreats(ctx context.Context, snapshotID int64) (map[string]int, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT kind, count(*) FROM findings
		 WHERE snapshot_id = ? AND status = 'open' AND kind IN ('malware', 'ioc', 'anomaly') GROUP BY kind`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, err
		}
		out[kind] = n
	}
	return out, rows.Err()
}
