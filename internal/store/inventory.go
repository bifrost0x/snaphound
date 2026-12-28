package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Source struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	Config      map[string]string `json:"config"`
	Secret      []byte            `json:"-"`
	IntervalSec int               `json:"interval_sec"`
	Backfill    int               `json:"backfill"`
	Enabled     bool              `json:"enabled"`
	CreatedAt   time.Time         `json:"created_at"`
	LastSyncAt  *time.Time        `json:"last_sync_at"`
	LastError   string            `json:"last_error"`
	// CanDelete is "yes", "no" or "" while unknown.
	CanDelete string `json:"can_delete"`
}

const sourceCols = `id, name, kind, config, secret, interval_sec, backfill, enabled, created_at, last_sync_at, last_error, can_delete`

func scanSource(row interface{ Scan(...any) error }) (Source, error) {
	var s Source
	var cfg string
	var created int64
	var synced sql.NullInt64
	err := row.Scan(&s.ID, &s.Name, &s.Kind, &cfg, &s.Secret, &s.IntervalSec, &s.Backfill,
		&s.Enabled, &created, &synced, &s.LastError, &s.CanDelete)
	if err != nil {
		return s, mapErr(err)
	}
	s.CreatedAt, s.LastSyncAt = unix(created), nullUnix(synced)
	s.Config = map[string]string{}
	if err := json.Unmarshal([]byte(cfg), &s.Config); err != nil {
		return s, err
	}
	return s, nil
}

func (s *Store) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+sourceCols+` FROM sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		src, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

func (s *Store) Source(ctx context.Context, id int64) (Source, error) {
	return scanSource(s.r.QueryRowContext(ctx, `SELECT `+sourceCols+` FROM sources WHERE id = ?`, id))
}

// CreateSource inserts a source without its secret; the secret is sealed
// against the new row's ID and stored with SetSourceSecret.
func (s *Store) CreateSource(ctx context.Context, src Source) (int64, error) {
	cfg, err := json.Marshal(src.Config)
	if err != nil {
		return 0, err
	}
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO sources (name, kind, config, interval_sec, backfill, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		src.Name, src.Kind, string(cfg), src.IntervalSec, src.Backfill, b2i(src.Enabled), now())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.LastInsertId()
}

// UpdateSource stores the settings and the sealed secret together: a new
// server must never be used with the credentials of the old one.
func (s *Store) UpdateSource(ctx context.Context, src Source) error {
	cfg, err := json.Marshal(src.Config)
	if err != nil {
		return err
	}
	res, err := s.w.ExecContext(ctx,
		`UPDATE sources SET name = ?, config = ?, secret = ?, interval_sec = ?, backfill = ?, enabled = ? WHERE id = ?`,
		src.Name, string(cfg), src.Secret, src.IntervalSec, src.Backfill, b2i(src.Enabled), src.ID)
	if err != nil {
		return mapErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetSourceSecret(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.w.ExecContext(ctx, `UPDATE sources SET secret = ? WHERE id = ?`, sealed, id)
	return err
}

// HasSnapshots reports whether the last sync of a source found any snapshot.
func (s *Store) HasSnapshots(ctx context.Context, sourceID int64) (bool, error) {
	var ok bool
	err := s.r.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 WHERE w.source_id = ? AND sn.gone = 0)`, sourceID).Scan(&ok)
	return ok, err
}

func (s *Store) SetSourceSync(ctx context.Context, id int64, errText string) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE sources SET last_sync_at = ?, last_error = ? WHERE id = ?`, now(), errText, id)
	return err
}

// SetSourceAccess records whether the credentials could delete backups.
func (s *Store) SetSourceAccess(ctx context.Context, id int64, canDelete string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE sources SET can_delete = ? WHERE id = ?`, canDelete, id)
	return err
}

func (s *Store) DeleteSource(ctx context.Context, id int64) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM stage_manifest WHERE snapshot_id IN (
			   SELECT sn.id FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
			   WHERE w.source_id = ?)`, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sources WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}))
}

// Snapshot states and verdicts.
const (
	StatePending  = "pending"
	StateScanning = "scanning"
	StateScanned  = "scanned"
	StateFailed   = "failed"
	StateSkipped  = "skipped"

	VerdictUnknown    = "unknown"
	VerdictClean      = "clean"
	VerdictSuspicious = "suspicious"
	VerdictInfected   = "infected"
)

type Workload struct {
	ID       int64  `json:"id"`
	SourceID int64  `json:"source_id"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	HeadSeq  int64  `json:"head_seq"`
	// HoldsMalware marks a machine that keeps malware on purpose.
	HoldsMalware bool `json:"holds_malware"`
	// Auto is false if its backups are only read when somebody asks.
	Auto bool `json:"auto"`
}

type Snapshot struct {
	ID           int64           `json:"id"`
	WorkloadID   int64           `json:"workload_id"`
	NativeID     string          `json:"native_id"`
	Name         string          `json:"name"`
	Label        string          `json:"label"`
	TakenAt      time.Time       `json:"taken_at"`
	Size         int64           `json:"size"`
	Seq          *int64          `json:"seq"`
	State        string          `json:"state"`
	Verdict      string          `json:"verdict"`
	Score        float64         `json:"score"`
	Stats        json.RawMessage `json:"stats"`
	Attempts     int             `json:"attempts"`
	Error        string          `json:"error"`
	Gone         bool            `json:"gone"`
	DiscoveredAt time.Time       `json:"discovered_at"`
	ScannedAt    *time.Time      `json:"scanned_at"`
	// Verify is what the backup server's own check found: "ok", "failed",
	// "none" if it never ran, "" where there is no such check.
	Verify string `json:"verify"`
	// Owner and Crypt are what the backup server tells: who the backup
	// belongs to and the fingerprint of its key, or "none".
	Owner string `json:"owner"`
	Crypt string `json:"crypt"`
	// Coverage is set where a list or a page of backups shows it.
	Coverage *Coverage `json:"coverage,omitempty"`
}

const snapshotCols = `id, workload_id, native_id, label, taken_at, size, seq, state, verdict, score,
	stats, attempts, error, gone, discovered_at, scanned_at, verify, owner, crypt`

func scanSnapshot(row interface{ Scan(...any) error }) (Snapshot, error) {
	var sn Snapshot
	var taken, disc int64
	var seq, scanned sql.NullInt64
	var stats string
	err := row.Scan(&sn.ID, &sn.WorkloadID, &sn.NativeID, &sn.Label, &taken, &sn.Size, &seq, &sn.State,
		&sn.Verdict, &sn.Score, &stats, &sn.Attempts, &sn.Error, &sn.Gone, &disc, &scanned, &sn.Verify, &sn.Owner, &sn.Crypt)
	if err != nil {
		return sn, mapErr(err)
	}
	sn.TakenAt, sn.DiscoveredAt, sn.ScannedAt = unix(taken), unix(disc), nullUnix(scanned)
	if seq.Valid {
		sn.Seq = &seq.Int64
	}
	sn.Stats = json.RawMessage(stats)
	// Such IDs only tell snapshots apart; the source's own name is the label.
	sn.Name = sn.NativeID
	if strings.HasPrefix(sn.NativeID, "~") {
		sn.Name = sn.Label
	}
	return sn, nil
}

// DiscoveredSnapshot is a snapshot reported by a source during sync.
type DiscoveredSnapshot struct {
	WorkloadKey  string
	WorkloadName string
	WorkloadKind string
	NativeID     string
	Label        string
	TakenAt      time.Time
	Size         int64
	Verify       string
	Owner        string
	Crypt        string
}

// errVanished marks a snapshot that disappeared while it waited for its scan.
// It is queued again if it comes back, for example after a missing mount.
const errVanished = "removed from the source before it was scanned"

const errOlder = "older than history that was already scanned"

// A snapshot dated in the future would make every genuine one after it look
// old. It waits until its time has come.
const (
	errFuture   = "dated in the future"
	futureSlack = 24 * 60 * 60
)

// SyncResult summarises what a sync changed.
type SyncResult struct {
	New  int `json:"new"`
	Gone int `json:"gone"`
	// Unscanned counts new snapshots that will not be scanned because of
	// their date.
	Unscanned int `json:"unscanned"`
}

// SyncSnapshots reconciles the stored inventory of a source with the list
// the source just reported.
//
// New snapshots become pending. On the first sight of a workload only the
// newest backfill snapshots are queued; older history is recorded as skipped
// so a large existing repository does not trigger weeks of scanning.
// Snapshots older than what has already been scanned are skipped as well:
// the index is built strictly forward in time. Snapshots that disappeared
// from the source are marked gone but kept, because their verdicts remain
// part of the workload's history.
func (s *Store) SyncSnapshots(ctx context.Context, sourceID int64, backfill int, found []DiscoveredSnapshot) (SyncResult, error) {
	var res SyncResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		type wl struct {
			id       int64
			isNew    bool
			headTime int64
			// The newest scanned snapshot.
			headLabel, headNative string
			// verified tells that the server's check of a snapshot changed.
			verified bool
		}
		workloads := map[string]*wl{}
		seen := map[int64]map[string]struct{}{}

		byWorkload := map[string][]DiscoveredSnapshot{}
		var order []string
		for _, d := range found {
			if _, ok := byWorkload[d.WorkloadKey]; !ok {
				order = append(order, d.WorkloadKey)
			}
			byWorkload[d.WorkloadKey] = append(byWorkload[d.WorkloadKey], d)
		}

		n := now()
		for _, key := range order {
			list := byWorkload[key]
			w := &wl{}
			err := tx.QueryRowContext(ctx,
				`SELECT id FROM workloads WHERE source_id = ? AND key = ?`, sourceID, key).Scan(&w.id)
			switch {
			case err == sql.ErrNoRows:
				r, err := tx.ExecContext(ctx,
					`INSERT INTO workloads (source_id, key, name, kind) VALUES (?, ?, ?, ?)`,
					sourceID, key, list[0].WorkloadName, list[0].WorkloadKind)
				if err != nil {
					return err
				}
				w.id, _ = r.LastInsertId()
				w.isNew = true
			case err != nil:
				return err
			default:
				if _, err := tx.ExecContext(ctx, `UPDATE workloads SET name = ? WHERE id = ?`,
					list[0].WorkloadName, w.id); err != nil {
					return err
				}
				if err := tx.QueryRowContext(ctx,
					`SELECT taken_at, label, native_id FROM snapshots WHERE workload_id = ? AND seq IS NOT NULL
					 ORDER BY taken_at DESC, seq DESC LIMIT 1`,
					w.id).Scan(&w.headTime, &w.headLabel, &w.headNative); err != nil && err != sql.ErrNoRows {
					return err
				}
			}
			workloads[key] = w
			seen[w.id] = map[string]struct{}{}

			// Newest first, to pick the backfill window for a new workload.
			sortDiscovered(list)
			headGone := w.headNative != "" && !slices.ContainsFunc(list, func(d DiscoveredSnapshot) bool { return d.NativeID == w.headNative })
			for i, d := range list {
				seen[w.id][d.NativeID] = struct{}{}
				state, errText := StatePending, ""
				taken := d.TakenAt.Unix()
				byDate := false
				switch {
				case taken > n+futureSlack:
					state, errText, byDate = StateSkipped, errFuture, true
				case w.isNew && backfill > 0 && i >= backfill:
					state, errText = StateSkipped, "older than the configured backfill window"
				case headGone && taken == w.headTime && d.Label == w.headLabel:
					// The newest snapshot was written again under its name.
				case !w.isNew && taken <= w.headTime:
					state, errText, byDate = StateSkipped, errOlder, true
				}
				known, was := true, ""
				err := tx.QueryRowContext(ctx,
					`SELECT verify FROM snapshots WHERE workload_id = ? AND native_id = ?`, w.id, d.NativeID).Scan(&was)
				if errors.Is(err, sql.ErrNoRows) {
					known, err = false, nil
				}
				if err != nil {
					return err
				}
				// A failed check takes the verdict along, in both directions.
				if (was == verifyFailed) != (d.Verify == verifyFailed) {
					w.verified = true
				}
				_, err = tx.ExecContext(ctx,
					`INSERT INTO snapshots (workload_id, native_id, label, taken_at, size, state, error, discovered_at, verify, owner, crypt)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					 ON CONFLICT (workload_id, native_id) DO UPDATE SET gone = 0, label = excluded.label, verify = excluded.verify,
					   owner = excluded.owner, crypt = excluded.crypt,
					   state = CASE WHEN error IN (?, ?) THEN excluded.state WHEN `+rewritten+` THEN 'pending' ELSE state END,
					   error = CASE WHEN error IN (?, ?) THEN excluded.error WHEN `+rewritten+` THEN '' ELSE error END,
					   attempts = CASE WHEN `+rewritten+` THEN 0 ELSE attempts END,
					   retry_at = CASE WHEN `+rewritten+` THEN 0 ELSE retry_at END,
					   size = CASE WHEN `+rewritten+` THEN excluded.size ELSE size END`,
					w.id, d.NativeID, d.Label, taken, d.Size, state, errText, n, d.Verify, d.Owner, d.Crypt,
					errVanished, errFuture, errVanished, errFuture)
				if err != nil {
					return err
				}
				if known {
					continue
				}
				switch {
				case state == StatePending:
					res.New++
				case byDate:
					res.Unscanned++
					if _, err := tx.ExecContext(ctx,
						`UPDATE snapshots SET alert = 'date' WHERE workload_id = ? AND native_id = ?`,
						w.id, d.NativeID); err != nil {
						return err
					}
				}
			}
		}

		for _, w := range workloads {
			if w.verified {
				if err := recomputeVerdicts(ctx, tx, w.id); err != nil {
					return err
				}
			}
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT sn.id, sn.workload_id, sn.native_id FROM snapshots sn
			 JOIN workloads w ON w.id = sn.workload_id
			 WHERE w.source_id = ? AND sn.gone = 0`, sourceID)
		if err != nil {
			return err
		}
		var gone []int64
		for rows.Next() {
			var id, wid int64
			var native string
			if err := rows.Scan(&id, &wid, &native); err != nil {
				rows.Close()
				return err
			}
			if _, ok := seen[wid][native]; !ok {
				gone = append(gone, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range gone {
			// A snapshot that vanished before it was scanned can never be scanned.
			if _, err := tx.ExecContext(ctx,
				`UPDATE snapshots SET gone = 1,
				   seen_until = coalesce((SELECT so.last_sync_at FROM sources so WHERE so.id = ? AND so.last_error = ''), 0),
				   state = CASE WHEN state IN ('pending', 'failed') THEN 'skipped' ELSE state END,
				   error = CASE WHEN state IN ('pending', 'failed') THEN ? ELSE error END
				 WHERE id = ?`, sourceID, errVanished, id); err != nil {
				return err
			}
		}
		res.Gone = len(gone)
		_, err = tx.ExecContext(ctx,
			`UPDATE findings SET gone = NOT `+findingHeld+`
			 WHERE workload_id IN (SELECT id FROM workloads WHERE source_id = ?) AND gone <> NOT `+findingHeld, sourceID)
		return err
	})
	return res, err
}

// findingHeld tells whether a backup that is still in its source holds a
// finding. One of a file does while any such backup has that content. One of
// a backup as a whole, such as unusual changes, does while that backup is
// there, and after it for as long as the next backup is not clean, because
// it is the reason for that.
const findingHeld = `CASE WHEN findings.file_version_id IS NOT NULL THEN EXISTS (
    SELECT 1 FROM file_versions v JOIN snapshots s ON s.workload_id = v.workload_id
    WHERE v.id = findings.file_version_id AND s.gone = 0 AND s.seq >= v.first_seq
      AND (v.last_seq IS NULL OR s.seq <= v.last_seq))
  ELSE EXISTS (
    SELECT 1 FROM snapshots a WHERE a.id = findings.snapshot_id AND (a.gone = 0 OR coalesce((
      SELECT n.verdict FROM snapshots n WHERE n.workload_id = a.workload_id AND n.gone = 0 AND n.seq > a.seq
      ORDER BY n.seq LIMIT 1), 'clean') <> 'clean')) END`

func sortDiscovered(list []DiscoveredSnapshot) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].TakenAt.After(list[j-1].TakenAt); j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

func (s *Store) Workload(ctx context.Context, id int64) (Workload, error) {
	var w Workload
	err := s.r.QueryRowContext(ctx,
		`SELECT id, source_id, key, name, kind, head_seq, holds_malware, auto_scan FROM workloads WHERE id = ?`, id).
		Scan(&w.ID, &w.SourceID, &w.Key, &w.Name, &w.Kind, &w.HeadSeq, &w.HoldsMalware, &w.Auto)
	return w, mapErr(err)
}

func (s *Store) Snapshot(ctx context.Context, id int64) (Snapshot, error) {
	return scanSnapshot(s.r.QueryRowContext(ctx, `SELECT `+snapshotCols+` FROM snapshots WHERE id = ?`, id))
}

// Snapshots lists the snapshots of a workload that are still in its source,
// newest first.
func (s *Store) Snapshots(ctx context.Context, workloadID int64, p Page) ([]Snapshot, error) {
	limit, offset := p.norm(200, 1000)
	rows, err := s.r.QueryContext(ctx,
		`SELECT `+snapshotCols+` FROM snapshots WHERE workload_id = ? AND gone = 0
		 ORDER BY taken_at DESC, id DESC LIMIT ? OFFSET ?`, workloadID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// ClaimNextScan picks the oldest pending snapshot of any workload that has
// no scan running, marks it scanning and returns it. Within a workload
// snapshots are always scanned oldest first.
// Snapshots of a source whose last sync failed wait: an outage would only use
// up their attempts. auto is false while the schedule allows no scans; what
// somebody asked for is scanned all the same, and first.
func (s *Store) ClaimNextScan(ctx context.Context, auto bool) (Snapshot, bool, error) {
	var sn Snapshot
	found := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// A snapshot that turned up while a newer one was being scanned has
		// missed its place in the history. Scanning it now would make it the
		// workload's newest state.
		if _, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'skipped', error = ?, alert = 'date'
			 WHERE state = 'pending' AND gone = 0 AND taken_at < (
			   SELECT max(h.taken_at) FROM snapshots h WHERE h.workload_id = snapshots.workload_id AND h.seq IS NOT NULL)`,
			errOlder); err != nil {
			return fmt.Errorf("skip late snapshots: %w", err)
		}
		row := tx.QueryRowContext(ctx,
			`SELECT `+snapshotCols+` FROM snapshots sn
			 WHERE sn.state = 'pending' AND sn.gone = 0 AND sn.retry_at <= ?
			   AND NOT EXISTS (SELECT 1 FROM snapshots b
			                   WHERE b.workload_id = sn.workload_id AND b.state = 'scanning')
			   AND NOT EXISTS (SELECT 1 FROM snapshots o
			                   WHERE o.workload_id = sn.workload_id AND o.state = 'pending' AND o.gone = 0
			                     AND (o.taken_at < sn.taken_at OR (o.taken_at = sn.taken_at AND o.id < sn.id)))
			   AND EXISTS (SELECT 1 FROM workloads w JOIN sources so ON so.id = w.source_id
			               WHERE w.id = sn.workload_id AND so.enabled = 1
			                 AND so.last_error = '' AND (sn.asked = 1 OR (? AND w.auto_scan = 1)))
			 ORDER BY sn.asked DESC, sn.taken_at LIMIT 1`, now(), auto)
		var err error
		sn, err = scanSnapshot(row)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		sn.State = StateScanning
		sn.Attempts++
		_, err = tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'scanning', attempts = attempts + 1, error = '' WHERE id = ?`, sn.ID)
		return err
	})
	return sn, found, err
}

// rewritten is true in a sync for a backup whose scan failed and whose size
// is another now: it was still being copied, and is read again.
const rewritten = `(state = 'failed' AND excluded.size > 0 AND excluded.size <> size)`

// FailScan records a failed scan. The snapshot is retried until maxAttempts
// is reached, then left failed so later snapshots can proceed. Every attempt
// waits four times longer than the one before, so that an outage of an hour
// does not use them up. final reports that no attempt is left.
func (s *Store) FailScan(ctx context.Context, id int64, errText string, maxAttempts int, wait time.Duration) (final bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, id); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx,
			`UPDATE snapshots SET error = ?,
			   state = CASE WHEN attempts >= ? THEN 'failed' ELSE 'pending' END,
			   alert = CASE WHEN attempts >= ? THEN 'unscanned' ELSE alert END,
			   retry_at = ? + ? * (1 << (2 * (attempts - 1)))
			 WHERE id = ? AND state = 'scanning' RETURNING state = 'failed'`, errText, maxAttempts, maxAttempts, now(), int64(wait.Seconds()), id).Scan(&final)
		if err == sql.ErrNoRows {
			return nil // deleted in the meantime
		}
		return err
	})
	return final, err
}

// ReleaseScan puts a claimed snapshot back without counting the attempt.
func (s *Store) ReleaseScan(ctx context.Context, id int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'pending', attempts = max(attempts - 1, 0) WHERE id = ? AND state = 'scanning'`, id)
		return err
	})
}

// InterruptedScans returns the scans that were running when the process died.
// An orderly shutdown leaves none.
func (s *Store) InterruptedScans(ctx context.Context) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM snapshots WHERE state = 'scanning'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ClearStage drops whatever unfinished scans left behind.
func (s *Store) ClearStage(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM stage_manifest`)
	return err
}

// RetrySnapshot queues a failed snapshot again. Only the newest history can
// be retried: once later snapshots are indexed the gap cannot be filled.
func (s *Store) RetrySnapshot(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx,
		`UPDATE snapshots SET state = 'pending', attempts = 0, retry_at = 0, error = ''
		 WHERE id = ? AND state = 'failed' AND gone = 0
		   AND taken_at > coalesce((SELECT max(taken_at) FROM snapshots b
		                            WHERE b.workload_id = snapshots.workload_id AND b.seq IS NOT NULL), 0)`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
