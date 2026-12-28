package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Check is a request to read a backup again, whether it was scanned or not.
type Check struct {
	ID           int64  `json:"id"`
	SnapshotID   int64  `json:"snapshot_id"`
	WorkloadID   int64  `json:"workload_id"`
	WorkloadName string `json:"workload_name"`
	// Engines is a set of FlagYara and FlagClam.
	Engines     int             `json:"-"`
	Yara        bool            `json:"yara"`
	Clam        bool            `json:"clamav"`
	TakenAt     time.Time       `json:"taken_at"`
	State       string          `json:"state"`
	Result      json.RawMessage `json:"result"`
	Error       string          `json:"error"`
	RequestedBy string          `json:"requested_by"`
	RequestedAt time.Time       `json:"requested_at"`
	StartedAt   *time.Time      `json:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at"`
}

// The states of a check are those of a hunt.
const (
	CheckQueued    = "queued"
	CheckRunning   = "running"
	CheckDone      = "done"
	CheckFailed    = "failed"
	CheckCancelled = "cancelled"
)

// checksKept is how many finished checks are remembered.
const checksKept = 1000

const checkSelect = `SELECT c.id, c.snapshot_id, sn.workload_id, w.name, c.engines, sn.taken_at, c.state, c.result, c.error,
	c.requested_by, c.batch, c.started_at, c.finished_at
	FROM checks c JOIN snapshots sn ON sn.id = c.snapshot_id JOIN workloads w ON w.id = sn.workload_id`

func scanCheck(row interface{ Scan(...any) error }) (Check, error) {
	var c Check
	var taken, batch int64
	var started, finished sql.NullInt64
	var result string
	err := row.Scan(&c.ID, &c.SnapshotID, &c.WorkloadID, &c.WorkloadName, &c.Engines, &taken, &c.State, &result, &c.Error,
		&c.RequestedBy, &batch, &started, &finished)
	if err != nil {
		return c, mapErr(err)
	}
	c.Yara, c.Clam = c.Engines&FlagYara != 0, c.Engines&FlagClam != 0
	c.TakenAt, c.RequestedAt, c.Result = unix(taken), unix(batch), json.RawMessage(result)
	c.StartedAt, c.FinishedAt = nullUnix(started), nullUnix(finished)
	return c, nil
}

// QueueChecks asks for the backups to be read again, in the order given. One
// that already waits for the same check is left out. It returns how many were
// added.
func (s *Store) QueueChecks(ctx context.Context, snapshots []int64, engines int, by string) (int, error) {
	added := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		n := now()
		for _, id := range snapshots {
			res, err := tx.ExecContext(ctx,
				`INSERT INTO checks (snapshot_id, engines, requested_by, batch)
				 SELECT sn.id, ?2, ?3, ?4 FROM snapshots sn WHERE sn.id = ?1 AND sn.gone = 0 AND NOT EXISTS (
				   SELECT 1 FROM checks c WHERE c.snapshot_id = ?1 AND c.engines = ?2 AND c.state IN ('queued', 'running'))`,
				id, engines, by, n)
			if err != nil {
				return fmt.Errorf("queue check: %w", err)
			}
			k, _ := res.RowsAffected()
			added += int(k)
		}
		_, err := tx.ExecContext(ctx,
			`DELETE FROM checks WHERE state NOT IN ('queued', 'running') AND id <= (SELECT max(id) FROM checks) - ?`, checksKept)
		return err
	})
	return added, err
}

// ClaimCheck marks the oldest waiting check as running and returns it.
func (s *Store) ClaimCheck(ctx context.Context) (Check, bool, error) {
	var id int64
	err := s.w.QueryRowContext(ctx,
		`UPDATE checks SET state = 'running', started_at = ? WHERE id = (
		   SELECT min(id) FROM checks WHERE state = 'queued') RETURNING id`, now()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, false, nil
	}
	if err != nil {
		return Check{}, false, err
	}
	c, err := s.Check(ctx, id)
	return c, err == nil, err
}

// Check returns one check.
func (s *Store) Check(ctx context.Context, id int64) (Check, error) {
	return scanCheck(s.r.QueryRowContext(ctx, checkSelect+` WHERE c.id = ?`, id))
}

// Checks lists the checks that wait or run in the order of their turn, then
// the finished ones, newest first. snapshotID 0 means all backups.
func (s *Store) Checks(ctx context.Context, snapshotID int64, limit int) ([]Check, error) {
	rows, err := s.r.QueryContext(ctx, checkSelect+` WHERE ?1 = 0 OR c.snapshot_id = ?1
		ORDER BY c.state = 'running' DESC, c.state = 'queued' DESC, CASE WHEN c.state = 'queued' THEN c.id ELSE -c.id END LIMIT ?2`, snapshotID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		c, err := scanCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ChecksOpen counts the checks that wait or run.
func (s *Store) ChecksOpen(ctx context.Context) (n int, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT count(*) FROM checks WHERE state IN ('queued', 'running')`).Scan(&n)
	return n, err
}

// FinishCheck records how a running check ended. One that was cancelled
// meanwhile stays cancelled, with what it had found by then.
func (s *Store) FinishCheck(ctx context.Context, id int64, state string, result any, errText string) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx,
		`UPDATE checks SET result = ?, finished_at = ?, state = CASE state WHEN 'running' THEN ? ELSE state END,
		   error = CASE state WHEN 'running' THEN ? ELSE error END WHERE id = ?`, string(raw), now(), state, errText, id)
	return err
}

// CancelChecks stops checks that wait or run; id 0 means all of them.
func (s *Store) CancelChecks(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx,
		`UPDATE checks SET state = 'cancelled', finished_at = ? WHERE state IN ('queued', 'running') AND (?2 = 0 OR id = ?2)`, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 && id != 0 {
		return ErrNotFound
	}
	return nil
}

// ResetInterruptedChecks puts checks back that a stop of the service ended.
func (s *Store) ResetInterruptedChecks(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `UPDATE checks SET state = 'queued', started_at = NULL WHERE state = 'running'`)
	return err
}

// ScannedSnapshots returns the scanned backups of a workload that are still in
// their source, newest first.
func (s *Store) ScannedSnapshots(ctx context.Context, workloadID int64) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id FROM snapshots WHERE workload_id = ? AND seq IS NOT NULL AND gone = 0 ORDER BY seq DESC`, workloadID)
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

// AskWaiting has the waiting backups of the workloads scanned now. It returns
// how many wait.
func (s *Store) AskWaiting(ctx context.Context, workloads []int64) (int, error) {
	ids, err := json.Marshal(workloads)
	if err != nil {
		return 0, err
	}
	res, err := s.w.ExecContext(ctx,
		`UPDATE snapshots SET asked = 1, retry_at = 0 WHERE state = 'pending' AND gone = 0
		   AND workload_id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ErrTooOld means that a backup cannot join the history any more, because a
// newer one was scanned.
var ErrTooOld = errors.New("a newer backup of this machine was scanned already")

// AskSnapshot has one backup scanned now that waits, failed or was left out.
// The older ones that wait go first, because a history has an order.
func (s *Store) AskSnapshot(ctx context.Context, id int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var workload, taken int64
		var state string
		var late bool
		err := tx.QueryRowContext(ctx,
			`SELECT workload_id, taken_at, state, taken_at < coalesce((SELECT max(b.taken_at) FROM snapshots b
			          WHERE b.workload_id = snapshots.workload_id AND b.seq IS NOT NULL), 0)
			 FROM snapshots WHERE id = ? AND gone = 0 AND seq IS NULL`, id).Scan(&workload, &taken, &state, &late)
		if err != nil {
			return mapErr(err)
		}
		if state == StateScanning {
			return nil
		}
		if late || taken > now()+futureSlack {
			return ErrTooOld
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'pending', attempts = 0, error = '' WHERE id = ?`, id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE snapshots SET asked = 1, retry_at = 0
			 WHERE workload_id = ? AND state = 'pending' AND gone = 0 AND taken_at <= ?`, workload, taken)
		return err
	})
}

// StopScan ends a scan on somebody's request. The backup counts as failed and
// is not tried again by itself; nobody has to be told.
func (s *Store) StopScan(ctx context.Context, id int64, text string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'failed', asked = 0, error = ? WHERE id = ? AND state = 'scanning'`, text, id)
		return err
	})
}

// SetAutoScan decides whether the backups of a workload are read without
// anybody asking.
func (s *Store) SetAutoScan(ctx context.Context, id int64, on bool) error {
	res, err := s.w.ExecContext(ctx, `UPDATE workloads SET auto_scan = ? WHERE id = ?`, b2i(on), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Waiting is a backup in the scan queue.
type Waiting struct {
	SnapshotID   int64     `json:"snapshot_id"`
	WorkloadID   int64     `json:"workload_id"`
	WorkloadName string    `json:"workload_name"`
	TakenAt      time.Time `json:"taken_at"`
	State        string    `json:"state"`
	Error        string    `json:"error"`
	// Asked is set if somebody wants it scanned now.
	Asked bool `json:"asked"`
	// Auto is false if the machine is only read on request.
	Auto bool `json:"auto"`
	// RetryAt is when a failed attempt is repeated.
	RetryAt *time.Time `json:"retry_at"`
	// SourceProblem is why its source cannot be read right now.
	SourceProblem string `json:"source_problem"`
}

// Queue lists the backups that wait for a scan or are being scanned, in the
// order of their turn, and how many there are.
func (s *Store) Queue(ctx context.Context, limit int) ([]Waiting, int, error) {
	var total int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM snapshots WHERE state IN ('pending', 'scanning') AND gone = 0`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT sn.id, w.id, w.name, sn.taken_at, sn.state, sn.error, sn.asked, w.auto_scan, sn.retry_at,
		        CASE WHEN so.enabled = 0 THEN 'switched off' ELSE so.last_error END
		 FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id JOIN sources so ON so.id = w.source_id
		 WHERE sn.state IN ('pending', 'scanning') AND sn.gone = 0
		 ORDER BY sn.state = 'scanning' DESC, sn.asked DESC, sn.taken_at, sn.id LIMIT ?`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Waiting{}
	at := now()
	for rows.Next() {
		var w Waiting
		var taken, retry int64
		if err := rows.Scan(&w.SnapshotID, &w.WorkloadID, &w.WorkloadName, &taken, &w.State, &w.Error, &w.Asked, &w.Auto, &retry, &w.SourceProblem); err != nil {
			return nil, 0, err
		}
		w.TakenAt = unix(taken)
		if retry > at && w.State == StatePending {
			w.RetryAt = nullUnix(sql.NullInt64{Int64: retry, Valid: true})
		}
		out = append(out, w)
	}
	return out, total, rows.Err()
}

// Held counts the waiting backups that nobody asked for and that are not read
// by themselves now. open tells whether the schedule allows scans.
func (s *Store) Held(ctx context.Context, open bool) (n int, err error) {
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*) FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 WHERE sn.state = 'pending' AND sn.gone = 0 AND sn.asked = 0 AND NOT (? AND w.auto_scan = 1)`, open).Scan(&n)
	return n, err
}

// ForgetAsked has the backups that wait follow the schedule again.
func (s *Store) ForgetAsked(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `UPDATE snapshots SET asked = 0 WHERE asked = 1 AND state = 'pending'`)
	return err
}

// Excused returns which of the digests the list of known files settles. A hash
// list that is on has the last word.
func (s *Store) Excused(ctx context.Context, shas []string) (map[string]bool, error) {
	raw, err := json.Marshal(shas)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT k.sha256 FROM known_files k WHERE k.sha256 IN (SELECT value FROM json_each(?))
		 AND NOT EXISTS (`+listedIOC+` WHERE i.sha256 = k.sha256)`, string(raw))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		out[sha] = true
	}
	return out, rows.Err()
}

// HashLabels returns the names of the enabled hash lists that hold one of the
// digests, by digest.
func (s *Store) HashLabels(ctx context.Context, shas []string) (map[string]string, error) {
	out := map[string]string{}
	if len(shas) == 0 {
		return out, nil
	}
	args := make([]any, len(shas))
	for i, h := range shas {
		args[i] = h
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT i.sha256, r.name FROM ioc_hashes i JOIN rules r ON r.id = i.rule_id AND r.enabled = 1
		 WHERE i.sha256 IN (?`+strings.Repeat(", ?", len(shas)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sha, name string
		if err := rows.Scan(&sha, &name); err != nil {
			return nil, err
		}
		out[sha] = name
	}
	return out, rows.Err()
}

// ForgetVerdicts removes what the cache holds about rule sets that are not in
// use: those of a single engine, which only a check on request needs, and any
// other after a month.
func (s *Store) ForgetVerdicts(ctx context.Context, current string) error {
	_, err := s.w.ExecContext(ctx,
		`DELETE FROM content_verdicts WHERE ruleset LIKE '%-yara' OR ruleset LIKE '%-clamav' OR (ruleset <> ? AND scanned_at < ?)`,
		current, time.Now().AddDate(0, -1, 0).Unix())
	return err
}
