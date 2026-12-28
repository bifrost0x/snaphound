package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// Freshness tells whether new backups still arrive.
type Freshness struct {
	Watch    bool       `json:"watch"`
	NewestAt *time.Time `json:"newest_at"`
	// EverySec is the usual time between backups, 0 while it is not known.
	EverySec int64 `json:"every_sec"`
	// DueAt is when the next backup should have arrived at the latest.
	DueAt *time.Time `json:"due_at"`
	// Overdue is judged by the last successful sync: without one nobody
	// knows whether there is a newer backup.
	Overdue bool `json:"overdue"`
	// Judged is false while the source is off or cannot be read.
	Judged     bool  `json:"judged"`
	OverdueFor int64 `json:"-"`
}

const (
	day = 24 * 60 * 60
	// The schedule is read from the last four weeks, or from this many gaps
	// if backups are rarer.
	freshWindow  = 28 * day
	freshGaps    = 7
	freshMinGaps = 3
	// Backups closer together than this count as one run.
	freshSameRun = 45 * 60
	freshMinWait = 6 * 60 * 60
	// Covers a weekend while none has been seen yet.
	freshFirstWait = 90 * 60 * 60
	freshRows      = 1000
)

func median(v []int64) int64 {
	s := slices.Clone(v)
	slices.Sort(s)
	return s[len(s)/2]
}

// rhythm derives the usual interval and the longest acceptable one from the
// times of the newest backups, newest first. Schedules pause at night or at
// weekends, so a gap is acceptable if one like it comes back every week. A
// long gap that does not come back was an outage.
func rhythm(times []int64) (every, limit int64) {
	var gaps []int64
	if len(times) == 0 {
		return 0, 0
	}
	last := times[0]
	for _, t := range times[1:] {
		if last-t < freshSameRun {
			continue
		}
		if times[0]-t > freshWindow && len(gaps) >= freshGaps {
			break
		}
		gaps = append(gaps, last-t)
		last = t
	}
	if len(gaps) < freshMinGaps {
		return 0, 0
	}
	// Retention thins out old backups: at the far end only long gaps are
	// left. A pause in the schedule has short gaps on both sides.
	usual := median(gaps[:min(len(gaps), freshGaps)])
	for len(gaps) > freshMinGaps && gaps[len(gaps)-1] > usual*3/2 {
		gaps = gaps[:len(gaps)-1]
	}
	every = median(gaps)
	var span int64
	for _, g := range gaps {
		span += g
	}
	slices.Sort(gaps)
	// The rank of the longest gap that came back every week so far.
	weeks := int(min(max(span/(7*day), 1), 3))
	limit = max(2*every, gaps[max(len(gaps)-weeks, 0)]*5/4, freshMinWait)
	if span < 7*day {
		limit = max(limit, freshFirstWait)
	}
	return every, limit
}

// Freshness returns the state of every workload.
func (s *Store) Freshness(ctx context.Context) (map[int64]Freshness, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT w.id, w.watch, w.overdue_for, so.last_sync_at, so.last_error = '' AND so.enabled = 1, t.taken_at
		 FROM workloads w JOIN sources so ON so.id = w.source_id
		 LEFT JOIN (SELECT workload_id, taken_at, row_number() OVER (PARTITION BY workload_id ORDER BY taken_at DESC) AS n
		            FROM (SELECT DISTINCT workload_id, taken_at FROM snapshots WHERE taken_at <= ?)) t
		   ON t.workload_id = w.id AND t.n <= ?
		 ORDER BY w.id, t.taken_at DESC`, now()+3600, freshRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Freshness{}
	times := map[int64][]int64{}
	synced := map[int64]int64{}
	for rows.Next() {
		var id int64
		var f Freshness
		var sync, taken sql.NullInt64
		var healthy bool
		if err := rows.Scan(&id, &f.Watch, &f.OverdueFor, &sync, &healthy, &taken); err != nil {
			return nil, err
		}
		if _, seen := out[id]; !seen {
			out[id] = f
			if healthy {
				synced[id] = sync.Int64
			}
		}
		if taken.Valid {
			times[id] = append(times[id], taken.Int64)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id, list := range times {
		f := out[id]
		newest := unix(list[0])
		f.NewestAt = &newest
		every, limit := rhythm(list)
		if every > 0 {
			due := unix(list[0] + limit)
			f.EverySec, f.DueAt = every, &due
			_, f.Judged = synced[id]
			f.Overdue = f.Watch && synced[id] > due.Unix()
		}
		out[id] = f
	}
	return out, nil
}

// Night sums up the snapshots a workload got on one day. If there were
// several, the worst one stands for the day.
type Night struct {
	ID      int64     `json:"id"`
	TakenAt time.Time `json:"taken_at"`
	Count   int       `json:"count"`
	State   string    `json:"state"`
	Verdict string    `json:"verdict"`
	Churn   *float64  `json:"churn"`
	Files   *int64    `json:"files"`
	Gone    bool      `json:"gone"`
	// Deletion is set when the verdict is about files that disappeared, and
	// not about encryption.
	Deletion bool `json:"deletion"`
	// Told is set when the verdict rests on a report from outside alone.
	Told bool `json:"told"`
	// Canary is set when the verdict is about canary files alone.
	Canary bool `json:"canary"`
	day    string
}

// What a suspicious verdict without signs of encryption rests on.
const (
	causeDeletion = 1
	causeTold     = 2
	causeCanary   = 3
)

func (n Night) rank() int {
	switch {
	case n.State == StatePending || n.State == StateScanning:
		return 1
	case n.State != StateScanned || n.Verdict == VerdictUnknown:
		return 2
	case n.Verdict == VerdictSuspicious:
		return 3
	case n.Verdict == VerdictInfected:
		return 4
	}
	return 0
}

// Nights returns the last days with a snapshot, oldest first, for one workload
// or, if workload is 0, for all. zone is that of the reader and decides where a
// day ends.
func (s *Store) Nights(ctx context.Context, workload int64, days int, zone *time.Location) (map[int64][]Night, error) {
	// SQLite knows only today's offset. On the other side of a clock change it
	// can split a day in two, so it returns twice as many and the calendar
	// decides below.
	_, offset := time.Now().In(zone).Zone()
	rows, err := s.r.QueryContext(ctx,
		`WITH d AS (
			SELECT id, dense_rank() OVER (PARTITION BY workload_id ORDER BY (taken_at + ?1) / 86400 DESC) AS age
			FROM snapshots WHERE gone = 0 AND taken_at <= ?2 AND (?3 = 0 OR workload_id = ?3))
		 SELECT s.workload_id, s.id, s.taken_at, s.state, s.verdict,
			json_extract(s.stats, '$.churn'), json_extract(s.stats, '$.files'), s.gone,
			CASE WHEN s.verdict <> 'suspicious' THEN 0 ELSE (
				SELECT CASE WHEN count(*) = 0 THEN 2 WHEN sum(f.rule <> 'mass-deletion') = 0 THEN 1
				  WHEN sum(f.rule <> 'canary-file') = 0 THEN 3 ELSE 0 END
				FROM findings f JOIN snapshots o ON o.id = f.snapshot_id
				WHERE f.workload_id = s.workload_id AND f.kind = 'anomaly' AND f.status <> 'false_positive'
				  AND o.seq <= s.seq AND o.seq > coalesce((SELECT max(c.seq) FROM snapshots c
				    WHERE c.workload_id = s.workload_id AND c.verdict = 'clean' AND c.seq < s.seq), 0)) END
		 FROM d JOIN snapshots s ON s.id = d.id
		 WHERE d.age <= ?4 ORDER BY s.workload_id, s.taken_at, s.id`,
		offset, now()+day, workload, 2*days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]Night{}
	for rows.Next() {
		var wl, taken int64
		var cause int
		n := Night{Count: 1}
		if err := rows.Scan(&wl, &n.ID, &taken, &n.State, &n.Verdict, &n.Churn, &n.Files, &n.Gone, &cause); err != nil {
			return nil, err
		}
		n.Deletion, n.Told, n.Canary = cause == causeDeletion, cause == causeTold, cause == causeCanary
		n.TakenAt = time.Unix(taken, 0).UTC()
		n.day = n.TakenAt.In(zone).Format(time.DateOnly)
		list := out[wl]
		if last := len(list) - 1; last >= 0 && list[last].day == n.day {
			n.Count = list[last].Count + 1
			if list[last].rank() > n.rank() {
				list[last].Count = n.Count
			} else {
				list[last] = n
			}
			continue
		}
		out[wl] = append(list, n)
	}
	for wl, list := range out {
		out[wl] = list[max(0, len(list)-days):]
	}
	return out, rows.Err()
}

// SetWatch turns the check for missing backups of a workload on or off.
func (s *Store) SetWatch(ctx context.Context, id int64, on bool) error {
	res, err := s.w.ExecContext(ctx, `UPDATE workloads SET watch = ? WHERE id = ?`, b2i(on), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Drill is the last simulated attack on a workload, or its last read test.
type Drill struct {
	RanAt  time.Time       `json:"ran_at"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

// Drills returns the last drill per workload.
func (s *Store) Drills(ctx context.Context) (map[int64]Drill, error) {
	return s.tests(ctx, `SELECT workload_id, ran_at, result, error FROM drills`)
}

func (s *Store) tests(ctx context.Context, query string) (map[int64]Drill, error) {
	rows, err := s.r.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Drill{}
	for rows.Next() {
		var id, at int64
		var d Drill
		var res string
		if err := rows.Scan(&id, &at, &res, &d.Error); err != nil {
			return nil, err
		}
		d.RanAt, d.Result = unix(at), json.RawMessage(res)
		out[id] = d
	}
	return out, rows.Err()
}

// DueDrill returns a clean workload whose last drill is older than maxAge. It
// waits while the workload has scans to do.
func (s *Store) DueDrill(ctx context.Context, maxAge time.Duration, auto bool, asked []int64) (Workload, bool, error) {
	ids, err := json.Marshal(asked)
	if err != nil {
		return Workload{}, false, err
	}
	var id int64
	err = s.r.QueryRowContext(ctx,
		`SELECT w.id FROM workloads w JOIN snapshots h ON h.workload_id = w.id AND h.seq = w.head_seq
		 LEFT JOIN drills d ON d.workload_id = w.id
		 WHERE h.verdict = 'clean' AND (w.id IN (SELECT value FROM json_each(?)) OR ? AND w.auto_scan = 1
		   AND (d.ran_at IS NULL OR d.ran_at <= ?)
		   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0
		                   AND sn.state IN ('pending', 'scanning') AND sn.retry_at <= ?))
		 ORDER BY d.ran_at IS NOT NULL, d.ran_at, w.id LIMIT 1`, string(ids), auto, now()-int64(maxAge.Seconds()), now()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Workload{}, false, nil
	}
	if err != nil {
		return Workload{}, false, err
	}
	w, err := s.Workload(ctx, id)
	return w, err == nil, err
}

// SaveDrill stores the outcome of a drill.
func (s *Store) SaveDrill(ctx context.Context, workloadID int64, result any, errText string) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// The workload may have been deleted meanwhile.
	_, err = s.w.ExecContext(ctx,
		`INSERT INTO drills (workload_id, ran_at, result, error) SELECT id, ?, ?, ? FROM workloads WHERE id = ?
		 ON CONFLICT (workload_id) DO UPDATE SET ran_at = excluded.ran_at, result = excluded.result, error = excluded.error`,
		now(), string(raw), errText, workloadID)
	return err
}

// ForgetDrill makes a new drill due.
func (s *Store) ForgetDrill(ctx context.Context, workloadID int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM drills WHERE workload_id = ?`, workloadID)
	return err
}

// CountLiveFiles counts the files of the newest scanned snapshot.
func (s *Store) CountLiveFiles(ctx context.Context, workloadID int64) (n int, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT count(*) FROM file_versions v WHERE `+liveMatch, workloadID).Scan(&n)
	return n, err
}

// EachLiveFile calls fn for the files of the newest scanned snapshot, always
// in the same order.
func (s *Store) EachLiveFile(ctx context.Context, workloadID int64, fn func(i int, f StagedFile) error) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, mtime, content_id, token FROM file_versions v WHERE `+liveMatch+` ORDER BY path`, workloadID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		var f StagedFile
		if err := rows.Scan(&f.Path, &f.Size, &f.MTime, &f.ContentID, &f.Token); err != nil {
			return err
		}
		if err := fn(i, f); err != nil {
			return err
		}
	}
	return rows.Err()
}

// DropStage removes the staged files of one scan.
func (s *Store) DropStage(ctx context.Context, snapshotID int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, snapshotID)
	return err
}

// Record sums up the work of a period.
type Record struct {
	Days int `json:"days"`
	// Checked counts scanned snapshots, Files the files they hold and Read
	// those whose content was read.
	Checked int   `json:"checked"`
	Files   int64 `json:"files"`
	Read    int64 `json:"read"`
	// Alarms counts snapshots with a finding, FalseAlarms those of them whose
	// findings were all marked as false positives.
	Alarms      int `json:"alarms"`
	FalseAlarms int `json:"false_alarms"`
}

// RecordSince sums up the scans since a point in time, of all workloads if
// the ID is 0.
func (s *Store) RecordSince(ctx context.Context, workloadID int64, since time.Time) (Record, error) {
	r := Record{Days: int(time.Since(since).Hours()/24 + 0.5)}
	err := s.r.QueryRowContext(ctx,
		`SELECT count(*), coalesce(sum(json_extract(stats, '$.files')), 0), coalesce(sum(json_extract(stats, '$.analysed')), 0)
		 FROM snapshots WHERE state = 'scanned' AND scanned_at >= ?1 AND (?2 = 0 OR workload_id = ?2)`,
		since.Unix(), workloadID).Scan(&r.Checked, &r.Files, &r.Read)
	if err != nil {
		return r, err
	}
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*), coalesce(sum(open = 0), 0) FROM (
		   SELECT sum(f.status <> 'false_positive') AS open FROM findings f JOIN snapshots sn ON sn.id = f.snapshot_id
		   WHERE f.kind IN ('malware', 'ioc', 'anomaly') AND sn.scanned_at >= ?1 AND (?2 = 0 OR f.workload_id = ?2)
		   GROUP BY f.snapshot_id)`, since.Unix(), workloadID).Scan(&r.Alarms, &r.FalseAlarms)
	return r, err
}

// Incident describes what going back to the last clean snapshot means.
type Incident struct {
	// First is the oldest snapshot after the last clean one that is not
	// clean, which is where the trouble started.
	FirstID      int64     `json:"first_id"`
	FirstAt      time.Time `json:"first_at"`
	FirstVerdict string    `json:"first_verdict"`
	CleanID      *int64    `json:"clean_id"`
	// Affected counts files of the newest snapshot that look encrypted or
	// have an open finding.
	Affected int `json:"affected"`
	// Newer counts the other files that are not in the last clean snapshot
	// as they are now. A restore would lose them.
	Newer      int      `json:"newer"`
	NewerPaths []string `json:"newer_paths"`
	// Missing counts files of the last clean snapshot that are gone from the
	// newest one. A restore brings them back.
	Missing      int      `json:"missing"`
	MissingPaths []string `json:"missing_paths"`
}

// A flagged file counts only if its incident was not dismissed.
const affectedVersion = `((v.flags & 162 <> 0 AND v.incident > 0 AND EXISTS (SELECT 1 FROM findings f
	JOIN snapshots sn ON sn.id = f.snapshot_id WHERE sn.workload_id = v.workload_id AND sn.seq = v.incident
	AND f.kind = 'anomaly' AND f.status <> 'false_positive')) OR EXISTS (SELECT 1 FROM findings f WHERE f.file_version_id = v.id
	AND f.status <> 'false_positive' AND f.kind <> 'sensitive'))`

// Incident returns nil when the newest scanned snapshot is clean.
func (s *Store) Incident(ctx context.Context, w WorkloadSummary, paths int) (*Incident, error) {
	if w.LatestID == nil || (w.Verdict != VerdictInfected && w.Verdict != VerdictSuspicious) {
		return nil, nil
	}
	in := Incident{CleanID: w.LastCleanID, NewerPaths: []string{}, MissingPaths: []string{}}
	var clean int64
	if w.LastCleanID != nil {
		if err := s.r.QueryRowContext(ctx, `SELECT seq FROM snapshots WHERE id = ?`, *w.LastCleanID).Scan(&clean); err != nil {
			return nil, mapErr(err)
		}
	}
	// The trouble began after the last clean snapshot even if retention has
	// removed that one since.
	var at int64
	err := s.r.QueryRowContext(ctx,
		`SELECT id, taken_at, verdict FROM snapshots WHERE workload_id = ?1 AND verdict IN ('suspicious', 'infected')
		   AND seq > (SELECT coalesce(max(seq), 0) FROM snapshots WHERE workload_id = ?1 AND verdict = 'clean')
		 ORDER BY seq LIMIT 1`, w.ID).Scan(&in.FirstID, &at, &in.FirstVerdict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil // the verdict changed since w was read
	}
	if err != nil {
		return nil, mapErr(err)
	}
	in.FirstAt = unix(at)
	err = s.r.QueryRowContext(ctx,
		`SELECT coalesce(sum(`+affectedVersion+`), 0), coalesce(sum(v.first_seq > ? AND NOT `+affectedVersion+`), 0)
		 FROM file_versions v WHERE `+liveMatch, clean, w.ID).Scan(&in.Affected, &in.Newer)
	if err != nil || in.CleanID == nil || w.Kind != "files" {
		if in.CleanID == nil {
			in.Newer = 0
		}
		return &in, err
	}
	if in.NewerPaths, err = s.paths(ctx,
		`SELECT v.path FROM file_versions v WHERE `+liveMatch+` AND v.first_seq > ? AND NOT `+affectedVersion+`
		 ORDER BY v.path LIMIT ?`, w.ID, clean, paths); err != nil {
		return nil, err
	}
	const missing = ` FROM file_versions v WHERE v.workload_id = ?1 AND v.first_seq <= ?2 AND v.last_seq >= ?2
		AND NOT EXISTS (SELECT 1 FROM file_versions n WHERE n.workload_id = ?1 AND n.last_seq IS NULL AND n.path = v.path)`
	if err := s.r.QueryRowContext(ctx, `SELECT count(*)`+missing, w.ID, clean).Scan(&in.Missing); err != nil {
		return nil, err
	}
	in.MissingPaths, err = s.paths(ctx, `SELECT v.path`+missing+` ORDER BY v.path LIMIT ?3`, w.ID, clean, paths)
	return &in, err
}

func (s *Store) paths(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
