package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// WorkloadSummary is a workload with the state an operator cares about.
type WorkloadSummary struct {
	Workload
	SourceName string `json:"source_name"`
	SourceKind string `json:"source_kind"`
	Snapshots  int    `json:"snapshots"`
	Pending    int    `json:"pending"`  // waiting or being scanned
	Scanning   int    `json:"scanning"` // the ones of Pending that are read now
	Failed     int    `json:"failed"`
	// Verdict is the verdict of the newest scanned snapshot.
	Verdict string `json:"verdict"`
	// Unscanned is set when a newer snapshot exists that failed or was
	// skipped, so that Verdict is not the last word on the workload.
	Unscanned   *Unscanned `json:"unscanned"`
	LatestID    *int64     `json:"latest_id"`
	LatestAt    *time.Time `json:"latest_at"`
	LastCleanID *int64     `json:"last_clean_id"`
	LastCleanAt *time.Time `json:"last_clean_at"`
	// LastCleanUntil is when the repository will probably remove the last
	// clean snapshot. It is set only while the newest one is bad and earlier
	// removals tell how long snapshots are kept.
	LastCleanUntil *time.Time `json:"last_clean_until"`
	// Deletion is set when the verdict is about files that disappeared, and
	// not about encryption.
	Deletion bool `json:"deletion"`
	// Told is set when the verdict rests on a report from outside alone.
	Told bool `json:"told"`
	// Canary is set when the verdict is about canary files alone.
	Canary       bool `json:"canary"`
	OpenFindings int  `json:"open_findings"`
	// Recent holds the verdicts of the newest scanned snapshots, oldest
	// first, for the timeline strip.
	Recent []string `json:"recent"`
	Freshness
	Drill    *Drill `json:"drill"`
	ReadTest *Drill `json:"read_test"`
	// Size is set once enough backups tell what size is usual.
	Size *SizeTrend `json:"size"`
	// Reported is set while somebody outside calls the machine compromised.
	Reported *Reported `json:"reported"`
	// TwinID is the other half of a virtual machine: its disks compared by
	// block for the one that holds its files, and the other way round.
	TwinID *int64 `json:"twin_id"`
	// Coverage tells which engines have seen the files of the newest backup.
	// It is nil for disk images, whose blocks no engine gets.
	Coverage *Coverage `json:"coverage"`
}

// Unscanned is a snapshot that has no verdict.
type Unscanned struct {
	ID      int64     `json:"id"`
	TakenAt time.Time `json:"taken_at"`
	State   string    `json:"state"`
	Error   string    `json:"error"`
}

const workloadSummarySelect = `
SELECT w.id, w.source_id, w.key, w.name, w.kind, w.head_seq, w.holds_malware, w.auto_scan, so.name, so.kind,
  (SELECT count(*) FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0),
  (SELECT count(*) FROM snapshots sn WHERE sn.workload_id = w.id AND sn.state IN ('pending', 'scanning') AND sn.gone = 0),
  (SELECT count(*) FROM snapshots sn WHERE sn.workload_id = w.id AND sn.state = 'scanning' AND sn.gone = 0),
  (SELECT count(*) FROM snapshots sn WHERE sn.workload_id = w.id AND sn.state = 'failed' AND sn.gone = 0),
  coalesce(h.verdict, 'unknown'), h.id, h.taken_at,
  (SELECT sn.id FROM snapshots sn WHERE sn.workload_id = w.id AND sn.verdict = 'clean' AND sn.seq IS NOT NULL AND sn.gone = 0
     ORDER BY sn.seq DESC LIMIT 1),
  (SELECT sn.taken_at FROM snapshots sn WHERE sn.workload_id = w.id AND sn.verdict = 'clean' AND sn.seq IS NOT NULL AND sn.gone = 0
     ORDER BY sn.seq DESC LIMIT 1),
  (SELECT count(*) FROM findings f WHERE f.workload_id = w.id AND f.status = 'open' AND f.gone = 0 AND f.kind <> 'sensitive' AND NOT ` + weakMatch + `),
  coalesce((SELECT group_concat(verdict) FROM (
     SELECT sn.verdict FROM snapshots sn WHERE sn.workload_id = w.id AND sn.seq IS NOT NULL AND sn.gone = 0
       AND sn.seq > w.head_seq - 30 ORDER BY sn.seq)), ''),
  u.id, u.taken_at, u.state, u.error,
  (SELECT CASE WHEN count(*) = 0 THEN 2 WHEN sum(f.rule <> 'mass-deletion') = 0 THEN 1
     WHEN sum(f.rule <> 'canary-file') = 0 THEN 3 ELSE 0 END
   FROM findings f JOIN snapshots sn ON sn.id = f.snapshot_id
   WHERE f.workload_id = w.id AND f.kind = 'anomaly' AND f.status <> 'false_positive' AND f.gone = 0
     AND sn.seq > coalesce((SELECT max(c.seq) FROM snapshots c WHERE c.workload_id = w.id AND c.verdict = 'clean'), 0)),
  (SELECT t.id FROM workloads t WHERE t.source_id = w.source_id
     AND (t.key = w.key || char(31) || 'files' OR w.key = t.key || char(31) || 'files'))
FROM workloads w JOIN sources so ON so.id = w.source_id
LEFT JOIN snapshots h ON h.workload_id = w.id AND h.seq = (SELECT max(sn.seq) FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0)
LEFT JOIN snapshots u ON u.id = (
  SELECT sn.id FROM snapshots sn WHERE sn.workload_id = w.id AND sn.gone = 0 AND sn.state IN ('failed', 'skipped')
    AND (h.id IS NULL OR sn.taken_at > h.taken_at OR (sn.state = 'skipped' AND sn.id > h.id))
    AND sn.error <> 'older than the configured backfill window'
  ORDER BY sn.discovered_at DESC, sn.taken_at DESC LIMIT 1)`

func scanWorkloadSummary(row interface{ Scan(...any) error }) (WorkloadSummary, error) {
	var w WorkloadSummary
	var latestID, latestAt, cleanID, cleanAt sql.NullInt64
	var recent string
	var openID, openAt sql.NullInt64
	var openState, openError sql.NullString
	var cause int
	var twin sql.NullInt64
	err := row.Scan(&w.ID, &w.SourceID, &w.Key, &w.Name, &w.Kind, &w.HeadSeq, &w.HoldsMalware, &w.Auto, &w.SourceName, &w.SourceKind,
		&w.Snapshots, &w.Pending, &w.Scanning, &w.Failed, &w.Verdict, &latestID, &latestAt, &cleanID, &cleanAt,
		&w.OpenFindings, &recent, &openID, &openAt, &openState, &openError, &cause, &twin)
	if err != nil {
		return w, mapErr(err)
	}
	w.Deletion = cause == causeDeletion && w.Verdict == VerdictSuspicious
	w.Told = cause == causeTold && w.Verdict == VerdictSuspicious
	w.Canary = cause == causeCanary && w.Verdict == VerdictSuspicious
	if openID.Valid {
		w.Unscanned = &Unscanned{ID: openID.Int64, TakenAt: unix(openAt.Int64), State: openState.String, Error: openError.String}
	}
	if twin.Valid {
		w.TwinID = &twin.Int64
	}
	if latestID.Valid {
		w.LatestID = &latestID.Int64
	}
	if cleanID.Valid {
		w.LastCleanID = &cleanID.Int64
	}
	w.LatestAt, w.LastCleanAt = nullUnix(latestAt), nullUnix(cleanAt)
	w.Recent = []string{}
	if recent != "" {
		w.Recent = strings.Split(recent, ",")
	}
	return w, nil
}

// inBackups tells whether a workload w still has a backup in its source. One
// without any is not shown; it is back when one of its backups is.
const inBackups = `EXISTS (SELECT 1 FROM snapshots p WHERE p.workload_id = w.id AND p.gone = 0)`

// Machines lists the workloads that still have a backup in their source.
func (s *Store) Machines(ctx context.Context, sourceID int64) ([]WorkloadSummary, error) {
	list, err := s.WorkloadSummaries(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	coverage, err := s.recentCoverage(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if c, ok := coverage[list[i].ID]; ok {
			list[i].Coverage = &c
		}
	}
	return slices.DeleteFunc(list, func(w WorkloadSummary) bool { return w.Snapshots == 0 }), nil
}

// WorkloadSummaries lists all workloads, the ones needing attention first.
func (s *Store) WorkloadSummaries(ctx context.Context, sourceID int64) ([]WorkloadSummary, error) {
	q := workloadSummarySelect
	var args []any
	if sourceID != 0 {
		q += ` WHERE w.source_id = ?`
		args = append(args, sourceID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY so.name, w.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WorkloadSummary{}
	for rows.Next() {
		w, err := scanWorkloadSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, s.annotate(ctx, out)
}

func (s *Store) WorkloadSummary(ctx context.Context, id int64) (WorkloadSummary, error) {
	w, err := scanWorkloadSummary(s.r.QueryRowContext(ctx, workloadSummarySelect+` WHERE w.id = ?`, id))
	if err != nil {
		return w, err
	}
	list := []WorkloadSummary{w}
	err = s.annotate(ctx, list)
	return list[0], err
}

// annotate adds what is not part of the main query.
func (s *Store) annotate(ctx context.Context, list []WorkloadSummary) error {
	fresh, err := s.Freshness(ctx)
	if err != nil {
		return err
	}
	drills, err := s.Drills(ctx)
	if err != nil {
		return err
	}
	reads, err := s.ReadTests(ctx)
	if err != nil {
		return err
	}
	reported, err := s.reported(ctx)
	if err != nil {
		return err
	}
	sizes, err := s.SizeTrends(ctx)
	if err != nil {
		return err
	}
	for i := range list {
		list[i].Reported = reported[list[i].ID]
		if t, ok := sizes[list[i].ID]; ok {
			list[i].Size = &t
		}
		if t, ok := reads[list[i].ID]; ok {
			list[i].ReadTest = &t
		}
		list[i].Freshness = fresh[list[i].ID]
		if d, ok := drills[list[i].ID]; ok {
			list[i].Drill = &d
		}
	}
	return s.addExpiry(ctx, list)
}

// Overview is the dashboard aggregate.
type Overview struct {
	Sources      int            `json:"sources"`
	SourceErrors int            `json:"source_errors"`
	Workloads    int            `json:"workloads"`
	Verdicts     map[string]int `json:"verdicts"` // newest verdict per workload
	Snapshots    int            `json:"snapshots"`
	Scanned      int            `json:"scanned"`
	Pending      int            `json:"pending"`
	Scanning     int            `json:"scanning"`
	// Held counts the pending ones that wait for the schedule or for somebody
	// to ask.
	Held           int            `json:"held"`
	Failed         int            `json:"failed"`
	OpenFindings   map[string]int `json:"open_findings"` // by severity
	FilesIndexed   int64          `json:"files_indexed"`
	LastScanAt     *time.Time     `json:"last_scan_at"`
	SensitiveFiles int            `json:"sensitive_files"`
}

func (s *Store) Overview(ctx context.Context) (Overview, error) {
	o := Overview{Verdicts: map[string]int{}, OpenFindings: map[string]int{}}
	var last sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM sources),
		(SELECT count(*) FROM sources WHERE last_error <> '' AND enabled = 1),
		(SELECT count(*) FROM workloads w WHERE `+inBackups+`),
		(SELECT count(*) FROM snapshots WHERE gone = 0),
		(SELECT count(*) FROM snapshots WHERE state = 'scanned' AND gone = 0),
		(SELECT count(*) FROM snapshots WHERE state = 'pending' AND gone = 0),
		(SELECT count(*) FROM snapshots WHERE state = 'scanning'),
		(SELECT count(*) FROM snapshots WHERE state = 'failed' AND gone = 0),
		(SELECT count(*) FROM file_versions WHERE last_seq IS NULL AND workload_id IN (SELECT w.id FROM workloads w WHERE `+inBackups+`)),
		(SELECT max(scanned_at) FROM snapshots),
		(SELECT count(DISTINCT file_version_id) FROM findings WHERE kind = 'sensitive' AND status = 'open' AND gone = 0)`).
		Scan(&o.Sources, &o.SourceErrors, &o.Workloads, &o.Snapshots, &o.Scanned, &o.Pending, &o.Scanning,
			&o.Failed, &o.FilesIndexed, &last, &o.SensitiveFiles)
	if err != nil {
		return o, err
	}
	o.LastScanAt = nullUnix(last)

	rows, err := s.r.QueryContext(ctx,
		`SELECT coalesce((SELECT sn.verdict FROM snapshots sn WHERE sn.workload_id = w.id AND sn.seq IS NOT NULL AND sn.gone = 0
		                  ORDER BY sn.seq DESC LIMIT 1), 'unknown') v, count(*) FROM workloads w WHERE `+inBackups+` GROUP BY v`)
	if err != nil {
		return o, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return o, err
		}
		o.Verdicts[v] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return o, err
	}

	rows, err = s.r.QueryContext(ctx,
		`SELECT severity, count(*) FROM findings f WHERE status = 'open' AND gone = 0 AND kind <> 'sensitive' AND NOT `+weakMatch+` GROUP BY severity`)
	if err != nil {
		return o, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return o, err
		}
		o.OpenFindings[sev] = n
	}
	return o, rows.Err()
}

// Activity is a recently scanned snapshot for the dashboard feed.
type Activity struct {
	SnapshotID   int64           `json:"snapshot_id"`
	WorkloadID   int64           `json:"workload_id"`
	WorkloadName string          `json:"workload_name"`
	TakenAt      time.Time       `json:"taken_at"`
	ScannedAt    *time.Time      `json:"scanned_at"`
	State        string          `json:"state"`
	Verdict      string          `json:"verdict"`
	Score        float64         `json:"score"`
	Stats        json.RawMessage `json:"stats"`
	Error        string          `json:"error"`
}

func (s *Store) RecentActivity(ctx context.Context, limit int) ([]Activity, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT sn.id, sn.workload_id, w.name, sn.taken_at, sn.scanned_at, sn.state, sn.verdict, sn.score,
		        sn.stats, sn.error
		 FROM snapshots sn JOIN workloads w ON w.id = sn.workload_id
		 WHERE sn.gone = 0 AND sn.state IN ('scanned', 'failed', 'scanning')
		 ORDER BY coalesce(sn.scanned_at, sn.discovered_at) DESC, sn.taken_at DESC, sn.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var taken int64
		var scanned sql.NullInt64
		var stats string
		if err := rows.Scan(&a.SnapshotID, &a.WorkloadID, &a.WorkloadName, &taken, &scanned, &a.State,
			&a.Verdict, &a.Score, &stats, &a.Error); err != nil {
			return nil, err
		}
		a.TakenAt, a.ScannedAt, a.Stats = unix(taken), nullUnix(scanned), json.RawMessage(stats)
		out = append(out, a)
	}
	return out, rows.Err()
}

// FileVersion is an indexed version of a file.
type FileVersion struct {
	ID         int64      `json:"id"`
	WorkloadID int64      `json:"workload_id"`
	Workload   string     `json:"workload_name,omitempty"`
	Path       string     `json:"path"`
	Size       int64      `json:"size"`
	MTime      *time.Time `json:"mtime"`
	SHA256     string     `json:"sha256"`
	Entropy    float64    `json:"entropy"`
	HighFrac   float64    `json:"high_frac"`
	Type       string     `json:"type"`
	Flags      int        `json:"flags"`
	FirstSeq   int64      `json:"first_seq"`
	LastSeq    *int64     `json:"last_seq"`
	FirstSeen  *time.Time `json:"first_seen,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	// Change is set in change listings: added, modified or removed.
	Change string `json:"change,omitempty"`
}

func scanVersion(row interface{ Scan(...any) error }, extra ...any) (FileVersion, error) {
	var v FileVersion
	var mtime int64
	var last sql.NullInt64
	dest := append([]any{&v.ID, &v.WorkloadID, &v.Path, &v.Size, &mtime, &v.SHA256, &v.Entropy, &v.HighFrac,
		&v.Type, &v.Flags, &v.FirstSeq, &last}, extra...)
	if err := row.Scan(dest...); err != nil {
		return v, err
	}
	if mtime != 0 {
		t := time.Unix(0, mtime).UTC()
		v.MTime = &t
	}
	if last.Valid {
		v.LastSeq = &last.Int64
	}
	return v, nil
}

const versionCols = `v.id, v.workload_id, v.path, v.size, v.mtime, v.sha256, v.entropy, v.high_frac, v.ftype,
	v.flags, v.first_seq, v.last_seq`

// SnapshotChanges lists what a snapshot changed against its predecessor.
// kind is "added" (new and modified content), "removed", "encrypted" or ""
// for all.
func (s *Store) SnapshotChanges(ctx context.Context, sn Snapshot, kind, query string, p Page) ([]FileVersion, int, error) {
	if sn.Seq == nil {
		return []FileVersion{}, 0, nil
	}
	seq := *sn.Seq
	var conds []string
	args := []any{sn.WorkloadID}
	switch kind {
	case "added":
		conds = append(conds, "v.first_seq = ?")
		args = append(args, seq)
	case "encrypted":
		conds = append(conds, "v.first_seq = ? AND v.flags & 2 <> 0")
		args = append(args, seq)
	case "removed":
		conds = append(conds, "v.last_seq = ?")
		args = append(args, seq-1)
	default:
		conds = append(conds, "(v.first_seq = ? OR v.last_seq = ?)")
		args = append(args, seq, seq-1)
	}
	if query != "" {
		conds = append(conds, `v.path LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(query)+"%")
	}
	where := ` FROM file_versions v WHERE v.workload_id = ? AND ` + strings.Join(conds, " AND ")
	var total int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := p.norm(100, 1000)
	rows, err := s.r.QueryContext(ctx, `SELECT `+versionCols+where+
		` ORDER BY (v.flags & 2) DESC, v.path LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []FileVersion{}
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, 0, err
		}
		v.Change = "removed"
		if v.FirstSeq == seq {
			v.Change = "added"
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	// A path that both ends and starts at this snapshot was modified.
	if kind == "" || kind == "added" {
		for i := range out {
			if out[i].Change != "added" {
				continue
			}
			var n int
			if err := s.r.QueryRowContext(ctx,
				`SELECT count(*) FROM file_versions WHERE workload_id = ? AND path = ? AND last_seq = ?`,
				sn.WorkloadID, out[i].Path, seq-1).Scan(&n); err != nil {
				return nil, 0, err
			}
			if n > 0 {
				out[i].Change = "modified"
			}
		}
	}
	return out, total, nil
}

// SearchFiles finds file versions by path fragment or SHA-256 across all
// workloads, newest version first.
func (s *Store) SearchFiles(ctx context.Context, query string, workloadID int64, p Page) ([]FileVersion, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return []FileVersion{}, nil
	}
	var cond string
	var args []any
	if sha256Hex.MatchString(query) {
		cond, args = "v.sha256 = ?", []any{strings.ToLower(query)}
	} else {
		cond, args = `v.path LIKE ? ESCAPE '\'`, []any{"%" + escapeLike(query) + "%"}
	}
	if workloadID != 0 {
		cond += " AND v.workload_id = ?"
		args = append(args, workloadID)
	}
	limit, offset := p.norm(100, 500)
	rows, err := s.r.QueryContext(ctx,
		`SELECT `+versionCols+`, w.name,
		   (SELECT taken_at FROM snapshots sn WHERE sn.workload_id = v.workload_id AND sn.seq = v.first_seq),
		   (SELECT taken_at FROM snapshots sn WHERE sn.workload_id = v.workload_id AND sn.seq = v.last_seq)
		 FROM file_versions v JOIN workloads w ON w.id = v.workload_id
		 WHERE `+inBackups+` AND `+cond+` ORDER BY v.path, v.workload_id, v.first_seq DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FileVersion{}
	for rows.Next() {
		var name string
		var first, last sql.NullInt64
		v, err := scanVersion(rows, &name, &first, &last)
		if err != nil {
			return nil, err
		}
		v.Workload, v.FirstSeen, v.LastSeen = name, nullUnix(first), nullUnix(last)
		out = append(out, v)
	}
	return out, rows.Err()
}

// SnapshotBySeq resolves a workload's snapshot by its sequence number.
func (s *Store) SnapshotBySeq(ctx context.Context, workloadID, seq int64) (Snapshot, error) {
	return scanSnapshot(s.r.QueryRowContext(ctx,
		`SELECT `+snapshotCols+` FROM snapshots WHERE workload_id = ? AND seq = ?`, workloadID, seq))
}

// Channel is a notification destination. Config is sealed.
type Channel struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Config      []byte    `json:"-"`
	MinSeverity string    `json:"min_severity"`
	Enabled     bool      `json:"enabled"`
	LastError   string    `json:"last_error"`
	CreatedAt   time.Time `json:"created_at"`
	// LastOKAt is when the destination last accepted a message.
	LastOKAt *time.Time `json:"last_ok_at"`
	// Report is "", weekly or monthly.
	Report     string    `json:"report"`
	ReportFrom time.Time `json:"-"`
}

const channelCols = `id, name, kind, config, min_severity, enabled, last_error, created_at, last_ok_at, report, report_from`

func scanChannel(row interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var created, from int64
	var okAt sql.NullInt64
	err := row.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.MinSeverity, &c.Enabled, &c.LastError, &created,
		&okAt, &c.Report, &from)
	c.CreatedAt, c.LastOKAt, c.ReportFrom = unix(created), nullUnix(okAt), unix(from)
	return c, mapErr(err)
}

func (s *Store) Channels(ctx context.Context) ([]Channel, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+channelCols+` FROM channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Channel{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Channel(ctx context.Context, id int64) (Channel, error) {
	return scanChannel(s.r.QueryRowContext(ctx, `SELECT `+channelCols+` FROM channels WHERE id = ?`, id))
}

func (s *Store) CreateChannel(ctx context.Context, c Channel) (int64, error) {
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO channels (name, kind, config, min_severity, enabled, created_at, report, report_from)
		 VALUES (?, ?, x'', ?, ?, ?, ?, ?)`,
		c.Name, c.Kind, c.MinSeverity, b2i(c.Enabled), now(), c.Report, now())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.LastInsertId()
}

func (s *Store) UpdateChannel(ctx context.Context, c Channel) error {
	res, err := s.w.ExecContext(ctx,
		`UPDATE channels SET name = ?, min_severity = ?, enabled = ?,
		   report_from = CASE WHEN report = ? THEN report_from ELSE ? END, report = ? WHERE id = ?`,
		c.Name, c.MinSeverity, b2i(c.Enabled), c.Report, now(), c.Report, c.ID)
	if err != nil {
		return mapErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ForgetChannelResult is called when a channel was changed: earlier messages
// say nothing about the new settings.
func (s *Store) ForgetChannelResult(ctx context.Context, id int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE channels SET last_error = '', last_ok_at = NULL, failing_since = 0 WHERE id = ?`, id)
	return err
}

func (s *Store) SetChannelConfig(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.w.ExecContext(ctx, `UPDATE channels SET config = ? WHERE id = ?`, sealed, id)
	return err
}

// SetChannelResult records whether the destination accepted a message.
func (s *Store) SetChannelResult(ctx context.Context, id int64, errText string) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE channels SET last_error = ?1, last_ok_at = CASE WHEN ?1 = '' THEN ?2 ELSE last_ok_at END,
		   failing_since = CASE WHEN ?1 = '' THEN 0 WHEN failing_since = 0 THEN ?2 ELSE failing_since END WHERE id = ?3`,
		errText, now(), id)
	return err
}

func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DueSources returns enabled sources whose sync interval has elapsed. A source
// that failed is tried again after five minutes, because its scans wait for it.
func (s *Store) DueSources(ctx context.Context) ([]Source, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT `+sourceCols+` FROM sources
		 WHERE enabled = 1 AND (last_sync_at IS NULL OR last_sync_at +
		   CASE WHEN last_error = '' THEN interval_sec ELSE min(interval_sec, 300) END <= ?)`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		src, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}
