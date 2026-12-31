package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Finding kinds and statuses.
const (
	KindMalware   = "malware"
	KindIOC       = "ioc"
	KindAnomaly   = "anomaly"
	KindIndicator = "indicator"
	KindSensitive = "sensitive"

	StatusOpen          = "open"
	StatusAcknowledged  = "acknowledged"
	StatusFalsePositive = "false_positive"
)

// VerdictsKnown returns which of the given digests already have an engine
// verdict under the rule set that was reached after since.
func (s *Store) VerdictsKnown(ctx context.Context, ruleset string, since time.Time, shas []string) (map[string]bool, error) {
	known := map[string]bool{}
	for len(shas) > 0 {
		n := len(shas)
		if n > 500 {
			n = 500
		}
		args := make([]any, 0, n+2)
		args = append(args, ruleset, since.Unix())
		for _, h := range shas[:n] {
			args = append(args, h)
		}
		rows, err := s.r.QueryContext(ctx,
			`SELECT sha256 FROM content_verdicts WHERE complete = 1 AND ruleset = ? AND scanned_at >= ? AND sha256 IN (?`+
				strings.Repeat(", ?", n-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				return nil, err
			}
			known[h] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		shas = shas[n:]
	}
	return known, nil
}

// PutVerdicts records engine results. matches maps a digest to its JSON
// encoded match list ("[]" for clean content). Content in partial was not
// checked by every engine: its matches count, but it will be checked again.
func (s *Store) PutVerdicts(ctx context.Context, ruleset string, matches map[string]string, partial map[string]bool) error {
	if len(matches) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT OR REPLACE INTO content_verdicts (sha256, ruleset, matches, complete, scanned_at) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		n := now()
		// In the order of the index, so that each of its pages is changed once.
		for _, sha := range slices.Sorted(maps.Keys(matches)) {
			if _, err := stmt.ExecContext(ctx, sha, ruleset, matches[sha], !partial[sha], n); err != nil {
				return err
			}
		}
		return nil
	})
}

// ContentHit is a changed file of a running scan whose content matched a
// signature or a hash indicator.
type ContentHit struct {
	Path    string
	SHA256  string
	Matches string // JSON list of engine matches; empty for hash indicators
	Rule    string // hash list name
	Label   string // label of the hash inside the list
}

// StagedContentHits joins the files read by a scan with the verdict
// cache and the enabled hash lists.
func (s *Store) StagedContentHits(ctx context.Context, snapshotID int64, ruleset string) ([]ContentHit, error) {
	var out []ContentHit
	if ruleset != "" {
		rows, err := s.r.QueryContext(ctx,
			`SELECT s.path, s.sha256, cv.matches FROM stage_manifest s
			 JOIN content_verdicts cv ON cv.sha256 = s.sha256 AND cv.ruleset = ?
			 WHERE s.snapshot_id = ? AND s.sha256 <> '' AND cv.matches <> '[]'`, ruleset, snapshotID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var h ContentHit
			if err := rows.Scan(&h.Path, &h.SHA256, &h.Matches); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	rows, err := s.r.QueryContext(ctx,
		`SELECT s.path, s.sha256, r.name, i.label FROM stage_manifest s
		 JOIN ioc_hashes i ON i.sha256 = s.sha256
		 JOIN rules r ON r.id = i.rule_id AND r.enabled = 1
		 WHERE s.snapshot_id = ? AND s.sha256 <> ''`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h ContentHit
		if err := rows.Scan(&h.Path, &h.SHA256, &h.Rule, &h.Label); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

type Finding struct {
	ID           int64           `json:"id"`
	WorkloadID   int64           `json:"workload_id"`
	WorkloadName string          `json:"workload_name"`
	SnapshotID   int64           `json:"snapshot_id"`
	SnapshotTime time.Time       `json:"snapshot_time"`
	Kind         string          `json:"kind"`
	Severity     string          `json:"severity"`
	Engine       string          `json:"engine"`
	Rule         string          `json:"rule"`
	Path         string          `json:"path"`
	SHA256       string          `json:"sha256"`
	Detail       json.RawMessage `json:"detail"`
	Status       string          `json:"status"`
	StatusBy     string          `json:"status_by"`
	StatusAt     *time.Time      `json:"status_at"`
	CreatedAt    time.Time       `json:"created_at"`
	// FirstSeq and LastSeq bound the snapshots that contain the affected
	// file version; nil LastSeq means it is still present.
	FirstSeq *int64 `json:"first_seq"`
	LastSeq  *int64 `json:"last_seq"`
	// Evidence is set for findings of YARA, ClamAV and hash lists.
	Evidence *Evidence `json:"evidence"`
}

// Evidence is what else speaks for a signature finding. Without any of it the
// finding rests on one rule of one engine.
type Evidence struct {
	// Confirmed is set when a second source agrees.
	Confirmed bool `json:"confirmed"`
	// HashList is an enabled hash list that holds the content.
	HashList string `json:"hash_list"`
	// BothEngines is set when YARA and ClamAV both flagged the content.
	BothEngines bool `json:"both_engines"`
	// Unusual is set when the same backup has a finding about unusual changes.
	Unusual bool `json:"unusual"`
	// Flagged is the number of scanners at VirusTotal that flag the content,
	// when it was asked; three or more confirm a finding.
	Flagged int `json:"flagged"`
	// ReadAgain is when the file was last read again and a rule still matched.
	ReadAgain *time.Time `json:"read_again"`
}

// ConfirmingScanners is how many scanners at VirusTotal have to flag a file
// for that to count as a second source. One or two are often wrong.
const ConfirmingScanners = 3

// FindingFilter narrows a findings query. Zero values do not filter.
type FindingFilter struct {
	WorkloadID int64
	// Halves adds the other half of a virtual machine to WorkloadID.
	Halves     bool
	SnapshotID int64
	Kind       string
	Status     string
	Severity   string
	Query      string
	// ExcludeSensitive hides sensitive-data findings, which are an
	// inventory rather than alerts.
	ExcludeSensitive bool
	// Weak narrows to the matches of weak rules ("only") or leaves them out
	// ("none"). They are hints that change no verdict and raise no alert.
	Weak string
}

// weakMatch selects the matches of weak YARA rules: rules that only call
// something unusual, or that recognise a tool administrators use as well.
const weakMatch = `(f.kind = 'indicator' AND f.engine = 'yara')`

func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(c string, a ...any) { conds = append(conds, c); args = append(args, a...) }
	add("f.gone = 0")
	switch {
	case f.WorkloadID != 0 && f.Halves:
		add(`f.workload_id IN (SELECT t.id FROM workloads w JOIN workloads t ON t.source_id = w.source_id
			AND (t.id = w.id OR t.key = w.key || char(31) || 'files' OR w.key = t.key || char(31) || 'files')
			WHERE w.id = ?)`, f.WorkloadID)
	case f.WorkloadID != 0:
		add("f.workload_id = ?", f.WorkloadID)
	}
	if f.SnapshotID != 0 {
		add("f.snapshot_id = ?", f.SnapshotID)
	}
	if f.Kind != "" {
		add("f.kind = ?", f.Kind)
	}
	if f.Status != "" {
		add("f.status = ?", f.Status)
	}
	if f.Severity != "" {
		add("f.severity = ?", f.Severity)
	}
	if f.ExcludeSensitive {
		add("f.kind <> 'sensitive'")
	}
	switch f.Weak {
	case "only":
		add(weakMatch)
	case "none":
		add("NOT " + weakMatch)
	}
	if f.Query != "" {
		q := "%" + escapeLike(f.Query) + "%"
		add(`(f.path LIKE ? ESCAPE '\' OR f.rule LIKE ? ESCAPE '\' OR f.sha256 LIKE ? ESCAPE '\')`, q, q, q)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const findingSelect = `SELECT f.id, f.workload_id, w.name, f.snapshot_id, sn.taken_at, f.kind, f.severity,
	f.engine, f.rule, f.path, f.sha256, f.detail, f.status, f.status_by, f.status_at, f.created_at,
	v.first_seq, v.last_seq,
	coalesce((SELECT r.name FROM ioc_hashes i JOIN rules r ON r.id = i.rule_id AND r.enabled = 1
	          WHERE f.sha256 <> '' AND i.sha256 = f.sha256 LIMIT 1), ''),
	(SELECT count(DISTINCT o.engine) FROM findings o
	 WHERE f.sha256 <> '' AND o.sha256 = f.sha256 AND o.engine IN ('yara', 'clamav') AND o.kind = 'malware'),
	EXISTS (SELECT 1 FROM findings a WHERE a.snapshot_id = f.snapshot_id AND a.kind = 'anomaly' AND a.status <> 'false_positive'),
	f.recheck_at
	FROM findings f
	JOIN workloads w ON w.id = f.workload_id
	JOIN snapshots sn ON sn.id = f.snapshot_id
	LEFT JOIN file_versions v ON v.id = f.file_version_id`

func scanFinding(row interface{ Scan(...any) error }) (Finding, error) {
	var f Finding
	var taken, created int64
	var statusAt, first, last sql.NullInt64
	var detail string
	var ev Evidence
	var engines int
	var readAgain int64
	err := row.Scan(&f.ID, &f.WorkloadID, &f.WorkloadName, &f.SnapshotID, &taken, &f.Kind, &f.Severity,
		&f.Engine, &f.Rule, &f.Path, &f.SHA256, &detail, &f.Status, &f.StatusBy, &statusAt, &created,
		&first, &last, &ev.HashList, &engines, &ev.Unusual, &readAgain)
	if err != nil {
		return f, mapErr(err)
	}
	switch f.Engine {
	case "yara", "clamav", "hashlist":
		ev.BothEngines = engines > 1
		var vt struct {
			Flagged string `json:"vt_flagged"`
		}
		if json.Unmarshal([]byte(detail), &vt) == nil {
			ev.Flagged, _ = strconv.Atoi(vt.Flagged)
		}
		ev.Confirmed = ev.HashList != "" || ev.BothEngines || ev.Unusual || ev.Flagged >= ConfirmingScanners
		if readAgain > 0 {
			t := unix(readAgain)
			ev.ReadAgain = &t
		}
		f.Evidence = &ev
	}
	f.SnapshotTime, f.CreatedAt, f.StatusAt = unix(taken), unix(created), nullUnix(statusAt)
	f.Detail = json.RawMessage(detail)
	if first.Valid {
		f.FirstSeq = &first.Int64
	}
	if last.Valid {
		f.LastSeq = &last.Int64
	}
	return f, nil
}

// Findings lists findings, most severe and newest first.
func (s *Store) Findings(ctx context.Context, filter FindingFilter, p Page) ([]Finding, int, error) {
	where, args := filter.where()
	var total int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM findings f`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := p.norm(50, 500)
	rows, err := s.r.QueryContext(ctx, findingSelect+where+
		` ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
		                           WHEN 'low' THEN 3 ELSE 4 END, f.created_at DESC, f.id DESC
		  LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

func (s *Store) Finding(ctx context.Context, id int64) (Finding, error) {
	return scanFinding(s.r.QueryRowContext(ctx, findingSelect+` WHERE f.id = ?`, id))
}

// SetFindingStatus triages a finding and refreshes the verdicts it feeds.
// With sameRule the status applies to every finding of the workload that
// shares the engine and rule, which is how a noisy rule is silenced once.
func (s *Store) SetFindingStatus(ctx context.Context, id int64, status, by string, sameRule bool) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		var workloadID int64
		var engine, rule string
		if err := tx.QueryRowContext(ctx,
			`SELECT workload_id, engine, rule FROM findings WHERE id = ?`, id).
			Scan(&workloadID, &engine, &rule); err != nil {
			return err
		}
		var err error
		if sameRule {
			_, err = tx.ExecContext(ctx,
				`UPDATE findings SET status = ?, status_by = ?, status_at = ?
				 WHERE workload_id = ? AND engine = ? AND rule = ?`,
				status, by, now(), workloadID, engine, rule)
		} else {
			_, err = tx.ExecContext(ctx,
				`UPDATE findings SET status = ?, status_by = ?, status_at = ? WHERE id = ?`,
				status, by, now(), id)
		}
		if err != nil {
			return err
		}
		return recomputeVerdicts(ctx, tx, workloadID)
	}))
}

// AddFindings stores findings discovered outside a scan (retro hunts and
// rule set changes) against existing file versions and refreshes verdicts.
// A finding is skipped when the same engine and rule already flagged the
// same file version.
func (s *Store) AddFindings(ctx context.Context, items []VersionFinding) (int, error) {
	added := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		touched := map[int64]struct{}{}
		// The newest backup of each machine that got a finding of malware.
		newest := map[int64][2]int64{} // workload -> seq, snapshot
		n := now()
		for _, it := range items {
			var workloadID, firstSeq int64
			var path, sha string
			err := tx.QueryRowContext(ctx,
				`SELECT workload_id, first_seq, path, sha256 FROM file_versions WHERE id = ?`,
				it.FileVersionID).Scan(&workloadID, &firstSeq, &path, &sha)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			var dup int
			if err := tx.QueryRowContext(ctx,
				`SELECT count(*) FROM findings WHERE file_version_id = ? AND engine = ? AND rule = ?`,
				it.FileVersionID, it.Engine, it.Rule).Scan(&dup); err != nil {
				return err
			}
			if dup > 0 {
				continue
			}
			var snapshotID int64
			if err := tx.QueryRowContext(ctx,
				`SELECT id FROM snapshots WHERE workload_id = ? AND seq = ?`, workloadID, firstSeq).
				Scan(&snapshotID); err != nil {
				return err
			}
			detail, err := json.Marshal(it.Detail)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO findings (workload_id, snapshot_id, file_version_id, kind, severity, engine,
				                       rule, path, sha256, detail, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				workloadID, snapshotID, it.FileVersionID, it.Kind, it.Severity, it.Engine, it.Rule,
				path, sha, string(detail), n); err != nil {
				return err
			}
			added++
			touched[workloadID] = struct{}{}
			if (it.Kind == KindMalware || it.Kind == KindIOC) && firstSeq >= newest[workloadID][0] {
				newest[workloadID] = [2]int64{firstSeq, snapshotID}
			}
		}
		if err := applyHeld(ctx, tx, 0); err != nil {
			return err
		}
		for id := range touched {
			if err := recomputeVerdicts(ctx, tx, id); err != nil {
				return err
			}
		}
		// A hash list may have reached content that the list of known files had settled.
		if err := applyKnownFiles(ctx, tx, 0); err != nil {
			return err
		}
		// Malware that turns up in a backup scanned long ago is news as well:
		// one message per machine, unless the finding was ruled out at once.
		for _, at := range newest {
			if err := alertLater(ctx, tx, at[1]); err != nil {
				return err
			}
		}
		return nil
	})
	return added, err
}

// alertLater has the alert loop report a scanned snapshot again, if it holds
// an open finding of malware.
func alertLater(ctx context.Context, tx *sql.Tx, snapshotID int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE snapshots SET alert = 'verdict' WHERE id = ? AND alert = '' AND state = 'scanned' AND EXISTS (
		   SELECT 1 FROM findings f WHERE f.snapshot_id = snapshots.id AND f.status = 'open' AND f.kind IN ('malware', 'ioc'))`,
		snapshotID)
	return err
}

// VersionFinding is a finding against an already indexed file version.
type VersionFinding struct {
	FileVersionID int64
	Kind          string
	Severity      string
	Engine        string
	Rule          string
	Detail        any
}

// BrokenDump is a database dump or database file that is not whole.
type BrokenDump struct {
	FindingID  int64
	SnapshotID int64
	Workload   string
	Path       string
}

// BrokenDumps returns the open findings since about databases and dumps that
// are not whole, oldest first.
func (s *Store) BrokenDumps(ctx context.Context, since time.Time) ([]BrokenDump, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT f.id, f.snapshot_id, w.name, f.path FROM findings f JOIN workloads w ON w.id = f.workload_id
		 WHERE f.status = 'open' AND f.gone = 0 AND f.engine = ? AND f.severity = 'high' AND f.created_at >= ?
		 ORDER BY f.id LIMIT 500`, EngineIntegrity, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BrokenDump
	for rows.Next() {
		var d BrokenDump
		if err := rows.Scan(&d.FindingID, &d.SnapshotID, &d.Workload, &d.Path); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
