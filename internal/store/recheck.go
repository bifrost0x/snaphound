package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// What the status_by of a finding says when no person ruled it out.
const (
	// HeldBy: the machine keeps malware on purpose.
	HeldBy = "machine holds malware on purpose"
	// NoMatchBy: the file was read again and no rule matches it any more.
	NoMatchBy = "recheck: today's rules no longer match"
	// VirusTotalBy marks a finding that was ruled out because VirusTotal has
	// known its file for a while and no scanner there flags it.
	VirusTotalBy = "virustotal: known for a month or more, flagged by no scanner"
)

// signatureEngines are the engines whose findings rest on what a file holds.
const signatureEngines = `('yara', 'clamav', 'hashlist', 'hunt')`

// SetHoldsMalware marks a machine as keeping malware on purpose, or takes the
// mark away. Its signature findings are ruled out while it is set; findings
// about unusual changes and canary files count as before.
func (s *Store) SetHoldsMalware(ctx context.Context, workloadID int64, on bool) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE workloads SET holds_malware = ? WHERE id = ?`, on, workloadID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return settle(ctx, tx, workloadID)
	}))
}

// settle brings the findings of a workload in line with what rules them out
// without a person: the mark of the machine and the list of known files. It
// refreshes the verdicts.
func settle(ctx context.Context, tx *sql.Tx, workloadID int64) error {
	if err := applyHeld(ctx, tx, workloadID); err != nil {
		return err
	}
	if err := applyKnownFiles(ctx, tx, workloadID); err != nil {
		return err
	}
	return recomputeVerdicts(ctx, tx, workloadID)
}

// applyHeld rules out the signature findings of machines that hold malware on
// purpose and opens the ones of machines that lost the mark. It leaves the
// verdicts to the caller. workloadID 0 means all workloads.
func applyHeld(ctx context.Context, tx *sql.Tx, workloadID int64) error {
	scope, args := "", []any{}
	if workloadID != 0 {
		scope, args = " AND workload_id = ?", []any{workloadID}
	}
	held := `workload_id IN (SELECT id FROM workloads WHERE holds_malware = 1)`
	if _, err := tx.ExecContext(ctx,
		`UPDATE findings SET status = ?, status_by = '', status_at = NULL
		 WHERE status = ? AND status_by = ? AND NOT `+held+scope,
		append([]any{StatusOpen, StatusFalsePositive, HeldBy}, args...)...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`UPDATE findings SET status = ?, status_by = ?, status_at = ?
		 WHERE status <> ? AND engine IN `+signatureEngines+` AND `+held+scope,
		append([]any{StatusFalsePositive, HeldBy, now(), StatusFalsePositive}, args...)...)
	return err
}

// RecheckItem is a signature finding whose file is to be read again.
type RecheckItem struct {
	ID         int64
	WorkloadID int64
	Engine     string
	Rule       string
	Path       string
	SHA256     string
	Size       int64
	FirstSeq   int64
	LastSeq    *int64
}

// Results of reading the file of a finding again.
const (
	RecheckUnread  = iota // the file could not be read or checked
	RecheckMatched        // a rule still matches
	RecheckGone           // every engine saw the file and none matches
	RecheckWeak           // its own rule matches and only calls the file unusual today
	RecheckStrong         // its own rule matches and calls the file malware today
)

// RecheckDue lists findings of YARA and ClamAV that have not been read again
// under the rule set: the ones that count, and the ones an earlier reading
// ruled out. The order is random, so that findings whose backup does not
// answer cannot keep the others waiting.
func (s *Store) RecheckDue(ctx context.Context, set string, limit int) ([]RecheckItem, error) {
	return s.recheckItems(ctx, `f.gone = 0 AND f.recheck_set <> ? AND (f.status <> ? OR f.status_by = ?) ORDER BY random() LIMIT ?`,
		set, StatusFalsePositive, NoMatchBy, limit)
}

// RecheckItems lists the given findings as far as they have a file to read
// again: findings of YARA and ClamAV with a content hash. Others are left out.
func (s *Store) RecheckItems(ctx context.Context, ids []int64) ([]RecheckItem, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return s.recheckItems(ctx, `f.id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
}

func (s *Store) recheckItems(ctx context.Context, where string, args ...any) ([]RecheckItem, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT f.id, f.workload_id, f.engine, f.rule, v.path, f.sha256, v.size, v.first_seq, v.last_seq
		 FROM findings f JOIN file_versions v ON v.id = f.file_version_id
		 WHERE f.engine IN ('yara', 'clamav') AND f.sha256 <> '' AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecheckItem
	for rows.Next() {
		var it RecheckItem
		var last sql.NullInt64
		if err := rows.Scan(&it.ID, &it.WorkloadID, &it.Engine, &it.Rule, &it.Path, &it.SHA256, &it.Size, &it.FirstSeq, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			it.LastSeq = &last.Int64
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// RecheckDone records what reading the files again under the rule set gave,
// by finding. A finding that no rule matches any more is ruled out, unless a
// person has decided about it; one that an earlier reading ruled out and that
// matches again is open. A finding of YARA takes the rank its rule has
// today: a hint, or malware that makes its backups infected.
func (s *Store) RecheckDone(ctx context.Context, set string, results map[int64]int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n := now()
		var errs []error
		var raised []int64
		run := func(q string, args ...any) int64 {
			res, err := tx.ExecContext(ctx, q, args...)
			errs = append(errs, err)
			if err != nil {
				return 0
			}
			changed, _ := res.RowsAffected()
			return changed
		}
		for id, result := range results {
			switch result {
			case RecheckMatched, RecheckWeak, RecheckStrong:
				run(`UPDATE findings SET recheck_set = ?, recheck_at = ? WHERE id = ?`, set, n, id)
				// What a rule of the feed is worth can change with the feed.
				// A finding follows it, in both directions.
				if result == RecheckWeak {
					run(`UPDATE findings SET kind = ?, severity = 'medium' WHERE id = ? AND engine = 'yara' AND kind = ?`,
						KindIndicator, id, KindMalware)
				}
				if result == RecheckStrong && run(`UPDATE findings SET kind = ?, severity = 'high' WHERE id = ? AND engine = 'yara' AND kind = ?`,
					KindMalware, id, KindIndicator) > 0 {
					raised = append(raised, id)
				}
				run(`UPDATE findings SET status = ?, status_by = '', status_at = NULL WHERE id = ? AND status = ? AND status_by = ?`,
					StatusOpen, id, StatusFalsePositive, NoMatchBy)
			case RecheckGone:
				run(`UPDATE findings SET recheck_set = ?, recheck_at = ? WHERE id = ?`, set, n, id)
				run(`UPDATE findings SET status = ?, status_by = ?, status_at = ? WHERE id = ? AND status = ?`,
					StatusFalsePositive, NoMatchBy, n, id, StatusOpen)
			default:
				run(`UPDATE findings SET recheck_set = ? WHERE id = ?`, set, id)
			}
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT workload_id FROM findings WHERE recheck_set = ? AND recheck_at = ?`, set, n)
		if err != nil {
			return err
		}
		var touched []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			touched = append(touched, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, id := range touched {
			if err := settle(ctx, tx, id); err != nil {
				return err
			}
		}
		// A hint that became malware is news.
		for _, id := range raised {
			var snapshotID int64
			if err := tx.QueryRowContext(ctx, `SELECT snapshot_id FROM findings WHERE id = ?`, id).Scan(&snapshotID); err != nil {
				return err
			}
			if err := alertLater(ctx, tx, snapshotID); err != nil {
				return err
			}
		}
		return nil
	})
}

// Opinion is what VirusTotal says about a file.
type Opinion struct {
	// Known is false for a file VirusTotal has never seen.
	Known bool
	// Flagged counts the scanners that call the file malicious or suspicious,
	// Scanners the ones that looked at it.
	Flagged, Scanners int
	// First is when VirusTotal first got the file.
	First time.Time
}

// SetOpinion notes on the findings what VirusTotal says about their file.
// With ruleOut the ones that are open no longer count.
func (s *Store) SetOpinion(ctx context.Context, ids []int64, o Opinion, ruleOut bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n := now()
		for _, id := range ids {
			first := ""
			if o.Known {
				first = strconv.FormatInt(o.First.Unix(), 10)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE findings SET detail = json_set(detail, '$.vt_known', ?, '$.vt_flagged', ?, '$.vt_scanners', ?,
				   '$.vt_first', ?, '$.vt_asked', ?) WHERE id = ?`,
				strconv.FormatBool(o.Known), strconv.Itoa(o.Flagged), strconv.Itoa(o.Scanners), first,
				strconv.FormatInt(n, 10), id); err != nil {
				return err
			}
			if !ruleOut {
				continue
			}
			var workloadID int64
			err := tx.QueryRowContext(ctx,
				`UPDATE findings SET status = ?, status_by = ?, status_at = ? WHERE id = ? AND status = ? RETURNING workload_id`,
				StatusFalsePositive, VirusTotalBy, n, id, StatusOpen).Scan(&workloadID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := recomputeVerdicts(ctx, tx, workloadID); err != nil {
				return err
			}
		}
		return nil
	})
}
