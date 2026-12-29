package store

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Rule kinds.
const (
	RuleYara   = "yara"
	RuleHashes = "hashes"
)

type Rule struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Body      string    `json:"body"`
	Enabled   bool      `json:"enabled"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Entries is the number of hashes in a hash list.
	Entries int `json:"entries"`
	// Feed names the feed that provides the rule, "" for the user's own.
	Feed      string     `json:"feed"`
	CheckedAt *time.Time `json:"checked_at"`
	FeedError string     `json:"feed_error"`
	// FeedURL is where a hash list is loaded from, "" for one that was
	// typed in. FeedKeySet tells that a request header is stored for it.
	FeedURL    string `json:"feed_url"`
	FeedKeySet bool   `json:"feed_key_set"`
}

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// IOC is one hash indicator.
type IOC struct {
	SHA256 string
	Label  string
}

// ParseHashList reads one SHA-256 per line. Anything after the hash is kept
// as its label; blank lines and lines starting with # are ignored.
func ParseHashList(body string) ([]IOC, error) {
	var out []IOC
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		ioc, ok, err := parseHashLine(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("line %d is not a SHA-256 hash", line)
		}
		if !ok || seen[ioc.SHA256] {
			continue
		}
		seen[ioc.SHA256] = true
		out = append(out, ioc)
	}
	return out, sc.Err()
}

var errNoHash = errors.New("not a SHA-256 hash")

// shorterHash is an MD5 or SHA-1, which a list may hold next to SHA-256.
var shorterHash = regexp.MustCompile(`^([0-9a-fA-F]{32}|[0-9a-fA-F]{40})$`)

// parseHashLine reads one line of a hash list. ok is false for a line that
// holds nothing.
func parseHashLine(line string) (ioc IOC, ok bool, err error) {
	text := strings.TrimSpace(line)
	if text == "" || strings.HasPrefix(text, "#") {
		return IOC{}, false, nil
	}
	fields := strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
	// Public lists put a date in front of the hash, or mix in MD5 and SHA-1.
	at, other := -1, false
	for i, f := range fields {
		f = strings.Trim(f, `"`)
		if sha256Hex.MatchString(f) {
			at = i
			break
		}
		other = other || shorterHash.MatchString(f)
	}
	if at < 0 {
		if other {
			return IOC{}, false, nil
		}
		return IOC{}, false, errNoHash
	}
	label := strings.TrimSpace(strings.ReplaceAll(strings.Join(fields[at+1:], " "), `"`, ""))
	if len(label) > 200 {
		label = label[:200]
	}
	return IOC{SHA256: strings.ToLower(strings.Trim(fields[at], `"`)), Label: label}, true, nil
}

// packed marks the text of a rule that packBody has encoded.
const packed = "gz:"

// packBody encodes the text of YARA rules. In plain text the database would
// match the very rules it holds as soon as a backup of it is scanned. The
// compression alone does not hide the text: it leaves short rules as they are.
func packBody(kind, body string) string {
	if kind != RuleYara {
		return body
	}
	var b strings.Builder
	b.WriteString(packed)
	enc := base64.NewEncoder(base64.StdEncoding, &b)
	w := gzip.NewWriter(enc)
	// Writing to memory does not fail.
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	_ = enc.Close()
	return b.String()
}

// unpackBody also takes the plain text that earlier versions stored.
func unpackBody(body string) (string, error) {
	enc, ok := strings.CutPrefix(body, packed)
	if !ok {
		return body, nil
	}
	r, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(enc)))
	if err != nil {
		return "", fmt.Errorf("stored rule: %w", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("stored rule: %w", err)
	}
	return string(out), nil
}

// packRules encodes the rules an earlier version stored in plain text and
// overwrites what is left of them in the file.
func (s *Store) packRules(ctx context.Context) error {
	plain := map[int64]string{}
	rows, err := s.w.QueryContext(ctx, `SELECT id, body FROM rules WHERE kind = 'yara' AND body NOT LIKE 'gz:%'`)
	if err != nil {
		return fmt.Errorf("find plain rules: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var body string
		if err := rows.Scan(&id, &body); err != nil {
			return err
		}
		plain[id] = body
	}
	if err := rows.Err(); err != nil || len(plain) == 0 {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	// The setting belongs to the connection, of which there is only one.
	if _, err := s.w.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
		return err
	}
	for id, body := range plain {
		if _, err := s.w.ExecContext(ctx, `UPDATE rules SET body = ? WHERE id = ?`, packBody(RuleYara, body), id); err != nil {
			return fmt.Errorf("encode rule %d: %w", id, err)
		}
	}
	if _, err := s.w.ExecContext(ctx, `PRAGMA secure_delete = OFF`); err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

func scanRule(row interface{ Scan(...any) error }) (Rule, error) {
	var r Rule
	var created, updated int64
	var checked sql.NullInt64
	var body string
	err := row.Scan(&r.ID, &r.Kind, &r.Name, &body, &r.Enabled, &r.Note, &created, &updated, &r.Entries,
		&r.Feed, &checked, &r.FeedError, &r.FeedURL, &r.FeedKeySet)
	r.CheckedAt = nullUnix(checked)
	r.CreatedAt, r.UpdatedAt = unix(created), unix(updated)
	if err != nil {
		return r, mapErr(err)
	}
	r.Body, err = unpackBody(body)
	return r, err
}

const ruleSelect = `SELECT r.id, r.kind, r.name, r.body, r.enabled, r.note, r.created_at, r.updated_at,
	(SELECT count(*) FROM ioc_hashes i WHERE i.rule_id = r.id), r.feed, nullif(r.checked_at, 0), r.feed_error, r.feed_url, r.feed_key IS NOT NULL FROM rules r`

func (s *Store) Rules(ctx context.Context) ([]Rule, error) {
	rows, err := s.r.QueryContext(ctx, ruleSelect+` ORDER BY r.kind, r.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Rule(ctx context.Context, id int64) (Rule, error) {
	return scanRule(s.r.QueryRowContext(ctx, ruleSelect+` WHERE r.id = ?`, id))
}

// EnabledYara returns the bodies of all enabled YARA rules, in a stable
// order, and those that come from a feed separately.
func (s *Store) EnabledYara(ctx context.Context) (own, feeds []string, err error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT body, feed <> '' FROM rules WHERE kind = 'yara' AND enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var feed bool
		if err := rows.Scan(&raw, &feed); err != nil {
			return nil, nil, err
		}
		b, err := unpackBody(raw)
		if err != nil {
			return nil, nil, err
		}
		if feed {
			feeds = append(feeds, b)
		} else {
			own = append(own, b)
		}
	}
	return own, feeds, rows.Err()
}

// DisabledYara returns the texts of the YARA rules that are switched off.
func (s *Store) DisabledYara(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT body FROM rules WHERE kind = 'yara' AND enabled = 0 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		b, err := unpackBody(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// SaveRule inserts (ID 0) or updates a rule. For hash lists the indicator
// table is rebuilt in the same transaction.
func (s *Store) SaveRule(ctx context.Context, r Rule) (int64, error) {
	var iocs []IOC
	// The hashes of a list with an address come from there, not from the text.
	loaded := r.Kind == RuleHashes && r.FeedURL != ""
	if loaded {
		r.Body = ""
	}
	if r.Kind == RuleHashes && !loaded {
		var err error
		if iocs, err = ParseHashList(r.Body); err != nil {
			return 0, err
		}
	}
	id := r.ID
	err := s.tx(ctx, func(tx *sql.Tx) error {
		n := now()
		if id == 0 {
			res, err := tx.ExecContext(ctx,
				`INSERT INTO rules (kind, name, body, enabled, note, created_at, updated_at, feed_url)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, r.Kind, r.Name, packBody(r.Kind, r.Body), b2i(r.Enabled), r.Note, n, n, r.FeedURL)
			if err != nil {
				return err
			}
			id, _ = res.LastInsertId()
		} else {
			res, err := tx.ExecContext(ctx,
				// Another address has other hashes, so the list is due at once,
				// and the key of the old one is not meant for it.
				`UPDATE rules SET name = ?, body = ?, enabled = ?, note = ?, updated_at = ?,
				   checked_at = CASE WHEN feed_url = ?7 THEN checked_at ELSE 0 END,
				   feed_error = CASE WHEN feed_url = ?7 THEN feed_error ELSE '' END,
				   feed_key = CASE WHEN feed_url = ?7 THEN feed_key END, feed_url = ?7
				 WHERE id = ?6 AND kind = ?8`, r.Name, packBody(r.Kind, r.Body), b2i(r.Enabled), r.Note, n, id, r.FeedURL, r.Kind)
			if err != nil {
				return err
			}
			if c, _ := res.RowsAffected(); c == 0 {
				return ErrNotFound
			}
			if !loaded {
				if _, err := tx.ExecContext(ctx, `DELETE FROM ioc_hashes WHERE rule_id = ?`, id); err != nil {
					return err
				}
			}
		}
		if len(iocs) > 0 {
			stmt, err := tx.PrepareContext(ctx,
				`INSERT OR IGNORE INTO ioc_hashes (sha256, rule_id, label) VALUES (?, ?, ?)`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, i := range iocs {
				if _, err := stmt.ExecContext(ctx, i.SHA256, id, i.Label); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return id, mapErr(err)
}

func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// IOCMatches returns indexed file versions whose content matches an enabled
// hash list entry of the given rule and has no finding for it yet. It is how
// a newly added hash list reaches back into history without reading any
// backup data.
func (s *Store) IOCMatches(ctx context.Context, ruleID int64, limit int) ([]VersionFinding, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT v.id, r.name, i.label FROM ioc_hashes i
		 JOIN rules r ON r.id = i.rule_id AND r.enabled = 1
		 JOIN file_versions v ON v.sha256 = i.sha256
		 WHERE i.rule_id = ? AND NOT EXISTS (
		   SELECT 1 FROM findings f WHERE f.file_version_id = v.id AND f.engine = 'hashlist' AND f.rule = r.name)
		 LIMIT ?`, ruleID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionFinding
	for rows.Next() {
		var f VersionFinding
		var label string
		if err := rows.Scan(&f.FileVersionID, &f.Rule, &label); err != nil {
			return nil, err
		}
		f.Kind, f.Severity, f.Engine = KindIOC, "critical", "hashlist"
		f.Detail = map[string]string{"label": label}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Hunt states.
const (
	HuntQueued    = "queued"
	HuntRunning   = "running"
	HuntDone      = "done"
	HuntFailed    = "failed"
	HuntCancelled = "cancelled"
)

// HuntSpec describes what a hunt looks for and where.
type HuntSpec struct {
	Hashes      []string `json:"hashes"`
	Paths       []string `json:"paths"`
	Yara        string   `json:"yara"`
	WorkloadIDs []int64  `json:"workload_ids"`
	// RaiseFindings turns matches into findings, which changes verdicts.
	RaiseFindings bool `json:"raise_findings"`
}

type Hunt struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Spec       HuntSpec   `json:"spec"`
	State      string     `json:"state"`
	Progress   int        `json:"progress"`
	Total      int        `json:"total"`
	Error      string     `json:"error"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Matches    int        `json:"matches"`
}

const huntSelect = `SELECT h.id, h.name, h.spec, h.state, h.progress, h.total, h.error, h.created_by,
	h.created_at, h.started_at, h.finished_at,
	(SELECT count(*) FROM hunt_matches m WHERE m.hunt_id = h.id) FROM hunts h`

func scanHunt(row interface{ Scan(...any) error }) (Hunt, error) {
	var h Hunt
	var spec string
	var created int64
	var started, finished sql.NullInt64
	err := row.Scan(&h.ID, &h.Name, &spec, &h.State, &h.Progress, &h.Total, &h.Error, &h.CreatedBy,
		&created, &started, &finished, &h.Matches)
	if err != nil {
		return h, mapErr(err)
	}
	h.CreatedAt, h.StartedAt, h.FinishedAt = unix(created), nullUnix(started), nullUnix(finished)
	return h, json.Unmarshal([]byte(spec), &h.Spec)
}

func (s *Store) CreateHunt(ctx context.Context, name string, spec HuntSpec, by string) (int64, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return 0, err
	}
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO hunts (name, spec, created_by, created_at) VALUES (?, ?, ?, ?)`, name, string(raw), by, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) Hunts(ctx context.Context) ([]Hunt, error) {
	rows, err := s.r.QueryContext(ctx, huntSelect+` ORDER BY h.id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hunt{}
	for rows.Next() {
		h, err := scanHunt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) Hunt(ctx context.Context, id int64) (Hunt, error) {
	return scanHunt(s.r.QueryRowContext(ctx, huntSelect+` WHERE h.id = ?`, id))
}

// ClaimHunt marks the oldest queued hunt as running and returns it.
func (s *Store) ClaimHunt(ctx context.Context) (Hunt, bool, error) {
	var h Hunt
	found := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		h, err = scanHunt(tx.QueryRowContext(ctx, huntSelect+` WHERE h.state = 'queued' ORDER BY h.id LIMIT 1`))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		_, err = tx.ExecContext(ctx,
			`UPDATE hunts SET state = 'running', started_at = ? WHERE id = ?`, now(), h.ID)
		return err
	})
	return h, found, err
}

func (s *Store) HuntProgress(ctx context.Context, id int64, progress, total int) error {
	_, err := s.w.ExecContext(ctx, `UPDATE hunts SET progress = ?, total = ? WHERE id = ?`, progress, total, id)
	return err
}

// FinishHunt sets the final state unless the hunt was cancelled meanwhile.
func (s *Store) FinishHunt(ctx context.Context, id int64, state, errText string) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE hunts SET state = ?, error = ?, finished_at = ? WHERE id = ? AND state = 'running'`,
		state, errText, now(), id)
	return err
}

// CancelHunt cancels a queued or running hunt.
func (s *Store) CancelHunt(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx,
		`UPDATE hunts SET state = 'cancelled', finished_at = ? WHERE id = ? AND state IN ('queued', 'running')`,
		now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) HuntState(ctx context.Context, id int64) (string, error) {
	var st string
	err := s.r.QueryRowContext(ctx, `SELECT state FROM hunts WHERE id = ?`, id).Scan(&st)
	return st, mapErr(err)
}

func (s *Store) DeleteHunt(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM hunts WHERE id = ? AND state <> 'running'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResetInterruptedHunts requeues hunts that were running at shutdown.
func (s *Store) ResetInterruptedHunts(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx,
		`UPDATE hunts SET state = 'queued', progress = 0, started_at = NULL WHERE state = 'running'`)
	return err
}

// HuntMatch is one matched file version.
type HuntMatch struct {
	FileVersionID int64
	WorkloadID    int64
	Indicator     string
}

func (s *Store) AddHuntMatches(ctx context.Context, huntID int64, matches []HuntMatch) error {
	if len(matches) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT OR IGNORE INTO hunt_matches (hunt_id, workload_id, file_version_id, indicator)
			 VALUES (?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, m := range matches {
			if _, err := stmt.ExecContext(ctx, huntID, m.WorkloadID, m.FileVersionID, m.Indicator); err != nil {
				return err
			}
		}
		return nil
	})
}

func scopeClause(col string, ids []int64) (string, []any) {
	if len(ids) == 0 {
		return "", nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return " AND " + col + " IN (?" + strings.Repeat(", ?", len(ids)-1) + ")", args
}

// HuntIndexMatches answers the hash and path parts of a hunt from the index
// alone. Path patterns use GLOB syntax; a pattern without wildcards matches
// as a substring.
func (s *Store) HuntIndexMatches(ctx context.Context, spec HuntSpec, limit int) ([]HuntMatch, error) {
	var out []HuntMatch
	scope, scopeArgs := scopeClause("v.workload_id", spec.WorkloadIDs)
	collect := func(q string, args []any, indicator func(string) string) error {
		rows, err := s.r.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m HuntMatch
			var val string
			if err := rows.Scan(&m.FileVersionID, &m.WorkloadID, &val); err != nil {
				return err
			}
			m.Indicator = indicator(val)
			out = append(out, m)
		}
		return rows.Err()
	}
	for _, h := range spec.Hashes {
		if len(out) >= limit {
			break
		}
		args := append([]any{strings.ToLower(h)}, scopeArgs...)
		if err := collect(`SELECT v.id, v.workload_id, v.sha256 FROM file_versions v
			WHERE v.workload_id IN (SELECT w.id FROM workloads w WHERE `+inBackups+`) AND v.sha256 = ?`+scope+` LIMIT ?`, append(args, limit-len(out)),
			func(v string) string { return "sha256:" + v }); err != nil {
			return nil, err
		}
	}
	for _, p := range spec.Paths {
		if len(out) >= limit {
			break
		}
		pattern := p
		if !strings.ContainsAny(p, "*?[") {
			pattern = "*" + p + "*"
		}
		args := append([]any{pattern}, scopeArgs...)
		label := "path:" + p
		if err := collect(`SELECT v.id, v.workload_id, v.path FROM file_versions v
			WHERE v.workload_id IN (SELECT w.id FROM workloads w WHERE `+inBackups+`) AND v.path GLOB ?`+scope+` LIMIT ?`, append(args, limit-len(out)),
			func(string) string { return label }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// HuntResult is a matched file version with the snapshots that contain it.
type HuntResult struct {
	WorkloadID   int64      `json:"workload_id"`
	WorkloadName string     `json:"workload_name"`
	Path         string     `json:"path"`
	SHA256       string     `json:"sha256"`
	Size         int64      `json:"size"`
	Indicator    string     `json:"indicator"`
	FirstSeq     int64      `json:"first_seq"`
	LastSeq      *int64     `json:"last_seq"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastSeen     *time.Time `json:"last_seen"`
	Snapshots    int        `json:"snapshots"`
}

func (s *Store) HuntResults(ctx context.Context, huntID int64, p Page) ([]HuntResult, error) {
	limit, offset := p.norm(200, 1000)
	rows, err := s.r.QueryContext(ctx,
		`SELECT m.workload_id, w.name, v.path, v.sha256, v.size, m.indicator, v.first_seq, v.last_seq,
		        (SELECT taken_at FROM snapshots sn WHERE sn.workload_id = v.workload_id AND sn.seq = v.first_seq),
		        (SELECT taken_at FROM snapshots sn WHERE sn.workload_id = v.workload_id AND sn.seq = v.last_seq),
		        coalesce(v.last_seq, w.head_seq) - v.first_seq + 1
		 FROM hunt_matches m
		 JOIN file_versions v ON v.id = m.file_version_id
		 JOIN workloads w ON w.id = m.workload_id
		 WHERE m.hunt_id = ? ORDER BY w.name, v.first_seq, v.path LIMIT ? OFFSET ?`, huntID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HuntResult{}
	for rows.Next() {
		var r HuntResult
		var last, firstSeen, lastSeen sql.NullInt64
		if err := rows.Scan(&r.WorkloadID, &r.WorkloadName, &r.Path, &r.SHA256, &r.Size, &r.Indicator,
			&r.FirstSeq, &last, &firstSeen, &lastSeen, &r.Snapshots); err != nil {
			return nil, err
		}
		if last.Valid {
			r.LastSeq = &last.Int64
		}
		r.FirstSeen = unix(firstSeen.Int64)
		r.LastSeen = nullUnix(lastSeen)
		out = append(out, r)
	}
	return out, rows.Err()
}

// HuntVersion is an indexed file version to be read during a content hunt.
type HuntVersion struct {
	ID        int64
	Path      string
	Size      int64
	MTime     int64
	ContentID string
	SHA256    string
}

// HuntSnapshots lists the scanned snapshots of a workload that still exist
// in the source, oldest first.
func (s *Store) HuntSnapshots(ctx context.Context, workloadID int64) ([]Snapshot, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT `+snapshotCols+` FROM snapshots
		 WHERE workload_id = ? AND seq IS NOT NULL AND gone = 0 ORDER BY seq`, workloadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Snapshot
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// VersionsIntroducedBetween returns the file versions that first appeared
// after seq `after` and are present in snapshot `seq`. Reading exactly these
// from each surviving snapshot covers every distinct version once.
func (s *Store) VersionsIntroducedBetween(ctx context.Context, workloadID, after, seq, maxSize int64) ([]HuntVersion, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, path, size, mtime, content_id, sha256 FROM file_versions
		 WHERE workload_id = ? AND first_seq > ? AND first_seq <= ?
		   AND (last_seq IS NULL OR last_seq >= ?) AND size <= ?`,
		workloadID, after, seq, seq, maxSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HuntVersion
	for rows.Next() {
		var v HuntVersion
		if err := rows.Scan(&v.ID, &v.Path, &v.Size, &v.MTime, &v.ContentID, &v.SHA256); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// WorkloadIDs returns all workload IDs, or the given ones that exist.
func (s *Store) WorkloadIDs(ctx context.Context, only []int64) ([]int64, error) {
	scope, args := scopeClause("id", only)
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM workloads WHERE 1 = 1`+scope+` ORDER BY id`, args...)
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

// SaveFeed stores the rules of a feed. A feed that was switched off stays off.
func (s *Store) SaveFeed(ctx context.Context, feed, name, text, note string) error {
	n, body := now(), packBody(RuleYara, text)
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE rules SET note = ?, checked_at = ?, feed_error = '', updated_at = CASE WHEN body = ? THEN updated_at ELSE ? END, body = ?
			 WHERE feed = ?`, note, n, body, n, body, feed)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c > 0 {
			return nil
		}
		// A rule of the user may have the name already.
		_, err = tx.ExecContext(ctx,
			`INSERT INTO rules (kind, name, body, enabled, note, created_at, updated_at, feed, checked_at)
			 VALUES ('yara', CASE WHEN EXISTS (SELECT 1 FROM rules WHERE name = ?1 COLLATE NOCASE) THEN ?1 || ' (feed)' ELSE ?1 END, ?2, 1, ?3, ?4, ?4, ?5, ?4)`,
			name, body, note, n, feed)
		return err
	})
}

// FeedFailed records why a feed could not be updated.
func (s *Store) FeedFailed(ctx context.Context, feed, reason string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE rules SET checked_at = ?, feed_error = ? WHERE feed = ?`, now(), reason, feed)
	return err
}

// FeedDue tells whether an enabled feed should be fetched again.
func (s *Store) FeedDue(ctx context.Context, feed string, every, retry time.Duration) (due bool, err error) {
	err = s.r.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM rules WHERE feed = ? AND enabled = 1
		   AND checked_at <= CASE WHEN feed_error = '' THEN ? ELSE ? END)`,
		feed, now()-int64(every.Seconds()), now()-int64(retry.Seconds())).Scan(&due)
	return due, err
}

// FeedRule returns the rule a feed provides.
func (s *Store) FeedRule(ctx context.Context, feed string) (Rule, error) {
	return scanRule(s.r.QueryRowContext(ctx, ruleSelect+` WHERE r.feed = ?`, feed))
}

// SetRuleEnabled switches a rule on or off and leaves the rest of it alone.
func (s *Store) SetRuleEnabled(ctx context.Context, id int64, on bool) error {
	_, err := s.w.ExecContext(ctx, `UPDATE rules SET enabled = ? WHERE id = ?`, b2i(on), id)
	return err
}
