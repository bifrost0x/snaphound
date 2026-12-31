package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// File version flags.
const (
	FlagAnalysed  = 1
	FlagEncrypted = 2 // content looks encrypted where structure was expected
	FlagSkipped   = 4 // content was not analysed (too large or unreadable)
	FlagMismatch  = 8 // high-entropy content that contradicts the extension
	// FlagUnchecked marks content the signature engines did not take because
	// of its size.
	FlagUnchecked = 16
	// FlagIncident marks a file whose new name was part of an anomaly.
	FlagIncident = 32
	// FlagAmbiguous marks a path that the snapshot lists more than once.
	FlagAmbiguous = 64
	// FlagCarried marks content that goes back to an encrypted file of an
	// earlier snapshot.
	FlagCarried = 128
	// FlagYara and FlagClam mark content that the engine has checked, with
	// whatever rules or signatures it had at the time.
	FlagYara = 256
	FlagClam = 512
)

// StagedFile is one manifest entry of a scan in progress.
type StagedFile struct {
	Path      string
	Size      int64
	MTime     int64
	ContentID string
	Ref       string
	Token     string
}

// StageManifest stores a batch of manifest entries for a running scan.
func (s *Store) StageManifest(ctx context.Context, snapshotID int64, files []StagedFile) error {
	if len(files) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			// Names that differ only in undecodable bytes end up as the same
			// path. Only one of them could be read, so neither counts as read.
			`INSERT INTO stage_manifest (snapshot_id, path, size, mtime, content_id, ref, base, token)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (snapshot_id, path) DO UPDATE SET mtime = -1, content_id = '', token = '', flags = 64`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, f := range files {
			if _, err := stmt.ExecContext(ctx, snapshotID, f.Path, f.Size, f.MTime, f.ContentID, f.Ref,
				stripExt(f.Path), f.Token); err != nil {
				return err
			}
		}
		return nil
	})
}

// stripExt returns path without its last extension, or "" when the file
// name has none.
func stripExt(p string) string {
	slash := strings.LastIndexByte(p, '/')
	dot := strings.LastIndexByte(p, '.')
	if dot <= slash+1 {
		return ""
	}
	return p[:dot]
}

// ReadLimits tell ClassifyStage which content a scan is going to read.
type ReadLimits struct {
	MaxSize       int64  // largest file that is read at all
	EngineMaxSize int64  // largest file the signature engines get
	Ruleset       string // current engine rule set, empty without engines
	Engines       int    // FlagYara and FlagClam for the engines of the rule set
}

const liveMatch = `v.workload_id = ? AND v.last_seq IS NULL`

// ClassifyStage compares the staged manifest with the newest indexed state
// of the workload and marks every staged file as added, modified, renamed or
// unchanged. Where both sides carry a content ID it alone decides; otherwise
// size and modification time do. Both can be forged, so a file that looks
// unchanged but carries a different token is marked for a recheck.
func (s *Store) ClassifyStage(ctx context.Context, snapshotID, workloadID int64, lim ReadLimits) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		steps := []struct {
			q    string
			args []any
		}{
			{`UPDATE stage_manifest SET change = d.change, recheck = d.change = '' AND d.recheck
			  FROM (SELECT s.path,
			          CASE WHEN v.path IS NULL THEN 'A'
			               WHEN CASE WHEN v.content_id <> '' AND s.content_id <> ''
			                         THEN v.content_id <> s.content_id
			                         ELSE v.size <> s.size OR v.mtime <> s.mtime END THEN 'M'
			               ELSE '' END AS change,
			          v.path IS NOT NULL AND s.token <> '' AND s.size <= ?
			            AND v.token <> '' AND v.token <> s.token AND v.flags & 1 <> 0 AS recheck
			        FROM stage_manifest s LEFT JOIN file_versions v ON ` + liveMatch + ` AND v.path = s.path
			        WHERE s.snapshot_id = ?) d
			  WHERE stage_manifest.snapshot_id = ? AND stage_manifest.path = d.path AND (d.change <> '' OR d.recheck)`,
				[]any{lim.MaxSize, workloadID, snapshotID, snapshotID}},
			{`UPDATE stage_manifest SET change = 'R' WHERE snapshot_id = ? AND change = 'A' AND base <> ''
			    AND EXISTS (SELECT 1 FROM file_versions v WHERE ` + liveMatch + ` AND v.path = stage_manifest.base
			      AND NOT EXISTS (SELECT 1 FROM stage_manifest s2
			                      WHERE s2.snapshot_id = stage_manifest.snapshot_id AND s2.path = v.path))`,
				[]any{snapshotID, workloadID}},
			// Content that was analysed before under the same content ID
			// does not need to be read again, unless the engines have not
			// seen it with the current signatures.
			{`UPDATE stage_manifest SET sha256 = v.sha256, entropy = v.entropy, high_frac = v.high_frac,
			         ftype = v.ftype,
			         flags = CASE WHEN ? = '' THEN 1 | v.checked WHEN stage_manifest.size > ? THEN 17 ELSE 1 | v.checked | ? END
			  FROM (SELECT content_id, sha256, entropy, high_frac, ftype, max(flags & 256) | max(flags & 512) AS checked FROM file_versions
			        WHERE workload_id = ? AND content_id <> '' AND flags & 1 <> 0 GROUP BY content_id) v
			  WHERE stage_manifest.snapshot_id = ? AND stage_manifest.change <> ''
			    AND stage_manifest.content_id <> '' AND v.content_id = stage_manifest.content_id
			    AND (? = '' OR stage_manifest.size > ? OR EXISTS (
			      SELECT 1 FROM content_verdicts cv WHERE cv.sha256 = v.sha256 AND cv.ruleset = ? AND cv.complete = 1))`,
				[]any{lim.Ruleset, lim.EngineMaxSize, lim.Engines, workloadID, snapshotID, lim.Ruleset, lim.EngineMaxSize, lim.Ruleset}},
			{`UPDATE stage_manifest SET flags = 4 WHERE snapshot_id = ? AND change <> '' AND flags = 0 AND size > ?`,
				[]any{snapshotID, lim.MaxSize}},
		}
		for _, st := range steps {
			if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
				return fmt.Errorf("classify staged manifest: %w", err)
			}
		}
		return nil
	})
}

// unreadVersion matches indexed files whose content could not be read when
// they were scanned, as opposed to files left out for their size.
const unreadVersion = `v.flags & 5 = 0`

// unreadPaths lists them. It is evaluated once, where a subquery for each staged
// file would go through all of them again and again.
const unreadPaths = `(SELECT v.path FROM file_versions v INDEXED BY file_versions_unread WHERE ` + liveMatch + ` AND ` + unreadVersion + `)`

// StageWanted calls fn for the files whose content still has to be read:
// changed ones, those to recheck, and with retryUnread also unchanged ones that
// an earlier scan could not read. The first scan of a machine wants all of
// them, which may be millions.
func (s *Store) StageWanted(ctx context.Context, snapshotID, workloadID int64, retryUnread bool, fn func(StagedFile)) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, size, mtime, content_id, ref FROM stage_manifest
		 WHERE snapshot_id = ? AND flags = 0 AND (change <> '' OR recheck = 1 OR (? AND path IN `+unreadPaths+`))
		 ORDER BY path`,
		snapshotID, retryUnread, workloadID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var f StagedFile
		if err := rows.Scan(&f.Path, &f.Size, &f.MTime, &f.ContentID, &f.Ref); err != nil {
			return err
		}
		fn(f)
	}
	return rows.Err()
}

// StageCount returns the number of staged files and how many of them changed.
func (s *Store) StageCount(ctx context.Context, snapshotID int64) (total, changed int64, err error) {
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*), coalesce(sum(change <> ''), 0) FROM stage_manifest WHERE snapshot_id = ?`,
		snapshotID).Scan(&total, &changed)
	return
}

// Analysed is the result of reading one file's content.
type Analysed struct {
	Path     string
	SHA256   string
	Entropy  float64
	HighFrac float64
	Type     string
	Flags    int
}

// StageAnalysis stores analysis results. StageSameContent passes them on to the
// other files with the same content ID.
func (s *Store) StageAnalysis(ctx context.Context, snapshotID int64, batch []Analysed) error {
	if len(batch) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		byPath, err := tx.PrepareContext(ctx,
			`UPDATE stage_manifest SET sha256 = ?, entropy = ?, high_frac = ?, ftype = ?, flags = ?
			 WHERE snapshot_id = ? AND path = ?`)
		if err != nil {
			return err
		}
		defer byPath.Close()
		for _, a := range batch {
			if _, err := byPath.ExecContext(ctx, a.SHA256, a.Entropy, a.HighFrac, a.Type, a.Flags,
				snapshotID, a.Path); err != nil {
				return err
			}
		}
		return nil
	})
}

// StageSameContent gives the staged files that were not read the result of one
// with the same content ID. It reads the manifest once for all of them.
func (s *Store) StageSameContent(ctx context.Context, snapshotID int64) error {
	// The extension mismatch flag is specific to one path.
	_, err := s.w.ExecContext(ctx,
		`UPDATE stage_manifest SET sha256 = v.sha256, entropy = v.entropy, high_frac = v.high_frac,
		        ftype = v.ftype, flags = v.flags & ~8
		 FROM (SELECT content_id, sha256, entropy, high_frac, ftype, flags FROM stage_manifest
		       WHERE snapshot_id = ? AND content_id <> '' AND flags & 1 <> 0 GROUP BY content_id) v
		 WHERE stage_manifest.snapshot_id = ? AND stage_manifest.content_id <> ''
		   AND stage_manifest.flags = 0 AND v.content_id = stage_manifest.content_id`,
		snapshotID, snapshotID)
	return err
}

// ResolveRechecks turns rechecked files into modified ones when their content
// differs from the index after all, or when it could not be read. Files that
// earlier scans could not read get a version of their own once they are read:
// what the earlier snapshots hold is still unknown.
func (s *Store) ResolveRechecks(ctx context.Context, snapshotID, workloadID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE stage_manifest SET change = 'M'
		 WHERE snapshot_id = ? AND recheck = 1 AND (flags & 1 = 0 OR NOT EXISTS (
		   SELECT 1 FROM file_versions v WHERE `+liveMatch+` AND v.path = stage_manifest.path
		     AND v.sha256 = stage_manifest.sha256))`, snapshotID, workloadID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE stage_manifest SET change = 'U'
		 WHERE snapshot_id = ? AND change = '' AND flags & 5 <> 0 AND EXISTS (
		   SELECT 1 FROM file_versions v WHERE `+liveMatch+` AND v.path = stage_manifest.path AND `+unreadVersion+`)`,
			snapshotID, workloadID)
		return err
	})
}

// MarkUnchecked records what the signature engines did not look at. Content
// they refused for its size is flagged; content they failed on counts as
// unread, which keeps the snapshot from being called clean.
func (s *Store) MarkUnchecked(ctx context.Context, snapshotID int64, refused, failed []string) error {
	if len(refused)+len(failed) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, step := range []struct {
			set  string
			shas []string
		}{{`(flags | 16) & ~512`, refused}, {`flags & ~769`, failed}} {
			if len(step.shas) == 0 {
				continue
			}
			list, err := json.Marshal(step.shas)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE stage_manifest SET flags = `+step.set+`
				 WHERE snapshot_id = ? AND sha256 IN (SELECT value FROM json_each(?))`, snapshotID, string(list)); err != nil {
				return err
			}
		}
		return nil
	})
}

// MarkIncident flags files whose names belong to an anomaly, so that later
// snapshots that still hold them inherit the verdict.
func (s *Store) MarkIncident(ctx context.Context, snapshotID int64, paths []string) error {
	return s.flagStaged(ctx, snapshotID, 32, paths)
}

// MarkDestroyed flags files whose content is known to be lost, as that of a
// canary file that changed. Later snapshots that still hold this content
// inherit the verdict; a file that is put back does not.
func (s *Store) MarkDestroyed(ctx context.Context, snapshotID int64, paths []string) error {
	return s.flagStaged(ctx, snapshotID, 2, paths)
}

func (s *Store) flagStaged(ctx context.Context, snapshotID int64, flag int, paths []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`UPDATE stage_manifest SET flags = flags | ? WHERE snapshot_id = ? AND path = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, p := range paths {
			if _, err := stmt.ExecContext(ctx, flag, snapshotID, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// lastRead selects the newest version of a path whose content was read.
const lastRead = `SELECT max(p.id) FROM file_versions p
	WHERE p.workload_id = ? AND p.flags & 1 <> 0 AND p.path = `

// minReplaced is the number of files that have to disappear and be replaced by
// random data before the two are taken for the same files.
const minReplaced = 10

// MarkEncrypted flags staged files that look encrypted or destroyed and returns
// their number:
//   - a changed or renamed file, or one read for the first time, whose content
//     lost the structure it had when it was last read and turned high-entropy;
//   - a changed file of a known binary format that is of no known format now,
//     such as one that was overwritten with zeros or encoded after encryption;
//   - a changed file that kept its beginning while its entropy rose sharply, as
//     after encryption of every other block;
//   - a new file whose high-entropy content contradicts its extension;
//   - new files of random data without a known extension, if structured files
//     disappeared from the same directory in similar number: encrypted under a
//     new name;
//   - files that are empty or hold only zeros now, if they are a large part of
//     the backup: wiped, or copied from a drive that failed.
func (s *Store) MarkEncrypted(ctx context.Context, snapshotID, workloadID int64) (int64, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE stage_manifest SET flags = flags | 2
			 WHERE snapshot_id = ? AND change IN ('M', 'R', 'U') AND flags & 1 <> 0 AND size >= 4096
			   AND ftype = 'data' AND high_frac >= 0.5
			   AND EXISTS (SELECT 1 FROM file_versions v
			     WHERE v.id = coalesce(
			       CASE stage_manifest.change WHEN 'R' THEN NULL ELSE (`+lastRead+`stage_manifest.path) END,
			       (`+lastRead+`stage_manifest.base))
			     AND v.entropy >= 1.0 AND (v.ftype <> 'data' OR v.high_frac < 0.2))`,
			snapshotID, workloadID, workloadID)
		if err != nil {
			return err
		}
		a, _ := res.RowsAffected()
		res, err = tx.ExecContext(ctx,
			`UPDATE stage_manifest SET flags = flags | 2
			 WHERE snapshot_id = ? AND change IN ('A', 'U') AND flags & 10 = 8`, snapshotID)
		if err != nil {
			return err
		}
		b, _ := res.RowsAffected()
		res, err = tx.ExecContext(ctx,
			`UPDATE stage_manifest SET flags = flags | 2
			 WHERE snapshot_id = ? AND change IN ('M', 'U') AND flags & 3 = 1
			   AND EXISTS (SELECT 1 FROM file_versions v
			     WHERE v.id = (`+lastRead+`stage_manifest.path) AND (
			       (stage_manifest.ftype IN ('data', 'text') AND v.ftype NOT IN ('data', 'text', 'empty', '')
			        AND stage_manifest.size >= 4096 AND stage_manifest.size >= v.size / 2)
			       OR (stage_manifest.ftype = v.ftype AND v.ftype IN ('text', 'ole2', 'sqlite', 'tar', 'bmp', 'tiff')
			           AND stage_manifest.size >= 32768 AND stage_manifest.entropy >= 6.8
			           AND stage_manifest.entropy >= v.entropy + 1)))`,
			snapshotID, workloadID)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		d, err := markReplaced(ctx, tx, snapshotID, workloadID)
		if err != nil {
			return err
		}
		e, err := markEmptied(ctx, tx, snapshotID, workloadID)
		n = a + b + c + d + e
		return err
	})
	return n, err
}

// minEmptied and the share below are the limits for files that disappear. A
// few emptied files are ordinary: programs do that to their logs every night.
const minEmptied = 20

// hollow matches staged files without content. A handful of equal bytes is a
// marker some program wrote, not a wiped file.
const hollow = `(stage_manifest.size = 0 OR stage_manifest.size >= 64 AND stage_manifest.flags & 1 <> 0 AND stage_manifest.entropy = 0)`

func markEmptied(ctx context.Context, tx *sql.Tx, snapshotID, workloadID int64) (int64, error) {
	const emptied = `snapshot_id = ? AND change IN ('M', 'U') AND ` + hollow + `
		AND EXISTS (SELECT 1 FROM file_versions v WHERE v.id = (` + lastRead + `stage_manifest.path) AND v.size > 0 AND v.entropy >= 1.0)`
	var n, before int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM stage_manifest WHERE `+emptied, snapshotID, workloadID).Scan(&n); err != nil {
		return 0, err
	}
	if n < minEmptied {
		return 0, nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM file_versions v WHERE `+liveMatch, workloadID).Scan(&before); err != nil {
		return 0, err
	}
	if n*10 < before*3 {
		return 0, nil
	}
	res, err := tx.ExecContext(ctx, `UPDATE stage_manifest SET flags = flags | 2 WHERE flags & 2 = 0 AND `+emptied, snapshotID, workloadID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// markReplaced compares directory by directory: elsewhere, files that come and
// go have nothing to do with each other, as during a system upgrade.
func markReplaced(ctx context.Context, tx *sql.Tx, snapshotID, workloadID int64) (int64, error) {
	const dir = `rtrim(path, replace(path, '/', ''))`
	// Content that was there before under another name was only moved.
	const opaque = `snapshot_id = ? AND change = 'A' AND flags & 11 = 1 AND size >= 4096 AND ftype = 'data' AND high_frac >= 0.9
		AND NOT EXISTS (SELECT 1 FROM file_versions o WHERE o.sha256 = stage_manifest.sha256 AND o.sha256 <> '' AND o.workload_id = ?)`
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM stage_manifest WHERE `+opaque, snapshotID, workloadID).Scan(&n); err != nil {
		return 0, err
	}
	if n < minReplaced {
		return 0, nil
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE replaced_dirs AS
		WITH gone AS (
		  SELECT `+dir+` AS dir, count(*) AS n FROM file_versions v
		  WHERE `+liveMatch+` AND v.flags & 1 <> 0 AND v.size >= 4096 AND v.entropy >= 1.0 AND (v.ftype <> 'data' OR v.high_frac < 0.2)
		    AND NOT EXISTS (SELECT 1 FROM stage_manifest s WHERE s.snapshot_id = ? AND s.path = v.path)
		    AND v.path NOT IN (SELECT base FROM stage_manifest WHERE snapshot_id = ? AND change = 'R')
		    AND v.sha256 NOT IN (SELECT sha256 FROM stage_manifest WHERE snapshot_id = ? AND change = 'A')
		  GROUP BY 1),
		come AS (SELECT `+dir+` AS dir, count(*) AS n FROM stage_manifest WHERE `+opaque+` GROUP BY 1)
		SELECT come.dir, come.n FROM come JOIN gone ON gone.dir = come.dir AND gone.n * 2 >= come.n`,
		workloadID, snapshotID, snapshotID, snapshotID, snapshotID, workloadID); err != nil {
		return 0, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(n), 0) FROM replaced_dirs`).Scan(&n); err != nil {
		return 0, err
	}
	if n >= minReplaced {
		if _, err := tx.ExecContext(ctx, `UPDATE stage_manifest SET flags = flags | 2
			WHERE `+opaque+` AND `+dir+` IN (SELECT dir FROM replaced_dirs)`, snapshotID, workloadID); err != nil {
			return 0, err
		}
	} else {
		n = 0
	}
	_, err := tx.ExecContext(ctx, `DROP TABLE replaced_dirs`)
	return n, err
}

// CarryIncidents links changed files to the incident their content comes from.
// Otherwise touching, copying or encrypting the files once more would make
// later snapshots look clean.
func (s *Store) CarryIncidents(ctx context.Context, snapshotID, workloadID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, st := range []struct {
			q    string
			args []any
		}{
			// The same encrypted content, wherever it is now. Files without
			// content are all the same and say nothing about each other.
			{`UPDATE stage_manifest SET flags = stage_manifest.flags | 128, incident = v.incident
			  FROM (SELECT sha256, max(incident) AS incident FROM file_versions
			        WHERE workload_id = ? AND incident > 0 AND flags & 130 <> 0 AND sha256 <> '' GROUP BY sha256) v
			  WHERE stage_manifest.snapshot_id = ? AND stage_manifest.change <> ''
			    AND stage_manifest.flags & 1 <> 0 AND NOT ` + hollow + `
			    AND v.sha256 = stage_manifest.sha256`, []any{workloadID, snapshotID}},
			// An encrypted file replaced by other high-entropy data or by
			// nothing, and a file that still has the name the incident gave it. Versions
			// nobody could read in between say nothing and are passed over.
			{`UPDATE stage_manifest SET incident = v.incident,
			         flags = stage_manifest.flags | CASE WHEN v.flags & 130 <> 0 THEN 128 ELSE 0 END
			  FROM (SELECT id, incident, flags FROM file_versions
			        WHERE workload_id = ? AND incident > 0) v
			  WHERE stage_manifest.snapshot_id = ? AND stage_manifest.change IN ('M', 'R', 'U')
			    AND stage_manifest.incident = 0
			    AND v.id = (` + lastRead + `CASE stage_manifest.change WHEN 'R' THEN stage_manifest.base ELSE stage_manifest.path END)
			    AND (v.flags & 130 = 0 OR (stage_manifest.ftype = 'data' AND stage_manifest.high_frac >= 0.5) OR ` + hollow + `)`,
				[]any{workloadID, snapshotID, workloadID}},
		} {
			if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
				return fmt.Errorf("carry incidents: %w", err)
			}
		}
		return nil
	})
}

// MarkHighEntropy flags every changed high-entropy entry as encrypted and
// returns their number. It serves disk images, whose blocks carry no type.
func (s *Store) MarkHighEntropy(ctx context.Context, snapshotID int64) (int64, error) {
	res, err := s.w.ExecContext(ctx,
		`UPDATE stage_manifest SET flags = flags | 2
		 WHERE snapshot_id = ? AND change <> '' AND flags & 1 <> 0 AND high_frac >= 0.9`, snapshotID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ScanFacts are the raw counts of a scan, before scoring.
type ScanFacts struct {
	Files     int64 `json:"files"`
	PrevFiles int64 `json:"prev_files"`
	Added     int64 `json:"added"`
	Modified  int64 `json:"modified"`
	Renamed   int64 `json:"renamed"`
	Removed   int64 `json:"removed"`
	// Caught counts files that are the same as before but were read for the
	// first time.
	Caught       int64 `json:"caught_up"`
	BytesChanged int64 `json:"bytes_changed"`
	Encrypted    int64 `json:"encrypted"`
	Analysed     int64 `json:"analysed"`
	NotAnalysed  int64 `json:"not_analysed"`
	// Unchecked counts changed files too large for the signature engines.
	Unchecked int64 `json:"unchecked"`
	// Unread counts all files of the snapshot, changed or not, whose content
	// could not be read.
	Unread        int64 `json:"unread"`
	HighEntropy   int64 `json:"high_entropy"`
	EntropyChange int64 `json:"entropy_change"`
	// Emptied counts those of the encrypted files that have no content left.
	Emptied int64 `json:"emptied,omitempty"`
}

func (s *Store) ScanFacts(ctx context.Context, snapshotID, workloadID int64) (ScanFacts, error) {
	var f ScanFacts
	err := s.r.QueryRowContext(ctx,
		`SELECT count(*),
		        coalesce(sum(change = 'A'), 0), coalesce(sum(change = 'M'), 0), coalesce(sum(change = 'R'), 0), coalesce(sum(change = 'U'), 0),
		        coalesce(sum(CASE WHEN change <> '' THEN size ELSE 0 END), 0),
		        coalesce(sum(change <> '' AND flags & 2 <> 0), 0),
		        coalesce(sum(change <> '' AND flags & 1 <> 0), 0),
		        coalesce(sum(change <> '' AND flags & 1 = 0), 0),
		        coalesce(sum(change <> '' AND flags & 16 <> 0), 0),
		        coalesce(sum(change <> '' AND flags & 1 <> 0 AND high_frac >= 0.9), 0),
		        coalesce(sum(change <> '' AND flags & 2 <> 0 AND `+hollow+`), 0)
		 FROM stage_manifest WHERE snapshot_id = ?`, snapshotID).
		Scan(&f.Files, &f.Added, &f.Modified, &f.Renamed, &f.Caught, &f.BytesChanged, &f.Encrypted,
			&f.Analysed, &f.NotAnalysed, &f.Unchecked, &f.HighEntropy, &f.Emptied)
	if err != nil {
		return f, err
	}
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*) FROM file_versions v INDEXED BY file_versions_live WHERE `+liveMatch, workloadID).Scan(&f.PrevFiles)
	if err != nil {
		return f, err
	}
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*) FROM stage_manifest s WHERE s.snapshot_id = ? AND s.flags & 5 = 0
		   AND (s.change <> '' OR s.path IN `+unreadPaths+`)`,
		snapshotID, workloadID).Scan(&f.Unread)
	if err != nil {
		return f, err
	}
	// All staged files but the added and the renamed ones were there before, so
	// the rest of the files before is gone. A renamed file leaves its old path
	// behind; that is not a deletion.
	f.Removed = max(0, f.PrevFiles-(f.Files-f.Added-f.Renamed)-f.Renamed)
	return f, nil
}

// StagedChange is a changed file of a scan in progress.
type StagedChange struct {
	Path   string
	Base   string
	Change string
	Flags  int
	Type   string
	// Same is set if a renamed file still has the content it had before.
	Same bool
}

// EachStagedChange calls fn for every added or renamed file.
func (s *Store) EachStagedChange(ctx context.Context, snapshotID, workloadID int64, fn func(StagedChange) error) error {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path, base, change, flags, ftype, change = 'R' AND sha256 <> '' AND sha256 = coalesce(
		   (SELECT v.sha256 FROM file_versions v WHERE v.id = (`+lastRead+`stage_manifest.base)), '') FROM stage_manifest
		 WHERE snapshot_id = ? AND change IN ('A', 'R')`, workloadID, snapshotID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c StagedChange
		if err := rows.Scan(&c.Path, &c.Base, &c.Change, &c.Flags, &c.Type, &c.Same); err != nil {
			return err
		}
		if err := fn(c); err != nil {
			return err
		}
	}
	return rows.Err()
}

// StagedEncryptedSample returns up to limit paths flagged as encrypted.
func (s *Store) StagedEncryptedSample(ctx context.Context, snapshotID int64, limit int) ([]string, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT path FROM stage_manifest WHERE snapshot_id = ? AND change <> '' AND flags & 2 <> 0
		 ORDER BY path LIMIT ?`, snapshotID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// History returns the stats of the most recent scanned snapshots of a
// workload, newest first.
func (s *Store) History(ctx context.Context, workloadID int64, limit int) ([]json.RawMessage, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT stats FROM snapshots WHERE workload_id = ? AND seq IS NOT NULL
		 ORDER BY seq DESC LIMIT ?`, workloadID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var st string
		if err := rows.Scan(&st); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(st))
	}
	return out, rows.Err()
}

// NewFinding is a finding produced by a scan or hunt.
type NewFinding struct {
	Kind     string
	Severity string
	Engine   string
	Rule     string
	// Path binds the finding to the file version live at that path. Empty
	// for findings about the snapshot as a whole.
	Path   string
	SHA256 string
	Detail any
}

// ScanOutcome is everything a finished scan commits.
type ScanOutcome struct {
	Stats    any
	Score    float64
	Findings []NewFinding
	// Size is the sum of the files. It is kept where the source gave none.
	Size int64
}

// ApplyScan commits a finished scan: the staged manifest becomes the
// workload's newest indexed state, findings are stored, and verdicts are
// recomputed. It is a single transaction; a crash before it leaves the index
// untouched.
func (s *Store) ApplyScan(ctx context.Context, snapshotID, workloadID int64, out ScanOutcome) error {
	stats, err := json.Marshal(out.Stats)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		// The source may have been deleted while the scan was running.
		var head int64
		if err := tx.QueryRowContext(ctx,
			`SELECT w.head_seq FROM workloads w JOIN snapshots sn ON sn.workload_id = w.id
			 WHERE w.id = ? AND sn.id = ? AND sn.state = 'scanning'`, workloadID, snapshotID).Scan(&head); err != nil {
			return fmt.Errorf("the snapshot is no longer being scanned: %w", mapErr(err))
		}
		seq := head + 1
		// Flagged files start an incident only if the scan raised an alarm.
		// Otherwise they stay with the incident they came from.
		raised := slices.ContainsFunc(out.Findings, func(f NewFinding) bool { return f.Rule == RuleEncryption || f.Rule == RuleCanary })

		// Close versions that are gone or superseded. The index holds the newest
		// versions only; SQLite would go through those of all backups.
		if _, err := tx.ExecContext(ctx,
			`UPDATE file_versions INDEXED BY file_versions_live SET last_seq = ?
			 WHERE workload_id = ? AND last_seq IS NULL AND NOT EXISTS (
			   SELECT 1 FROM stage_manifest s
			   WHERE s.snapshot_id = ? AND s.path = file_versions.path AND s.change = '')`,
			head, workloadID, snapshotID); err != nil {
			return fmt.Errorf("close file versions: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO file_versions (workload_id, path, size, mtime, content_id, token, sha256, entropy,
			                            high_frac, ftype, flags, first_seq, incident)
			 SELECT ?, path, size, mtime, content_id, token, sha256, entropy, high_frac, ftype, flags, ?,
			        CASE WHEN ? AND flags & 34 <> 0 THEN ? ELSE incident END
			 FROM stage_manifest WHERE snapshot_id = ? AND change <> ''`,
			workloadID, seq, raised, seq, snapshotID); err != nil {
			return fmt.Errorf("insert file versions: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE file_versions AS v SET token = s.token FROM stage_manifest s
			 WHERE s.snapshot_id = ? AND s.change = '' AND v.workload_id = ? AND v.last_seq IS NULL
			   AND v.path = s.path AND v.token <> s.token`, snapshotID, workloadID); err != nil {
			return fmt.Errorf("update file tokens: %w", err)
		}

		n := now()
		if _, err := insertFindings(ctx, tx, workloadID, snapshotID, seq, out.Findings); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET state = 'scanned', seq = ?, score = ?, stats = ?, scanned_at = ?, error = '', alert = 'verdict',
			   size = CASE WHEN size = 0 THEN ? ELSE size END
			 WHERE id = ?`, seq, out.Score, string(stats), n, out.Size, snapshotID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE workloads SET head_seq = ? WHERE id = ?`, seq, workloadID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, snapshotID); err != nil {
			return err
		}
		return settle(ctx, tx, workloadID)
	})
}

// insertFindings stores what a scan found in the backup with the sequence
// number seq, which is the newest, and what the hash lists know of its new
// files. It returns how many of the new findings are threats.
func insertFindings(ctx context.Context, tx *sql.Tx, workloadID, snapshotID, seq int64, list []NewFinding) (threats int, err error) {
	n := now()
	for _, f := range list {
		detail, err := json.Marshal(f.Detail)
		if err != nil {
			return 0, err
		}
		var version sql.NullInt64
		if f.Path != "" {
			err := tx.QueryRowContext(ctx,
				`SELECT id FROM file_versions WHERE workload_id = ? AND last_seq IS NULL AND path = ?`,
				workloadID, f.Path).Scan(&version.Int64)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return 0, err
			}
			version.Valid = true
		}
		// Content that is read a second time is not a second finding.
		var known bool
		if err := tx.QueryRowContext(ctx,
			`SELECT CASE WHEN ?1 IS NULL
			   THEN EXISTS (SELECT 1 FROM findings WHERE snapshot_id = ?4 AND file_version_id IS NULL AND engine = ?2 AND rule = ?3)
			   ELSE EXISTS (SELECT 1 FROM findings WHERE file_version_id = ?1 AND engine = ?2 AND rule = ?3) END`,
			version, f.Engine, f.Rule, snapshotID).Scan(&known); err != nil {
			return 0, err
		}
		if known {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings (workload_id, snapshot_id, file_version_id, kind, severity, engine,
			                       rule, path, sha256, detail, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			workloadID, snapshotID, version, f.Kind, f.Severity, f.Engine, f.Rule, f.Path, f.SHA256,
			string(detail), n); err != nil {
			return 0, fmt.Errorf("insert finding: %w", err)
		}
		if f.Kind == KindMalware || f.Kind == KindIOC || f.Kind == KindAnomaly {
			threats++
		}
	}

	// A hash list saved while the scan was finishing has not seen these
	// files yet, and the scan has not seen the list.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO findings (workload_id, snapshot_id, file_version_id, kind, severity, engine,
		                       rule, path, sha256, detail, created_at)
		 SELECT v.workload_id, ?, v.id, ?, 'critical', 'hashlist', r.name, v.path, v.sha256,
		        json_object('label', i.label), ?
		 FROM file_versions v JOIN ioc_hashes i ON i.sha256 = v.sha256
		 JOIN rules r ON r.id = i.rule_id AND r.enabled = 1
		 WHERE v.workload_id = ? AND v.first_seq = ? AND v.sha256 <> '' AND NOT EXISTS (
		   SELECT 1 FROM findings f WHERE f.file_version_id = v.id AND f.engine = 'hashlist' AND f.rule = r.name)`,
		snapshotID, KindIOC, n, workloadID, seq)
	if err != nil {
		return 0, fmt.Errorf("match hash lists: %w", err)
	}
	k, err := res.RowsAffected()
	return threats + int(k), err
}

// KeepUnread reduces the staged manifest of a backup that was scanned before
// to the files whose content that scan could not read.
func (s *Store) KeepUnread(ctx context.Context, snapshotID, workloadID int64) error {
	_, err := s.w.ExecContext(ctx,
		`DELETE FROM stage_manifest WHERE snapshot_id = ? AND (change <> '' OR path NOT IN `+unreadPaths+`)`,
		snapshotID, workloadID)
	return err
}

// CaughtBefore counts the staged files, read for the first time now, that the
// backup before held as well. The others were counted as changes already.
func (s *Store) CaughtBefore(ctx context.Context, snapshotID, workloadID, seq int64) (n int64, err error) {
	err = s.r.QueryRowContext(ctx,
		`SELECT count(*) FROM stage_manifest WHERE snapshot_id = ? AND change = 'U' AND EXISTS (
		   SELECT 1 FROM file_versions v WHERE `+liveMatch+` AND v.path = stage_manifest.path AND v.first_seq < ?)`,
		snapshotID, workloadID, seq).Scan(&n)
	return n, err
}

// ErrNotNewest means that a newer backup was scanned in the meantime.
var ErrNotNewest = errors.New("a newer backup of this machine was scanned in the meantime")

// ApplyReread adds the files that were read now, and not when the backup was
// scanned, to the index. The backup has to be the newest scanned one still.
func (s *Store) ApplyReread(ctx context.Context, sn Snapshot, out ScanOutcome) error {
	stats, err := json.Marshal(out.Stats)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var seq int64
		if err := tx.QueryRowContext(ctx,
			`SELECT sn.seq FROM workloads w JOIN snapshots sn ON sn.workload_id = w.id AND sn.seq = w.head_seq
			 WHERE sn.id = ?`, sn.ID).Scan(&seq); errors.Is(err, sql.ErrNoRows) {
			return ErrNotNewest
		} else if err != nil {
			return err
		}
		const staged = ` FROM stage_manifest s WHERE s.snapshot_id = ? AND s.change = 'U'
			AND v.workload_id = ? AND v.last_seq IS NULL AND v.path = s.path`
		// A version that began with this backup is completed, an older one ends:
		// what the backups before hold is still unknown.
		if _, err := tx.ExecContext(ctx,
			`UPDATE file_versions AS v SET sha256 = s.sha256, entropy = s.entropy, high_frac = s.high_frac, ftype = s.ftype,
			   flags = s.flags, incident = s.incident`+staged+` AND v.first_seq = ?`, sn.ID, sn.WorkloadID, seq); err != nil {
			return fmt.Errorf("complete file versions: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE file_versions AS v SET last_seq = ?`+staged+` AND v.first_seq < ?`, seq-1, sn.ID, sn.WorkloadID, seq); err != nil {
			return fmt.Errorf("close file versions: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO file_versions (workload_id, path, size, mtime, content_id, token, sha256, entropy,
			                            high_frac, ftype, flags, first_seq, incident)
			 SELECT ?1, path, size, mtime, content_id, token, sha256, entropy, high_frac, ftype, flags, ?2, incident
			 FROM stage_manifest s WHERE snapshot_id = ?3 AND change = 'U' AND NOT EXISTS (
			   SELECT 1 FROM file_versions v WHERE v.workload_id = ?1 AND v.last_seq IS NULL AND v.path = s.path)`,
			sn.WorkloadID, seq, sn.ID); err != nil {
			return fmt.Errorf("insert file versions: %w", err)
		}
		if slices.ContainsFunc(out.Findings, func(f NewFinding) bool { return f.Rule == RuleEncryption }) {
			if _, err := tx.ExecContext(ctx,
				`UPDATE file_versions SET incident = ?1 WHERE workload_id = ?2 AND first_seq = ?1 AND flags & 34 <> 0`, seq, sn.WorkloadID); err != nil {
				return fmt.Errorf("mark the incident: %w", err)
			}
		}
		threats, err := insertFindings(ctx, tx, sn.WorkloadID, sn.ID, seq, out.Findings)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET score = max(score, ?), stats = ?, alert = CASE WHEN ? THEN 'verdict' ELSE alert END WHERE id = ?`,
			out.Score, string(stats), threats > 0, sn.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, sn.ID); err != nil {
			return err
		}
		return settle(ctx, tx, sn.WorkloadID)
	})
}

// SkipScan marks a snapshot as not scannable, with the reason.
func (s *Store) SkipScan(ctx context.Context, snapshotID int64, reason string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stage_manifest WHERE snapshot_id = ?`, snapshotID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			// Not worth an alert for a workload that never was readable.
			`UPDATE snapshots SET state = 'skipped', error = ?,
			   alert = CASE WHEN (SELECT head_seq FROM workloads w WHERE w.id = workload_id) > 0 THEN 'unscanned' ELSE '' END
			 WHERE id = ? AND state = 'scanning'`, reason, snapshotID)
		return err
	})
}

// recomputeVerdicts derives every scanned snapshot's verdict from the
// findings. A finding counts until it is marked as a false positive: knowing
// about malware does not remove it from the backup.
//
//   - infected: a malware or IOC finding is bound to a file version
//     that the snapshot contains.
//   - suspicious: the snapshot has an anomaly finding of its own, or it
//     still contains files from it, or copies of them, that amount to at
//     least half of what an earlier anomaly flagged. Encrypted files do not become clean by being
//     backed up a second time.
//     A mass deletion lasts until at least half of the files are back.
//   - unknown: neither, but the backup server's own check found damaged
//     data, or the content of some file could not be read. A
//     snapshot is never called clean on the strength of files nobody saw.
//     Disk images are exempt: their blocks are read only on demand.
//   - clean: none of the above.
func recomputeVerdicts(ctx context.Context, tx *sql.Tx, workloadID int64) error {
	// Both lists hold spans of backups. They are put together once, not for each
	// backup of the machine.
	if _, err := tx.ExecContext(ctx,
		`WITH infected AS MATERIALIZED (
		   SELECT DISTINCT v.first_seq, v.last_seq FROM findings f JOIN file_versions v ON v.id = f.file_version_id
		   WHERE f.workload_id = ?1 AND f.status <> 'false_positive' AND f.kind IN ('malware', 'ioc')),
		 unread AS MATERIALIZED (
		   SELECT DISTINCT v.first_seq, v.last_seq FROM file_versions v INDEXED BY file_versions_unread
		   WHERE v.workload_id = ?1 AND `+unreadVersion+`)
		 UPDATE snapshots SET verdict = CASE
		   WHEN EXISTS (
		     SELECT 1 FROM infected v
		     WHERE v.first_seq <= snapshots.seq AND (v.last_seq IS NULL OR v.last_seq >= snapshots.seq))
		     THEN 'infected'
		   WHEN EXISTS (
		     SELECT 1 FROM findings f
		     WHERE f.snapshot_id = snapshots.id AND f.status <> 'false_positive' AND f.kind = 'anomaly')
		     THEN 'suspicious'
		   WHEN snapshots.verify = 'failed' THEN 'unknown'
		   WHEN (SELECT kind FROM workloads w WHERE w.id = snapshots.workload_id) = 'files' AND EXISTS (
		     SELECT 1 FROM unread v
		     WHERE v.first_seq <= snapshots.seq AND (v.last_seq IS NULL OR v.last_seq >= snapshots.seq))
		     THEN 'unknown'
		   ELSE 'clean' END
		 WHERE workload_id = ?1 AND seq IS NOT NULL`, workloadID); err != nil {
		return fmt.Errorf("recompute verdicts: %w", err)
	}

	type anomaly struct{ seq, flagged int64 }
	rows, err := tx.QueryContext(ctx,
		`SELECT sn.seq, (SELECT count(*) FROM file_versions v
		                 WHERE v.workload_id = sn.workload_id AND v.first_seq = sn.seq AND v.incident = sn.seq)
		 FROM findings f JOIN snapshots sn ON sn.id = f.snapshot_id
		 WHERE f.workload_id = ? AND f.status <> 'false_positive' AND f.kind = 'anomaly' AND f.rule <> ? AND sn.seq IS NOT NULL
		 GROUP BY sn.seq`, workloadID, RuleDeletion)
	if err != nil {
		return err
	}
	var anomalies []anomaly
	for rows.Next() {
		var a anomaly
		if err := rows.Scan(&a.seq, &a.flagged); err != nil {
			rows.Close()
			return err
		}
		if a.flagged > 0 {
			anomalies = append(anomalies, a)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range anomalies {
		// Later snapshots that still hold at least half of the flagged files.
		if _, err := tx.ExecContext(ctx,
			`UPDATE snapshots SET verdict = 'suspicious'
			 WHERE workload_id = ? AND seq > ? AND verdict IN ('clean', 'unknown')
			   AND (SELECT count(*) FROM file_versions v
			        WHERE v.workload_id = snapshots.workload_id AND v.incident = ?
			          AND v.first_seq <= snapshots.seq AND (v.last_seq IS NULL OR v.last_seq >= snapshots.seq)) * 2 >= ?`,
			workloadID, a.seq, a.seq, a.flagged); err != nil {
			return fmt.Errorf("propagate anomaly: %w", err)
		}
	}
	if err := propagateDeletions(ctx, tx, workloadID); err != nil {
		return err
	}
	// What a scan called clean is not, once the machine is known to have been
	// in other hands at the time.
	if _, err := tx.ExecContext(ctx,
		`UPDATE snapshots SET verdict = 'suspicious'
		 WHERE workload_id = ? AND seq IS NOT NULL AND verdict = 'clean'
		   AND taken_at >= (SELECT reported_since FROM workloads WHERE id = snapshots.workload_id)`, workloadID); err != nil {
		return fmt.Errorf("apply the report: %w", err)
	}
	return nil
}

// propagateDeletions keeps the snapshots after a mass deletion suspicious
// until half of the files are back at their old paths. Otherwise the next
// backup of an empty directory would be the last clean one.
func propagateDeletions(ctx context.Context, tx *sql.Tx, workloadID int64) error {
	type deletion struct{ seq, removed, head int64 }
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT sn.seq, coalesce(json_extract(sn.stats, '$.removed'), 0), w.head_seq
		 FROM findings f JOIN snapshots sn ON sn.id = f.snapshot_id JOIN workloads w ON w.id = f.workload_id
		 WHERE f.workload_id = ? AND f.status <> 'false_positive' AND f.rule = ? AND sn.seq IS NOT NULL`,
		workloadID, RuleDeletion)
	if err != nil {
		return err
	}
	var list []deletion
	for rows.Next() {
		var d deletion
		if err := rows.Scan(&d.seq, &d.removed, &d.head); err != nil {
			rows.Close()
			return err
		}
		if d.head > d.seq {
			list = append(list, d)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range list {
		// change[i] is by how much the number of files that are back differs
		// between the snapshots seq+i-1 and seq+i. Versions of one path never
		// overlap, so none is counted twice.
		change := make([]int64, d.head-d.seq+2)
		rows, err := tx.QueryContext(ctx,
			`SELECT v.first_seq, coalesce(v.last_seq, ?1) FROM file_versions old
			 JOIN file_versions v ON v.path = old.path AND v.workload_id = old.workload_id AND v.first_seq > ?2
			 WHERE old.workload_id = ?3 AND old.last_seq = ?2 - 1 AND NOT EXISTS (
			   SELECT 1 FROM file_versions n WHERE n.path = old.path AND n.workload_id = old.workload_id AND n.first_seq = ?2)`,
			d.head, d.seq, workloadID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var first, last int64
			if err := rows.Scan(&first, &last); err != nil {
				rows.Close()
				return err
			}
			change[first-d.seq]++
			change[last-d.seq+1]--
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var back int64
		for i := int64(1); i <= d.head-d.seq; i++ {
			if back += change[i]; back*2 >= d.removed {
				// Settled for good. Tidying up in the months after a restore
				// must not bring the old alarm back.
				break
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE snapshots SET verdict = 'suspicious' WHERE workload_id = ? AND seq = ? AND verdict IN ('clean', 'unknown')`,
				workloadID, d.seq+i); err != nil {
				return fmt.Errorf("propagate deletion: %w", err)
			}
		}
	}
	return nil
}

// RecomputeVerdicts refreshes the verdicts of a workload after findings
// changed outside a scan.
func (s *Store) RecomputeVerdicts(ctx context.Context, workloadID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return recomputeVerdicts(ctx, tx, workloadID) })
}
