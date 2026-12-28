// Package scan turns one snapshot into index entries, statistics and
// findings.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Options bound what a scan reads.
type Options struct {
	// MaxFileSize is the largest file whose content is read at all.
	MaxFileSize int64
	// EngineMaxSize is the largest file handed to the signature engines.
	EngineMaxSize int64
	// Sensitive enables sensitive-data pattern matching on text files.
	Sensitive bool
	// SpoolDir receives the files waiting for the signature engines. It
	// should be on volatile, non-executable storage.
	SpoolDir string
}

const (
	manifestBatch = 2000
	analysisBatch = 500
	spoolFiles    = 200
	spoolBytes    = 64 << 20
	maxSensitive  = 500
	maxNotes      = 50
	maxIncomplete = 200
	history       = 14
)

// Scanner runs scans.
type Scanner struct {
	Store   *store.Store
	Engines *engine.Manager
	Options Options
	Log     *slog.Logger
}

// Scan reads one snapshot through src and commits the result. On error
// nothing is committed.
func (sc *Scanner) Scan(ctx context.Context, src source.Source, wl store.Workload, sn store.Snapshot) error {
	start := time.Now()
	set, err := sc.Engines.Ready()
	if err != nil {
		return err
	}
	lim := store.ReadLimits{MaxSize: sc.Options.MaxFileSize, EngineMaxSize: sc.Options.EngineMaxSize}
	if set.Active() && wl.Kind == source.KindFiles {
		lim.Ruleset, lim.Engines = set.ID, checkedBy(set)
	}
	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}

	if err := sc.stage(ctx, src, &snap, sn.ID); err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	if err := sc.Store.ClassifyStage(ctx, sn.ID, wl.ID, lim); err != nil {
		return err
	}

	stats := Stats{Kind: wl.Kind, First: wl.HeadSeq == 0}
	facts, err := sc.Store.ScanFacts(ctx, sn.ID, wl.ID)
	if err != nil {
		return err
	}
	stats.ScanFacts = facts
	hist, err := sc.Store.History(ctx, wl.ID, history)
	if err != nil {
		return err
	}
	stats.baseline(hist)

	// A disk image is only read when the amount of change is out of
	// character: stage one gates the expensive stage two.
	readContent := wl.Kind != source.KindImage || stats.churnAnomalous()
	var sensitive []store.NewFinding
	if readContent {
		if sensitive, err = sc.contents(ctx, src, snap, sn.ID, wl.ID, wl.Kind, set, facts); err != nil {
			return fmt.Errorf("read contents: %w", err)
		}
	}

	score, findings, err := sc.judge(ctx, sn.ID, wl, &stats, hist)
	if err != nil {
		return err
	}
	if wl.Kind == source.KindFiles {
		if err := sc.Store.CarryIncidents(ctx, sn.ID, wl.ID); err != nil {
			return err
		}
	}

	hits, err := sc.Store.StagedContentHits(ctx, sn.ID, lim.Ruleset)
	if err != nil {
		return err
	}
	findings = append(findings, hitFindings(hits, set)...)
	findings = append(findings, sensitive...)

	stats.DurationMS = time.Since(start).Milliseconds()
	return sc.Store.ApplyScan(ctx, sn.ID, wl.ID, store.ScanOutcome{Stats: stats, Score: score, Findings: findings, Size: snap.Size})
}

// judge decides from the staged and analysed files whether the snapshot looks
// like the result of an attack. Scans and drills share it.
func (sc *Scanner) judge(ctx context.Context, snapshotID int64, wl store.Workload, stats *Stats,
	hist []json.RawMessage) (score float64, findings []store.NewFinding, err error) {

	if wl.Kind == source.KindFiles {
		if err := sc.Store.ResolveRechecks(ctx, snapshotID, wl.ID); err != nil {
			return 0, nil, err
		}
		if _, err := sc.Store.MarkEncrypted(ctx, snapshotID, wl.ID); err != nil {
			return 0, nil, err
		}
	}
	if stats.ScanFacts, err = sc.Store.ScanFacts(ctx, snapshotID, wl.ID); err != nil {
		return 0, nil, err
	}
	stats.baseline(hist)
	if wl.Kind == source.KindImage && stats.imageEncrypted() {
		// The marks are what lets later snapshots that still hold these
		// blocks inherit the verdict.
		if stats.Encrypted, err = sc.Store.MarkHighEntropy(ctx, snapshotID); err != nil {
			return 0, nil, err
		}
	}

	var incident []string
	if wl.Kind == source.KindFiles && !stats.First {
		notes, paths, err := sc.nameIndicators(ctx, snapshotID, wl.ID, stats)
		if err != nil {
			return 0, nil, err
		}
		findings, incident = append(findings, notes...), paths
	}

	samples, err := sc.Store.StagedEncryptedSample(ctx, snapshotID, 25)
	if err != nil {
		return 0, nil, err
	}
	score, anomaly := stats.evaluate(samples)
	if lost := stats.deletion(); lost != nil {
		score = max(score, 50)
		findings = append(findings, *lost)
	}
	if anomaly != nil {
		findings = append(findings, *anomaly)
		if err := sc.Store.MarkIncident(ctx, snapshotID, incident); err != nil {
			return 0, nil, err
		}
	}
	if wl.Kind == source.KindFiles && !stats.First {
		changed, gone, err := sc.Store.CanaryChanges(ctx, snapshotID, wl.ID)
		if err != nil {
			return 0, nil, err
		}
		if touched := stats.canaries(changed, gone); touched != nil {
			score = max(score, 50)
			findings = append(findings, *touched)
			// Later backups that still hold the changed file inherit the verdict.
			if err := sc.Store.MarkDestroyed(ctx, snapshotID, changed); err != nil {
				return 0, nil, err
			}
		}
	}
	return score, findings, nil
}

// stage loads the manifest into the staging table and records its total size
// in snap.
func (sc *Scanner) stage(ctx context.Context, src source.Source, snap *source.Snapshot, snapshotID int64) error {
	batch := make([]store.StagedFile, 0, manifestBatch)
	flush := func() error {
		err := sc.Store.StageManifest(ctx, snapshotID, batch)
		batch = batch[:0]
		return err
	}
	var size int64
	err := src.Manifest(ctx, *snap, func(e source.Entry) error {
		size += e.Size
		batch = append(batch, store.StagedFile{
			Path: e.Path, Size: e.Size, MTime: e.MTime, ContentID: e.ContentID, Ref: e.Ref, Token: e.Token,
		})
		if len(batch) == manifestBatch {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	snap.Size = size
	return flush()
}

// contents reads the changed files, analyses them and feeds the signature
// engines.
func (sc *Scanner) contents(ctx context.Context, src source.Source, snap source.Snapshot, snapshotID, workloadID int64,
	kind string, set *engine.Set, facts store.ScanFacts) ([]store.NewFinding, error) {

	// One read per distinct content is enough.
	seen := map[string]struct{}{}
	var want []source.Entry
	var wanted int64
	err := sc.Store.StageWanted(ctx, snapshotID, workloadID, kind == source.KindFiles, func(f store.StagedFile) {
		wanted++
		if f.ContentID != "" {
			if _, dup := seen[f.ContentID]; dup {
				return
			}
			seen[f.ContentID] = struct{}{}
		}
		want = append(want, source.Entry{Path: f.Path, Size: f.Size, MTime: f.MTime, ContentID: f.ContentID, Ref: f.Ref})
	})
	if err != nil || wanted == 0 {
		return nil, err
	}
	seen = nil
	// The findings about single files: sensitive data, and files cut short.
	var sensitive []store.NewFinding
	var incomplete int
	all := wanted == facts.Files

	useEngines := set.Active() && kind == source.KindFiles
	parent := ctx
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	chk := &checks{sc: sc, set: set, cancel: cancel, slots: make(chan struct{}, engineWorkers)}
	defer chk.wg.Wait()
	var sp *spool
	if useEngines {
		if sp, err = newSpool(sc.Options.SpoolDir); err != nil {
			return nil, err
		}
		defer func() { sp.close() }()
	}

	results := make([]store.Analysed, 0, analysisBatch)
	flush := func() error {
		err := sc.Store.StageAnalysis(ctx, snapshotID, results)
		results = results[:0]
		return err
	}
	scanSpool := func() error {
		if sp == nil || len(sp.files) == 0 {
			return nil
		}
		next, err := newSpool(sc.Options.SpoolDir)
		if err != nil {
			return err
		}
		chk.start(ctx, sp)
		sp = next
		return nil
	}

	err = src.Contents(ctx, snap, want, all, func(e source.Entry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		an := analyze.New(sc.Options.Sensitive && kind == source.KindFiles)
		an.Named(e.Path)
		var w io.Writer = an
		var whole *analyze.Checker
		if kind == source.KindFiles {
			if whole = analyze.NewChecker(e.Path); whole != nil {
				defer whole.Close()
				w = io.MultiWriter(an, whole)
			}
		}
		var tmp *os.File
		if sp != nil && e.Size <= sc.Options.EngineMaxSize {
			if tmp, err = sp.create(); err != nil {
				return err
			}
			w = io.MultiWriter(w, tmp)
		}
		in := &readerErr{r: r}
		n, err := io.Copy(w, io.LimitReader(in, sc.Options.MaxFileSize+1))
		if tmp != nil {
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			if tmp != nil {
				os.Remove(tmp.Name())
			}
			// One damaged file must not cost the verdict on all others; it
			// counts as unread. A broken archive stream ends the scan in
			// the adapter.
			if in.err != nil && ctx.Err() == nil {
				return nil
			}
			return fmt.Errorf("read %s: %w", e.Path, err)
		}
		if n > sc.Options.MaxFileSize {
			// Larger than the manifest claimed; treat as not analysed.
			if tmp != nil {
				os.Remove(tmp.Name())
			}
			results = append(results, store.Analysed{Path: e.Path, Flags: store.FlagSkipped})
			return nil
		}
		if n != e.Size {
			// The tool gave up halfway, or the file is not the one listed.
			// Without a result it counts as unread.
			if tmp != nil {
				os.Remove(tmp.Name())
			}
			return nil
		}
		res := an.Finish(e.Path)
		flags := store.FlagAnalysed
		switch {
		case tmp != nil:
			// The scan is not committed unless the engines get through;
			// MarkUnchecked takes back what they did not check.
			flags |= checkedBy(set)
		case useEngines:
			flags |= store.FlagUnchecked
		}
		if kind == source.KindFiles && res.Type.Name == "data" && res.Size >= 4096 &&
			res.HighFraction >= 0.9 && analyze.TypeMismatch(e.Path, res.Type) {
			flags |= store.FlagMismatch
		}
		results = append(results, store.Analysed{
			Path: e.Path, ContentID: e.ContentID, SHA256: res.SHA256, Entropy: res.Entropy,
			HighFrac: res.HighFraction, Type: res.Type.Name, Flags: flags,
		})
		if len(res.Sensitive) > 0 && len(sensitive) < maxSensitive {
			top := analyze.TopCategory(res.Sensitive)
			detail := map[string]any{}
			for category, n := range res.Sensitive {
				detail[category] = n
			}
			if excerpt := res.Excerpts[top]; excerpt != "" {
				detail["excerpt"] = excerpt
			}
			sensitive = append(sensitive, store.NewFinding{
				Kind: store.KindSensitive, Severity: "info", Engine: "patterns", Rule: top,
				Path: e.Path, SHA256: res.SHA256, Detail: detail,
			})
		}
		if whole != nil && incomplete < maxIncomplete {
			if bad := whole.Finish(); bad != nil {
				incomplete++
				sensitive = append(sensitive, incompleteFinding(e.Path, res.SHA256, bad))
			}
		}
		if tmp != nil {
			sp.add(tmp.Name(), res.SHA256, n)
			if len(sp.files) >= spoolFiles || sp.bytes >= spoolBytes {
				if err := scanSpool(); err != nil {
					return err
				}
			}
		}
		if len(results) >= analysisBatch {
			return flush()
		}
		return nil
	})
	if errors.Is(err, source.ErrNoContent) {
		err = nil
	}
	if err != nil {
		// Report the engine that failed, not the reading it interrupted.
		if cause := context.Cause(ctx); cause != nil && parent.Err() == nil {
			err = cause
		}
		return nil, err
	}
	if err := scanSpool(); err != nil {
		return nil, err
	}
	if err := chk.wait(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return sensitive, sc.Store.MarkUnchecked(ctx, snapshotID, chk.refused, chk.failed)
}

// incompleteFinding reports a dump, a database or an archive that is not
// whole. It does not change the verdict: the file is broken, not hostile.
func incompleteFinding(path, sha string, bad *analyze.Incomplete) store.NewFinding {
	severity := "low"
	if bad.Database {
		severity = "high"
	}
	return store.NewFinding{
		Kind: store.KindIndicator, Severity: severity, Engine: store.EngineIntegrity, Rule: store.RuleIncomplete,
		Path: path, SHA256: sha, Detail: map[string]string{"format": bad.Format, "problem": bad.Problem},
	}
}

// readerErr remembers that reading failed, as opposed to writing the copy.
type readerErr struct {
	r   io.Reader
	err error
}

func (r *readerErr) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// runEngines scans the spooled files whose content has no cached verdict
// yet, records the verdicts and empties the spool. It returns the digests of
// files that ClamAV refused for their size and of files an engine failed on.
// Verdicts from before since do not count.
func (sc *Scanner) runEngines(ctx context.Context, set *engine.Set, sp *spool, since time.Time) (refused, failed []string, err error) {
	shas := make([]string, 0, len(sp.files))
	for sha := range sp.files {
		shas = append(shas, sha)
	}
	known, err := sc.Store.VerdictsKnown(ctx, set.ID, since, shas)
	if err != nil {
		return nil, nil, err
	}
	pending := map[string]string{} // spool file name -> sha
	for sha, name := range sp.files {
		if known[sha] {
			os.Remove(filepath.Join(sp.dir, name))
			continue
		}
		pending[name] = sha
	}
	if len(pending) == 0 {
		return nil, nil, nil
	}
	res, err := set.ScanDir(ctx, sp.dir)
	if err != nil {
		return nil, nil, err
	}
	verdicts := make(map[string]string, len(pending))
	partial := map[string]bool{}
	for name, sha := range pending {
		m := res.Matches[name]
		if m == nil {
			m = []engine.Match{}
		}
		if res.Failed[name] {
			failed = append(failed, sha)
		} else if res.Refused[name] {
			refused = append(refused, sha)
		}
		// An incomplete check is only worth remembering for what it found.
		if res.Failed[name] || res.Refused[name] {
			if len(m) == 0 {
				continue
			}
			partial[sha] = true
		}
		enc, err := json.Marshal(m)
		if err != nil {
			return nil, nil, err
		}
		verdicts[sha] = string(enc)
	}
	return refused, failed, sc.Store.PutVerdicts(ctx, set.ID, verdicts, partial)
}

func hitFindings(hits []store.ContentHit, set *engine.Set) []store.NewFinding {
	var out []store.NewFinding
	for _, h := range hits {
		if h.Matches == "" {
			out = append(out, store.NewFinding{
				Kind: store.KindIOC, Severity: "critical", Engine: "hashlist", Rule: h.Rule,
				Path: h.Path, SHA256: h.SHA256, Detail: map[string]string{"label": h.Label},
			})
			continue
		}
		var ms []engine.Match
		if json.Unmarshal([]byte(h.Matches), &ms) != nil {
			continue
		}
		for _, m := range ms {
			kind, sev := rate(m, set)
			out = append(out, store.NewFinding{
				Kind: kind, Severity: sev, Engine: m.Engine, Rule: m.Rule,
				Path: h.Path, SHA256: h.SHA256, Detail: map[string]string{},
			})
		}
	}
	return out
}

// rate returns the kind and the severity of a match.
func rate(m engine.Match, set *engine.Set) (kind, severity string) {
	switch {
	case m.Engine == "clamav":
		return store.KindMalware, "critical"
	case m.Weak || set.Weak(m.Rule):
		return store.KindIndicator, "medium"
	}
	return store.KindMalware, "high"
}
