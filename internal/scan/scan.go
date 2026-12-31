// Package scan turns one snapshot into index entries, statistics and
// findings.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"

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
	// SpoolRoom is how many bytes may wait there, for all scans together.
	SpoolRoom int64
}

const (
	manifestBatch = 2000
	analysisBatch = 500
	spoolFiles    = 500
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

	roomOnce sync.Once
	room     *semaphore.Weighted
	roomSize int64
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
	contentIDs := len(seen) > 0
	seen = nil
	// The findings about single files: sensitive data, and files cut short.
	var sensitive []store.NewFinding
	var incomplete int
	all := wanted == facts.Files

	useEngines := set.Active() && kind == source.KindFiles
	var mu sync.Mutex
	var refused, failed []string // digests the engines did not check
	// Checking a file with ClamAV takes far longer than storing the result, and
	// another scan may be about to check the same file.
	var pool *verdicts
	if !set.Runs("clamav") {
		pool = &verdicts{store: sc.Store, ruleset: set.ID}
	}
	fd, ctx := sc.feed(ctx, func(ctx context.Context, sp *spool) error {
		no, bad, err := sc.runEngines(ctx, set, sp, time.Time{}, pool)
		mu.Lock()
		defer mu.Unlock()
		refused, failed = append(refused, no...), append(failed, bad...)
		return err
	})
	defer fd.close()

	results := make([]store.Analysed, 0, analysisBatch)
	flush := func() error {
		err := sc.Store.StageAnalysis(ctx, snapshotID, results)
		results = results[:0]
		return err
	}

	// record takes in what reading a file gave. The caller must own fd.
	record := func(o examined) error {
		if o.skipped {
			results = append(results, store.Analysed{Path: o.Path, Flags: store.FlagSkipped})
			return nil
		}
		if o.body != nil {
			tmp, err := fd.create(o.Size)
			if err != nil {
				return err
			}
			o.tmp = tmp
			_, err = tmp.Write(o.body)
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				fd.drop(tmp)
				return fmt.Errorf("read %s: %w", o.Path, err)
			}
		}
		res := o.res
		flags := store.FlagAnalysed
		switch {
		case o.tmp != nil:
			// The scan is not committed unless the engines get through;
			// MarkUnchecked takes back what they did not check.
			flags |= checkedBy(set)
		case useEngines:
			flags |= store.FlagUnchecked
		}
		if kind == source.KindFiles && res.Type.Name == "data" && res.Size >= 4096 &&
			res.HighFraction >= 0.9 && analyze.TypeMismatch(o.Path, res.Type) {
			flags |= store.FlagMismatch
		}
		results = append(results, store.Analysed{
			Path: o.Path, SHA256: res.SHA256, Entropy: res.Entropy,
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
				Path: o.Path, SHA256: res.SHA256, Detail: detail,
			})
		}
		if o.bad != nil && incomplete < maxIncomplete {
			incomplete++
			sensitive = append(sensitive, incompleteFinding(o.Path, res.SHA256, o.bad))
		}
		if o.tmp != nil && fd.add(o.tmp, res.SHA256, o.Size) {
			fd.flush()
		}
		if len(results) >= analysisBatch {
			return flush()
		}
		return nil
	}

	// Small files are examined by several goroutines while the next ones are
	// read. Their results are recorded in the order of reading.
	queue := make(chan chan examined, 2*examiners())
	recorded := make(chan struct{})
	go func() {
		defer close(recorded)
		for next := range queue {
			// After a failure the rest is thrown away, so that the reading does
			// not wait for a place in the queue.
			if o := <-next; o.idle != nil {
				close(o.idle)
			} else if ctx.Err() == nil {
				if err := record(o); err != nil {
					fd.fail(err)
				}
			}
		}
	}()
	err = src.Contents(ctx, snap, want, all, func(e source.Entry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Size <= smallFile {
			in := &readerErr{r: r}
			body, err := io.ReadAll(io.LimitReader(in, e.Size+1))
			if err != nil || int64(len(body)) != e.Size {
				return ctx.Err() // counts as unread, see below
			}
			next := make(chan examined, 1)
			queue <- next
			go func() {
				o, _, _ := sc.examine(e, kind, bytes.NewReader(body), io.Discard) // neither side can fail
				if useEngines && e.Size <= sc.Options.EngineMaxSize {
					o.body = body
				}
				next <- o
			}()
			return nil
		}

		// A large file is passed on while it is read. Until it is recorded, fd
		// belongs to this goroutine.
		next, idle := make(chan examined, 1), make(chan struct{})
		next <- examined{idle: idle}
		queue <- next
		<-idle
		if err := ctx.Err(); err != nil {
			return err
		}
		w := io.Discard
		var tmp *os.File
		if useEngines && e.Size <= sc.Options.EngineMaxSize {
			var err error
			if tmp, err = fd.create(e.Size); err != nil {
				return err
			}
			w = tmp
		}
		in := &readerErr{r: r}
		o, n, err := sc.examine(e, kind, io.LimitReader(in, sc.Options.MaxFileSize+1), w)
		o.tmp = tmp
		if tmp != nil {
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err != nil || n != e.Size {
				fd.drop(tmp)
			}
		}
		switch {
		case err != nil && in.err != nil && ctx.Err() == nil:
			// One damaged file must not cost the verdict on all others; it
			// counts as unread. A broken archive stream ends the scan in
			// the adapter.
			return nil
		case err != nil:
			return fmt.Errorf("read %s: %w", e.Path, err)
		case n > sc.Options.MaxFileSize:
			// Larger than the manifest claimed; treat as not analysed.
			return record(examined{Entry: e, skipped: true})
		case n != e.Size:
			// The tool gave up halfway, or the file is not the one listed.
			// Without a result it counts as unread.
			return nil
		}
		return record(o)
	})
	close(queue)
	<-recorded
	if errors.Is(err, source.ErrNoContent) {
		err = nil
	}
	if err := fd.finish(err); err != nil {
		return nil, err
	}
	if err := pool.flush(ctx); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if contentIDs {
		if err := sc.Store.StageSameContent(ctx, snapshotID); err != nil {
			return nil, err
		}
	}
	return sensitive, sc.Store.MarkUnchecked(ctx, snapshotID, refused, failed)
}

// smallFile is the size up to which a file is read into memory and examined
// beside the reading.
const smallFile = 1 << 20

// examiners is how many files are examined at the same time, give or take the
// ones that wait to be recorded.
func examiners() int { return min(runtime.GOMAXPROCS(0), 8) }

// examined is what reading one file gave.
type examined struct {
	source.Entry
	res     analyze.Result
	bad     *analyze.Incomplete
	body    []byte   // content that still has to get to the engines
	tmp     *os.File // or the file it was written to
	skipped bool     // larger than allowed
	// idle is set instead of all others to learn when everything before is
	// recorded.
	idle chan struct{}
}

// examine reads the content of a file to its end, copies it to w and returns
// how long it was.
func (sc *Scanner) examine(e source.Entry, kind string, r io.Reader, w io.Writer) (o examined, n int64, err error) {
	o.Entry = e
	an := analyze.New(sc.Options.Sensitive && kind == source.KindFiles)
	an.Named(e.Path)
	w = io.MultiWriter(an, w)
	var whole *analyze.Checker
	if kind == source.KindFiles {
		if whole = analyze.NewChecker(e.Path); whole != nil {
			defer whole.Close()
			w = io.MultiWriter(w, whole)
		}
	}
	if n, err = io.Copy(w, r); err != nil || n != e.Size {
		return o, n, err
	}
	o.res = an.Finish(e.Path)
	if whole != nil {
		o.bad = whole.Finish()
	}
	return o, n, nil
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
// Verdicts from before since do not count. With a pool the verdicts go there and
// the caller has to flush it.
func (sc *Scanner) runEngines(ctx context.Context, set *engine.Set, sp *spool, since time.Time, pool *verdicts) (refused, failed []string, err error) {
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
		if known[sha] || pool.has(sha) {
			sp.drop(name)
			continue
		}
		pending[name] = sha
	}
	if len(pending) == 0 {
		return nil, nil, nil
	}
	res, err := set.ScanFreeing(ctx, sp.dir, sp.drop)
	if err != nil {
		return nil, nil, err
	}
	matches := make(map[string]string, len(pending))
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
		matches[sha] = string(enc)
	}
	if pool != nil {
		return refused, failed, pool.add(ctx, matches, partial)
	}
	return refused, failed, sc.Store.PutVerdicts(ctx, set.ID, matches, partial)
}

const (
	maxVerdicts   = 50_000
	maxVerdictAge = 30 * time.Second
)

// verdicts collects what the engines say during a scan. Digests are random, so
// every small batch would change pages all over the index of the database. What
// is not stored yet when a scan is interrupted is checked again.
type verdicts struct {
	store   *store.Store
	ruleset string

	mu      sync.Mutex
	matches map[string]string
	partial map[string]bool
	begun   time.Time // when the oldest entry came
}

func (v *verdicts) has(sha string) bool {
	if v == nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.matches[sha]
	return ok && !v.partial[sha]
}

func (v *verdicts) add(ctx context.Context, matches map[string]string, partial map[string]bool) error {
	v.mu.Lock()
	if len(v.matches) == 0 {
		v.matches, v.partial, v.begun = map[string]string{}, map[string]bool{}, time.Now()
	}
	for sha, m := range matches {
		v.matches[sha], v.partial[sha] = m, partial[sha]
	}
	full := len(v.matches) >= maxVerdicts || time.Since(v.begun) >= maxVerdictAge
	v.mu.Unlock()
	if full {
		return v.flush(ctx)
	}
	return nil
}

func (v *verdicts) flush(ctx context.Context) error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	matches, partial := v.matches, v.partial
	v.matches, v.partial = nil, nil
	v.mu.Unlock()
	return v.store.PutVerdicts(ctx, v.ruleset, matches, partial)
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
