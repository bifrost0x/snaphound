package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	maxBad     = 50
	maxMatches = 200
	hashBatch  = 200 // files looked up in the hash lists at a time
)

// CheckRequest says how to check a backup that somebody picked.
type CheckRequest struct {
	Yara, Clam bool
	// Since is when it was asked for. Content that the engines saw after that,
	// in this backup or another one, is not read again.
	Since time.Time
	// Progress is called with the files done and all there are.
	Progress func(done, total int)
}

// CheckMatch is a hit in a backup that is not in the index.
type CheckMatch struct {
	Path   string `json:"path"`
	Engine string `json:"engine"`
	Rule   string `json:"rule"`
	// Weak marks a hit that only deserves a look.
	Weak bool `json:"weak,omitempty"`
	// Expected marks one that raises no alarm: the file is on the list of known
	// files, or the machine keeps malware on purpose.
	Expected bool `json:"expected,omitempty"`
}

// CheckResult is the outcome of a check.
type CheckResult struct {
	// Indexed is set for a scanned backup: its files were compared with what
	// the scan had seen, and hits are findings. For another one they are in
	// Matches.
	Indexed bool `json:"indexed"`
	Files   int  `json:"files"`
	// Done counts the files that were read and are as expected, Known those of
	// them whose content was checked already since the request.
	Done  int   `json:"done"`
	Known int   `json:"known"`
	Bytes int64 `json:"bytes"`
	// TooLarge files were left out or not shown to the engines, Missed ones an
	// engine did not get through.
	TooLarge int `json:"too_large"`
	Missed   int `json:"missed"`
	// Unreadable files gave no content, Changed ones other content than before.
	Unreadable int      `json:"unreadable"`
	Changed    int      `json:"changed"`
	Bad        []string `json:"bad"`
	// Recovered files could not be read by the scan and were now; Unread ones
	// still cannot.
	Recovered int `json:"recovered"`
	Unread    int `json:"unread"`
	Found     int `json:"found"`
	// Serious counts the Matches that are neither weak nor expected.
	Serious    int          `json:"serious"`
	Matches    []CheckMatch `json:"matches"`
	DurationMS int64        `json:"duration_ms"`
}

func (r *CheckResult) bad(path string) {
	if len(r.Bad) < maxBad {
		r.Bad = append(r.Bad, path)
	}
}

// Check reads a backup again and has the chosen engines look at all of its
// files, whether they have seen them before or not. A scanned backup keeps its
// result while this goes on; what is found is added to it. In the newest one,
// the files that the scan could not read are tried once more and judged as in a
// scan. The result is valid as far as it goes when an error is returned.
func (sc *Scanner) Check(ctx context.Context, src source.Source, wl store.Workload, sn store.Snapshot, req CheckRequest) (res CheckResult, err error) {
	start := time.Now()
	res = CheckResult{Indexed: sn.Seq != nil, Bad: []string{}, Matches: []CheckMatch{}}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()
	if wl.Kind != source.KindFiles {
		return res, source.ErrNoContent
	}
	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}
	if !res.Indexed {
		err = sc.checkLoose(ctx, src, snap, wl, req, &res)
		return res, err
	}
	if *sn.Seq == wl.HeadSeq {
		if err := sc.reread(ctx, src, snap, wl, sn, &res); err != nil && !errors.Is(err, store.ErrNotNewest) {
			return res, fmt.Errorf("read what could not be read before: %w", err)
		}
	}
	if _, res.Unread, err = sc.Store.UnreadFiles(ctx, sn, 1); err != nil {
		return res, err
	}
	err = sc.checkIndexed(ctx, src, snap, wl, sn, req, &res)
	return res, err
}

// chosen returns the engines of the moment, reduced to the ones that were
// picked. Switching one of them off ends the check.
func (sc *Scanner) chosen(req CheckRequest) (*engine.Set, error) {
	if !req.Yara && !req.Clam {
		return nil, nil
	}
	set, err := sc.Engines.Ready()
	if err != nil {
		return nil, err
	}
	if req.Yara && !set.Runs("yara") {
		return nil, errors.New("no YARA rules are switched on")
	}
	if req.Clam && !set.Runs("clamav") {
		return nil, errors.New("ClamAV is switched off")
	}
	return set.Only(req.Yara, req.Clam), nil
}

// reader reads files one by one and hands them to the engines in batches.
type reader struct {
	sc      *Scanner
	sp      *spool
	flush   func(*spool) error
	engines bool
}

func (rd *reader) full(force bool) error {
	if rd.sp == nil || len(rd.sp.files) == 0 || !force && len(rd.sp.files) < spoolFiles && rd.sp.bytes < spoolBytes {
		return nil
	}
	if err := rd.flush(rd.sp); err != nil {
		return err
	}
	rd.sp.close()
	var err error
	rd.sp, err = newSpool(rd.sc.Options.SpoolDir)
	return err
}

// read returns the digest of one file, or "" if it cannot be read. keep tells
// whether the engines are to see it.
func (rd *reader) read(ctx context.Context, e source.Entry, r io.Reader, keep func(sha string) bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sum := sha256.New()
	var w io.Writer = sum
	var f *os.File
	if rd.engines && e.Size <= rd.sc.Options.EngineMaxSize {
		var err error
		if rd.sp == nil {
			if rd.sp, err = newSpool(rd.sc.Options.SpoolDir); err != nil {
				return "", err
			}
		}
		if f, err = rd.sp.create(); err != nil {
			return "", err
		}
		w = io.MultiWriter(sum, f)
	}
	in := &readerErr{r: r}
	n, err := io.Copy(w, io.LimitReader(in, e.Size+1))
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	sha := hex.EncodeToString(sum.Sum(nil))
	good := err == nil && n == e.Size
	if f != nil {
		if good && keep(sha) {
			rd.sp.add(f.Name(), sha, n)
		} else {
			os.Remove(f.Name())
		}
	}
	if err != nil && (in.err == nil || ctx.Err() != nil) {
		return "", err
	}
	if !good {
		return "", nil
	}
	return sha, rd.full(false)
}

func (sc *Scanner) checkIndexed(ctx context.Context, src source.Source, snap source.Snapshot, wl store.Workload, sn store.Snapshot,
	req CheckRequest, res *CheckResult) error {

	set, err := sc.chosen(req)
	if err != nil {
		return err
	}
	type file struct {
		size int64
		sha  string
	}
	need := map[string]file{}
	copies := map[string]int{}
	err = sc.Store.EachRead(ctx, wl.ID, *sn.Seq, func(path string, size int64, sha string) {
		res.Files++
		if set != nil && size > sc.Options.EngineMaxSize {
			res.TooLarge++
			return
		}
		need[path] = file{size, sha}
		copies[sha]++
	})
	if err != nil {
		return err
	}
	total := len(need)
	if set != nil {
		known, err := sc.Store.VerdictsKnown(ctx, set.ID, req.Since, slices.Collect(maps.Keys(copies)))
		if err != nil {
			return err
		}
		for sha := range known {
			res.Known += copies[sha]
			delete(copies, sha)
		}
		res.Done = res.Known
	}
	req.Progress(res.Done, total)

	var want []source.Entry
	listed := 0
	open := map[string]string{} // content to read, with the path it is read from
	err = src.Manifest(ctx, snap, func(e source.Entry) error {
		listed++
		snap.Size += e.Size
		f, ok := need[e.Path]
		if !ok || f.size != e.Size || copies[f.sha] == 0 {
			return nil
		}
		if _, dup := open[f.sha]; !dup {
			open[f.sha] = e.Path
			want = append(want, e)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}

	engines := checkedBy(set)
	rd := &reader{sc: sc, engines: set != nil, flush: func(sp *spool) error {
		now, err := sc.chosen(req)
		if err != nil {
			return err
		}
		n, missed, err := sc.checkSpool(ctx, now, sp, engines, req.Since)
		res.Found += n
		res.Missed += missed
		return err
	}}
	defer func() { rd.sp.close() }()
	err = src.Contents(ctx, snap, want, len(want) == listed, func(e source.Entry, r io.Reader) error {
		expected := need[e.Path].sha
		sha, err := rd.read(ctx, e, r, func(sha string) bool { return sha == expected })
		if err != nil || sha == "" {
			return err
		}
		res.Bytes += e.Size
		n := copies[expected]
		if sha != expected {
			res.Changed += n
			res.bad(e.Path)
		} else {
			res.Done += n
		}
		delete(copies, expected)
		req.Progress(res.Done+res.Changed, total)
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return err
	}
	if err := rd.full(true); err != nil {
		return err
	}
	// Whatever is left was not in the backup any more or gave no content.
	left := map[string]bool{}
	for path, f := range need {
		if n := copies[f.sha]; n > 0 {
			res.Unreadable++
			left[path] = true
		}
	}
	for _, path := range slices.Sorted(maps.Keys(left)) {
		res.bad(path)
	}
	return nil
}

// checkLoose checks a backup that was never scanned, because it is older than
// the history or its scan failed. There is nothing to compare it with, so only
// the engines and the hash lists speak.
func (sc *Scanner) checkLoose(ctx context.Context, src source.Source, snap source.Snapshot, wl store.Workload, req CheckRequest,
	res *CheckResult) error {

	set, err := sc.chosen(req)
	if err != nil {
		return err
	}
	var want []source.Entry
	once := map[string]bool{}
	twins := map[string]int{} // further files with the same content ID
	err = src.Manifest(ctx, snap, func(e source.Entry) error {
		res.Files++
		snap.Size += e.Size
		switch {
		case e.Size > sc.Options.MaxFileSize:
			res.TooLarge++
			return nil
		case e.ContentID != "" && once[e.ContentID]:
			twins[e.ContentID]++
			return nil
		}
		once[e.ContentID] = true
		want = append(want, e)
		return nil
	})
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	total := res.Files - res.TooLarge
	req.Progress(0, total)

	paths := map[string]string{} // digests of the files in the spool
	match := func(m CheckMatch) {
		m.Expected = m.Expected || wl.HoldsMalware
		res.Found++
		if !m.Weak && !m.Expected {
			res.Serious++
		}
		if len(res.Matches) < maxMatches {
			res.Matches = append(res.Matches, m)
		}
	}
	hashed := map[string]string{} // digests not looked up in the hash lists yet
	lookUp := func(force bool) error {
		if !force && len(hashed) < hashBatch {
			return nil
		}
		labels, err := sc.Store.HashLabels(ctx, slices.Collect(maps.Keys(hashed)))
		if err != nil {
			return err
		}
		for sha, list := range labels {
			match(CheckMatch{Path: hashed[sha], Engine: "hashlist", Rule: list})
		}
		clear(hashed)
		return nil
	}
	rd := &reader{sc: sc, engines: set != nil, flush: func(sp *spool) error {
		now, err := sc.chosen(req)
		if err != nil {
			return err
		}
		shas := slices.Collect(maps.Keys(sp.files))
		refused, failed, err := sc.runEngines(ctx, now, sp, req.Since)
		if err != nil {
			return err
		}
		res.Missed += len(refused) + len(failed)
		found, err := sc.Store.VerdictMatches(ctx, now.ID, shas)
		if err != nil {
			return err
		}
		known, err := sc.Store.Excused(ctx, slices.Collect(maps.Keys(found)))
		if err != nil {
			return err
		}
		for sha, raw := range found {
			var ms []engine.Match
			if err := json.Unmarshal([]byte(raw), &ms); err != nil {
				return err
			}
			for _, m := range ms {
				kind, _ := rate(m, now)
				match(CheckMatch{Path: paths[sha], Engine: m.Engine, Rule: m.Rule, Weak: kind != store.KindMalware, Expected: known[sha]})
			}
		}
		clear(paths)
		return nil
	}}
	defer func() { rd.sp.close() }()
	large := 0 // read for the hash lists only
	err = src.Contents(ctx, snap, want, len(want) == res.Files, func(e source.Entry, r io.Reader) error {
		sha, err := rd.read(ctx, e, r, func(sha string) bool {
			if paths[sha] == "" {
				paths[sha] = e.Path
			}
			return true
		})
		if err != nil || sha == "" {
			return err
		}
		res.Bytes += e.Size
		n := 1 + twins[e.ContentID]
		if set != nil && e.Size > sc.Options.EngineMaxSize {
			large += n
		} else {
			res.Done += n
		}
		req.Progress(res.Done+large, total)
		hashed[sha] = e.Path
		return lookUp(false)
	})
	if err != nil {
		return err
	}
	if err := rd.full(true); err != nil {
		return err
	}
	res.Unreadable = total - res.Done - large
	res.TooLarge += large
	return lookUp(true)
}

// reread tries the files of the newest scanned backup once more that the scan
// could not read, and judges them together with what it had seen.
func (sc *Scanner) reread(ctx context.Context, src source.Source, snap source.Snapshot, wl store.Workload, sn store.Snapshot, res *CheckResult) (err error) {
	if _, n, err := sc.Store.UnreadFiles(ctx, sn, 1); err != nil || n == 0 {
		return err
	}
	set, err := sc.Engines.Ready()
	if err != nil {
		return err
	}
	lim := store.ReadLimits{MaxSize: sc.Options.MaxFileSize, EngineMaxSize: sc.Options.EngineMaxSize}
	if set.Active() {
		lim.Ruleset, lim.Engines = set.ID, checkedBy(set)
	}
	if err := sc.Store.DropStage(ctx, sn.ID); err != nil {
		return err
	}
	defer func() {
		if derr := sc.Store.DropStage(context.WithoutCancel(ctx), sn.ID); err == nil {
			err = derr
		}
	}()
	if err := sc.stage(ctx, src, &snap, sn.ID); err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	if err := sc.Store.ClassifyStage(ctx, sn.ID, wl.ID, lim); err != nil {
		return err
	}
	if err := sc.Store.KeepUnread(ctx, sn.ID, wl.ID); err != nil {
		return err
	}
	// The staged files are not the whole backup, whatever their number.
	single, err := sc.contents(ctx, src, snap, sn.ID, wl.ID, wl.Kind, set, store.ScanFacts{Files: -1})
	if err != nil {
		return fmt.Errorf("read contents: %w", err)
	}
	if err := sc.Store.ResolveRechecks(ctx, sn.ID, wl.ID); err != nil {
		return err
	}
	if _, err := sc.Store.MarkEncrypted(ctx, sn.ID, wl.ID); err != nil {
		return err
	}
	facts, err := sc.Store.ScanFacts(ctx, sn.ID, wl.ID)
	if err != nil {
		return err
	}
	if facts.Caught == 0 {
		return nil // still unreadable
	}
	caught, err := sc.Store.CaughtBefore(ctx, sn.ID, wl.ID, *sn.Seq)
	if err != nil {
		return err
	}
	var stats Stats
	if err := json.Unmarshal(sn.Stats, &stats); err != nil {
		return fmt.Errorf("read the result of the scan: %w", err)
	}
	stats.Caught += caught
	stats.Encrypted += facts.Encrypted
	stats.Emptied += facts.Emptied
	stats.Analysed += facts.Analysed
	stats.NotAnalysed = max(0, stats.NotAnalysed-(facts.Caught-caught))
	stats.HighEntropy += facts.HighEntropy
	stats.Unchecked += facts.Unchecked
	stats.Unread = facts.Unread
	hist, err := sc.Store.History(ctx, wl.ID, history+1)
	if err != nil {
		return err
	}
	stats.baseline(hist[min(1, len(hist)):]) // the first one is this backup
	samples, err := sc.Store.StagedEncryptedSample(ctx, sn.ID, 25)
	if err != nil {
		return err
	}
	before := stats.Reasons
	score, anomaly := stats.evaluate(samples)
	stats.deletion() // the finding is there already; this keeps its reason
	for _, r := range before {
		if strings.HasPrefix(r, canaryReason) {
			stats.Reasons = append(stats.Reasons, r)
		}
	}
	if anomaly != nil {
		single = append(single, *anomaly)
	}
	if err := sc.Store.CarryIncidents(ctx, sn.ID, wl.ID); err != nil {
		return err
	}
	hits, err := sc.Store.StagedContentHits(ctx, sn.ID, lim.Ruleset)
	if err != nil {
		return err
	}
	findings := append(hitFindings(hits, set), single...)
	if err := sc.Store.ApplyReread(ctx, sn, store.ScanOutcome{Stats: stats, Score: score, Findings: findings}); err != nil {
		return err
	}
	res.Recovered = int(facts.Caught)
	for _, f := range findings {
		if f.Kind != store.KindSensitive {
			res.Found++
		}
	}
	return nil
}
