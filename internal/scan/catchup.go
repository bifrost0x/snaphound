package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// checkedBy returns the flags that say which engines of the set saw a file.
func checkedBy(set *engine.Set) int {
	flags := 0
	if set.Runs("yara") {
		flags |= store.FlagYara
	}
	if set.Runs("clamav") {
		flags |= store.FlagClam
	}
	return flags
}

// CatchUp runs the signature engines over the files of a scanned snapshot that
// one of them has not seen, because it was switched on after they were read.
// Each batch is recorded as it is done, so that an interrupted run goes on where
// it stopped. It returns how many files were left to check, and how many of
// them match.
func (sc *Scanner) CatchUp(ctx context.Context, src source.Source, wl store.Workload, sn store.Snapshot) (left, found int, err error) {
	set, err := sc.Engines.Ready()
	if err != nil || !set.Active() || sn.Seq == nil || wl.Kind != source.KindFiles {
		return 0, 0, err
	}
	engines := checkedBy(set)
	type file struct {
		size int64
		sha  string
	}
	need := map[string]file{}
	err = sc.Store.EachUnchecked(ctx, wl.ID, *sn.Seq, engines, sc.Options.EngineMaxSize, func(path string, size int64, sha string) {
		need[path] = file{size, sha}
	})
	if err != nil || len(need) == 0 {
		return 0, 0, err
	}

	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}
	var want []source.Entry
	once := map[string]bool{} // content that is read anyway
	err = src.Manifest(ctx, snap, func(e source.Entry) error {
		snap.Size += e.Size
		if f, ok := need[e.Path]; ok && f.size == e.Size && !once[f.sha] {
			once[f.sha] = true
			want = append(want, e)
		}
		return nil
	})
	if err != nil || len(want) == 0 {
		return len(want), 0, err
	}

	sp, err := newSpool(sc.Options.SpoolDir)
	if err != nil {
		return len(want), 0, err
	}
	defer func() { sp.close() }()
	flush := func() error {
		if len(sp.files) == 0 {
			return nil
		}
		// The rules may have been replaced since the run began. A run under
		// other engines than the ones it is for starts over.
		now, err := sc.Engines.Ready()
		if err != nil {
			return err
		}
		if checkedBy(now) != engines {
			return engine.ErrNotReady
		}
		n, _, err := sc.checkSpool(ctx, now, sp, engines, time.Time{})
		found += n
		if err != nil {
			return err
		}
		sp.close()
		sp, err = newSpool(sc.Options.SpoolDir)
		return err
	}
	err = src.Contents(ctx, snap, want, false, func(e source.Entry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := sp.create()
		if err != nil {
			return err
		}
		sum := sha256.New()
		in := &readerErr{r: r}
		n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(in, sc.Options.EngineMaxSize+1))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		sha := hex.EncodeToString(sum.Sum(nil))
		// What cannot be read, or is not what the scan saw, stays unchecked.
		if err != nil || sha != need[e.Path].sha {
			os.Remove(f.Name())
			if err != nil && (in.err == nil || ctx.Err() != nil) {
				return err
			}
			return nil
		}
		sp.add(f.Name(), sha, n)
		if len(sp.files) >= spoolFiles || sp.bytes >= spoolBytes {
			return flush()
		}
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return len(want), found, err
	}
	return len(want), found, flush()
}

// checkSpool runs the engines over files that are indexed already and stores
// what they find with every version of them. It returns the number of new
// findings and how many of the files an engine did not get through.
func (sc *Scanner) checkSpool(ctx context.Context, set *engine.Set, sp *spool, engines int, since time.Time) (found, missed int, err error) {
	refused, failed, err := sc.runEngines(ctx, set, sp, since)
	if err != nil {
		return 0, 0, err
	}
	skip := map[string]bool{}
	for _, sha := range append(append([]string{}, refused...), failed...) {
		skip[sha] = true
	}
	all := make([]string, 0, len(sp.files))
	var checked []string
	for sha := range sp.files {
		all = append(all, sha)
		if !skip[sha] {
			checked = append(checked, sha)
		}
	}
	hits, err := sc.Store.VersionHits(ctx, set.ID, all)
	if err != nil {
		return 0, 0, err
	}
	var findings []store.VersionFinding
	for _, h := range hits {
		var ms []engine.Match
		if err := json.Unmarshal([]byte(h.Matches), &ms); err != nil {
			return 0, 0, err
		}
		for _, m := range ms {
			kind, severity := rate(m, set)
			findings = append(findings, store.VersionFinding{
				FileVersionID: h.ID, Kind: kind, Severity: severity, Engine: m.Engine, Rule: m.Rule, Detail: map[string]string{},
			})
		}
	}
	n := 0
	if len(findings) > 0 {
		// The findings come first: a file must not count as checked while
		// what was found in it is lost.
		if n, err = sc.Store.AddFindings(ctx, findings); err != nil {
			return 0, 0, err
		}
	}
	return n, len(skip), sc.Store.MarkChecked(ctx, engines, checked, refused)
}
