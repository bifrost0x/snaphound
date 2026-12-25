package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// DrillCase is one simulated attack.
type DrillCase struct {
	Name     string   `json:"name"` // in_place, renamed or smallest
	Files    int      `json:"files"`
	Detected bool     `json:"detected"`
	Reasons  []string `json:"reasons"`
}

// ErrDrillStale means that a scan changed the index during a drill.
var ErrDrillStale = errors.New("the index changed during the drill")

// DrillResult tells which attacks on the newest state of a workload would
// raise an alarm.
type DrillResult struct {
	Files int         `json:"files"`
	Cases []DrillCase `json:"cases"`
	// Smallest is the number of files, or blocks of an image, from which an
	// attack in one night was noticed; 0 if none was.
	Smallest int `json:"smallest"`
}

// Drill replays attacks against the index of a workload. It stages the newest
// known state with part of the files replaced by random data, lets the same
// code judge it that judges real scans, and throws it away. Neither the
// repository nor the index is touched.
func (sc *Scanner) Drill(ctx context.Context, wl store.Workload) (DrillResult, error) {
	total, err := sc.Store.CountLiveFiles(ctx, wl.ID)
	if err != nil {
		return DrillResult{}, err
	}
	res := DrillResult{Files: total, Cases: []DrillCase{}}
	if total == 0 {
		return res, nil
	}
	hist, err := sc.Store.History(ctx, wl.ID, history)
	if err != nil {
		return res, err
	}
	run := func(name string, n int, rename bool) (Stats, error) {
		stats, found, err := sc.attack(ctx, wl, total, hist, n, rename)
		if err != nil {
			return stats, fmt.Errorf("simulate %s: %w", name, err)
		}
		if name != "" {
			res.Cases = append(res.Cases, DrillCase{Name: name, Files: n, Detected: found, Reasons: stats.Reasons})
		}
		return stats, nil
	}
	full, err := run("in_place", total, false)
	if err != nil {
		return res, err
	}
	if wl.Kind == source.KindFiles {
		if _, err := run("renamed", total, true); err != nil {
			return res, err
		}
	}
	if !res.Cases[0].Detected {
		return res, nil
	}
	// The share of files that the detection can judge leads to a first guess;
	// a run with that many files confirms it.
	n := guess(full, total)
	tries := 6
	if total > 200_000 {
		tries = 2 // each one takes minutes and keeps the database busy
	}
	for range tries {
		stats, found, err := sc.attack(ctx, wl, total, hist, n, false)
		if err != nil {
			return res, err
		}
		if found {
			res.Smallest = n
			res.Cases = append(res.Cases, DrillCase{Name: "smallest", Files: n, Detected: true, Reasons: stats.Reasons})
			return res, nil
		}
		if n == total {
			break
		}
		n = min(total, n+max(1, n/4))
	}
	res.Smallest = total
	return res, nil
}

// guess returns the smallest number of files whose encryption the rules would
// notice if they were like the average file of the full attack.
func guess(full Stats, total int) int {
	noticed := func(n int) bool {
		s := full
		part := func(v int64) int64 { return v * int64(n) / int64(total) }
		s.Modified, s.Encrypted = int64(n), part(full.Encrypted)
		s.Analysed, s.HighEntropy = part(full.Analysed), part(full.HighEntropy)
		s.Churn = float64(n) / float64(total)
		s.ChurnDeviation = s.deviation()
		_, found := s.evaluate(nil)
		return found != nil
	}
	lo, hi := 1, total
	for lo < hi {
		if mid := (lo + hi) / 2; noticed(mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func (sc *Scanner) attack(ctx context.Context, wl store.Workload, total int, hist []json.RawMessage,
	n int, rename bool) (stats Stats, detected bool, err error) {

	id := -wl.ID // no snapshot has a negative ID
	if err := sc.Store.DropStage(ctx, id); err != nil {
		return stats, false, err
	}
	defer func() {
		if derr := sc.Store.DropStage(context.WithoutCancel(ctx), id); err == nil {
			err = derr
		}
	}()

	batch := make([]store.StagedFile, 0, manifestBatch)
	flush := func() error {
		err := sc.Store.StageManifest(ctx, id, batch)
		batch = batch[:0]
		return err
	}
	err = sc.Store.EachLiveFile(ctx, wl.ID, func(i int, f store.StagedFile) error {
		if victim(i, n, total) {
			f = attacked(i, f, rename)
		}
		if batch = append(batch, f); len(batch) < manifestBatch {
			return nil
		}
		return flush()
	})
	if err != nil {
		return stats, false, err
	}
	if err := flush(); err != nil {
		return stats, false, err
	}
	lim := store.ReadLimits{MaxSize: sc.Options.MaxFileSize, EngineMaxSize: sc.Options.EngineMaxSize}
	if err := sc.Store.ClassifyStage(ctx, id, wl.ID, lim); err != nil {
		return stats, false, err
	}
	stats = Stats{Kind: wl.Kind}
	if stats.ScanFacts, err = sc.Store.ScanFacts(ctx, id, wl.ID); err != nil {
		return stats, false, err
	}
	stats.baseline(hist)
	// Like a scan, a drill looks into an image only when enough has changed.
	if wl.Kind == source.KindFiles || stats.churnAnomalous() {
		if err := sc.encrypt(ctx, id, wl, n, total, rename); err != nil {
			return stats, false, err
		}
	}
	_, findings, err := sc.judge(ctx, id, wl, &stats, hist)
	if err != nil {
		return stats, false, err
	}
	// A scan that finished meanwhile has changed what the files were
	// compared with.
	if cur, err := sc.Store.Workload(ctx, wl.ID); err != nil {
		return stats, false, err
	} else if cur.HeadSeq != wl.HeadSeq {
		return stats, false, ErrDrillStale
	}
	for _, f := range findings {
		detected = detected || f.Rule == store.RuleEncryption
	}
	return stats, detected, nil
}

// victim spreads n attacked files evenly over the tree.
func victim(i, n, total int) bool {
	return int64(i)*int64(n)/int64(total) != int64(i+1)*int64(n)/int64(total)
}

func attacked(i int, f store.StagedFile, rename bool) store.StagedFile {
	f.MTime++
	if f.ContentID != "" {
		f.ContentID = fmt.Sprintf("drill-%d", i)
	}
	if rename {
		f.Path += ".locked"
	}
	return f
}

// encrypt stores what the analysis says about random data of each file's
// size. The first bytes are enough: random data looks the same throughout.
func (sc *Scanner) encrypt(ctx context.Context, id int64, wl store.Workload, n, total int, rename bool) error {
	const sample = 64 << 10
	noise := make([]byte, sample)
	rng := rand.NewChaCha8([32]byte{})
	_, _ = rng.Read(noise)
	bySize := map[int64]analyze.Result{}
	results := make([]store.Analysed, 0, analysisBatch)
	err := sc.Store.EachLiveFile(ctx, wl.ID, func(i int, f store.StagedFile) error {
		if !victim(i, n, total) || f.Size > sc.Options.MaxFileSize {
			return nil
		}
		f = attacked(i, f, rename)
		size := max(0, min(f.Size, sample))
		an, seen := bySize[size]
		if !seen {
			a := analyze.New(false)
			_, _ = a.Write(noise[:size])
			an = a.Finish("")
			if len(bySize) < 4096 {
				bySize[size] = an
			}
		}
		flags := store.FlagAnalysed
		if wl.Kind == source.KindFiles && an.Type.Name == "data" && f.Size >= 4096 &&
			an.HighFraction >= 0.9 && analyze.TypeMismatch(f.Path, an.Type) {
			flags |= store.FlagMismatch
		}
		results = append(results, store.Analysed{Path: f.Path, SHA256: fmt.Sprintf("drill-%d", i),
			Entropy: an.Entropy, HighFrac: an.HighFraction, Type: an.Type.Name, Flags: flags})
		if len(results) < analysisBatch {
			return nil
		}
		err := sc.Store.StageAnalysis(ctx, id, results)
		results = results[:0]
		return err
	})
	if err != nil {
		return err
	}
	return sc.Store.StageAnalysis(ctx, id, results)
}
