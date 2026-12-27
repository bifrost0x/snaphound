package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	huntIndexLimit = 50000
	huntBatchFiles = 200
	huntBatchBytes = 128 << 20
)

func (s *Service) huntLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		for ctx.Err() == nil {
			h, ok, err := s.Store.ClaimHunt(ctx)
			if err != nil || !ok {
				if err != nil && ctx.Err() == nil {
					s.Log.Error("claim hunt", "error", err)
				}
				break
			}
			s.runHunt(ctx, h)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// CancelHunt stops a queued or running hunt.
func (s *Service) CancelHunt(ctx context.Context, id int64) error {
	if err := s.Store.CancelHunt(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	cancel := s.hunts[id]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (s *Service) runHunt(ctx context.Context, h store.Hunt) {
	defer s.begin(WorkHunt)()
	hctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.hunts[h.ID] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.hunts, h.ID)
		s.mu.Unlock()
	}()

	err := s.hunt(hctx, h)
	bg := context.WithoutCancel(ctx)
	switch {
	case ctx.Err() != nil:
		_ = s.Store.ResetInterruptedHunts(bg)
	case err != nil && hctx.Err() != nil:
		// Cancelled by the operator; the state is already set.
	case err != nil:
		s.Log.Warn("hunt failed", "hunt", h.Name, "error", err)
		_ = s.Store.FinishHunt(bg, h.ID, store.HuntFailed, err.Error())
	default:
		_ = s.Store.FinishHunt(bg, h.ID, store.HuntDone, "")
	}
}

func (s *Service) hunt(ctx context.Context, h store.Hunt) error {
	indexed, err := s.Store.HuntIndexMatches(ctx, h.Spec, huntIndexLimit)
	if err != nil {
		return err
	}
	if err := s.Store.AddHuntMatches(ctx, h.ID, indexed); err != nil {
		return err
	}
	all := indexed
	missed := 0
	if h.Spec.Yara != "" {
		content, n, err := s.contentHunt(ctx, h)
		if err != nil {
			return err
		}
		all, missed = append(all, content...), n
	}
	if h.Spec.RaiseFindings && len(all) > 0 {
		if err := s.raise(ctx, h, all); err != nil {
			return err
		}
	}
	if missed > 0 {
		return fmt.Errorf("incomplete: %d file versions could not be read or checked; the matches found so far are listed", missed)
	}
	return nil
}

// raise turns hunt matches into findings.
func (s *Service) raise(ctx context.Context, h store.Hunt, all []store.HuntMatch) error {
	findings := make([]store.VersionFinding, 0, len(all))
	for _, m := range all {
		kind, sev := store.KindMalware, "high"
		if len(m.Indicator) > 5 && m.Indicator[:5] == "path:" {
			kind, sev = store.KindIndicator, "medium"
		} else if len(m.Indicator) > 7 && m.Indicator[:7] == "sha256:" {
			kind, sev = store.KindIOC, "critical"
		}
		findings = append(findings, store.VersionFinding{
			FileVersionID: m.FileVersionID, Kind: kind, Severity: sev, Engine: "hunt",
			Rule:   h.Name + ": " + m.Indicator,
			Detail: map[string]string{"hunt": strconv.FormatInt(h.ID, 10)},
		})
	}
	_, err := s.Store.AddFindings(ctx, findings)
	return err
}

// contentHunt reads every distinct file version of the workloads in scope
// from the snapshots that still exist and runs the hunt's YARA rule over
// them. Each surviving snapshot contributes the versions that appeared since
// the previous surviving one, so nothing is read twice. missed counts the
// versions that could not be read or checked.
func (s *Service) contentHunt(ctx context.Context, h store.Hunt) (out []store.HuntMatch, missed int, err error) {
	set, cleanup, err := s.Engines.Adhoc(ctx, h.Spec.Yara)
	if err != nil {
		return nil, 0, err
	}
	defer cleanup()

	workloads, err := s.Store.WorkloadIDs(ctx, h.Spec.WorkloadIDs)
	if err != nil {
		return nil, 0, err
	}
	type job struct {
		wl    store.Workload
		snaps []store.Snapshot
	}
	var jobs []job
	total := 0
	for _, id := range workloads {
		wl, err := s.Store.Workload(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		if wl.Kind != source.KindFiles {
			continue
		}
		snaps, err := s.Store.HuntSnapshots(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		jobs = append(jobs, job{wl, snaps})
		total += len(snaps)
	}

	bySHA := map[string][]string{} // digest -> matched rule names, also for clean content
	done := 0
	for _, j := range jobs {
		a, err := s.Open(ctx, j.wl.SourceID)
		if err != nil {
			return nil, 0, err
		}
		var after int64
		for _, sn := range j.snaps {
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			versions, err := s.Store.VersionsIntroducedBetween(ctx, j.wl.ID, after, *sn.Seq, s.cfg.Scan.EngineMaxSize)
			if err != nil {
				return nil, 0, err
			}
			matches, n, err := s.huntSnapshot(ctx, a, set, j.wl, sn, versions, bySHA)
			if err != nil {
				return nil, 0, fmt.Errorf("%s, snapshot %s: %w", j.wl.Name, sn.Name, err)
			}
			if err := s.Store.AddHuntMatches(ctx, h.ID, matches); err != nil {
				return nil, 0, err
			}
			out = append(out, matches...)
			missed += n
			after = *sn.Seq
			done++
			_ = s.Store.HuntProgress(ctx, h.ID, done, total)
		}
	}
	return out, missed, nil
}

func (s *Service) huntSnapshot(ctx context.Context, a source.Source, set *engine.Set, wl store.Workload,
	sn store.Snapshot, versions []store.HuntVersion, bySHA map[string][]string) (out []store.HuntMatch, missed int, err error) {

	record := func(v store.HuntVersion, rules []string) {
		for _, r := range rules {
			out = append(out, store.HuntMatch{FileVersionID: v.ID, WorkloadID: wl.ID, Indicator: "yara:" + r})
		}
	}
	need := map[string]store.HuntVersion{}
	for _, v := range versions {
		if rules, ok := bySHA[v.SHA256]; ok && v.SHA256 != "" {
			record(v, rules)
			continue
		}
		need[v.Path] = v
	}
	if len(need) == 0 {
		return out, 0, nil
	}
	missed = len(need)

	// The index does not keep the adapters' fetch handles, so the manifest
	// supplies them again.
	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}
	var want []source.Entry
	var size int64
	err = a.Manifest(ctx, snap, func(e source.Entry) error {
		size += e.Size
		if v, ok := need[e.Path]; ok && v.Size == e.Size {
			want = append(want, e)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	snap.Size = size

	dir, err := os.MkdirTemp(s.cfg.Scan.SpoolDir, "hunt-")
	if err != nil {
		if err = os.MkdirAll(s.cfg.Scan.SpoolDir, 0o700); err == nil {
			dir, err = os.MkdirTemp(s.cfg.Scan.SpoolDir, "hunt-")
		}
		if err != nil {
			return nil, 0, err
		}
	}
	defer os.RemoveAll(dir)

	spooled := map[string]store.HuntVersion{}
	var bytes int64
	seq := 0
	flush := func() error {
		if len(spooled) == 0 {
			return nil
		}
		res, err := set.ScanDir(ctx, dir)
		if err != nil {
			return err
		}
		for name, v := range spooled {
			var rules []string
			for _, m := range res.Matches[name] {
				rules = append(rules, m.Rule)
			}
			if !res.Failed[name] {
				missed--
			}
			if v.SHA256 != "" && !res.Failed[name] {
				bySHA[v.SHA256] = rules
			}
			record(v, rules)
			os.Remove(filepath.Join(dir, name))
		}
		spooled, bytes = map[string]store.HuntVersion{}, 0
		return nil
	}
	err = a.Contents(ctx, snap, want, false, func(e source.Entry, r io.Reader) error {
		seq++
		name := fmt.Sprintf("f%08d", seq)
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		in := &trackedReader{r: r}
		n, err := io.Copy(f, io.LimitReader(in, s.cfg.Scan.EngineMaxSize))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			return in.skip(ctx, err)
		}
		if n != e.Size {
			os.Remove(f.Name())
			return nil
		}
		spooled[name] = need[e.Path]
		bytes += n
		if len(spooled) >= huntBatchFiles || bytes >= huntBatchBytes {
			return flush()
		}
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return nil, 0, err
	}
	return out, missed, flush()
}
