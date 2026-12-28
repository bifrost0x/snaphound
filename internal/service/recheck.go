package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	recheckEvery = 5 * time.Minute
	recheckBatch = 200
)

func (s *Service) recheckLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	docsFailed := ""
	for {
		if !s.auto(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				continue
			}
		}
		if err := s.RecheckFindings(ctx); err != nil && ctx.Err() == nil {
			s.Log.Warn("read the files of findings again", "error", err)
		}
		// A backup that does not answer is tried again each time and
		// reported once.
		if err := s.readStoredDocuments(ctx); err != nil && ctx.Err() == nil && err.Error() != docsFailed {
			docsFailed = err.Error()
			s.Log.Warn("read the documents of stored backups", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RecheckFindings reads the files that YARA or ClamAV flagged again from
// their backups and checks them with the rules of today. A finding is ruled
// out when every engine saw the same content and none matches any more, and
// it is open again when a later rule set matches. Switching a rule or an
// engine off rules nothing out. Each finding is read once
// per rule set.
func (s *Service) RecheckFindings(ctx context.Context) error {
	// While the engines are not ready there is nothing to check with.
	set, _ := s.Engines.Ready()
	if !set.Active() {
		return nil
	}
	items, err := s.Store.RecheckDue(ctx, set.ID, recheckBatch)
	if err != nil || len(items) == 0 {
		return err
	}
	_, err = s.recheck(ctx, set, items)
	return err
}

// ErrNoEngines says that neither YARA rules nor ClamAV are ready to check with.
var ErrNoEngines = errors.New("no malware rules are active, so there is nothing to check a file with")

// What RecheckNow says about a finding, next to the results of the store.
const (
	// RecheckNoFile: the finding has no file content to read again, or its
	// rule is switched off.
	RecheckNoFile = -1
)

// RecheckNow reads the files of the given findings again at once, as
// RecheckFindings does in its own time, and says what came of each. A
// finding is ruled out only when no rule of today matches its content.
func (s *Service) RecheckNow(ctx context.Context, ids []int64) (map[int64]int, string, error) {
	set, _ := s.Engines.Ready()
	if !set.Active() {
		return nil, AskedNot, ErrNoEngines
	}
	items, err := s.Store.RecheckItems(ctx, ids)
	if err != nil {
		return nil, AskedNot, err
	}
	results, err := s.recheck(ctx, set, items)
	if err != nil {
		return nil, AskedNot, err
	}
	asked, err := s.askAbout(ctx, items, results)
	if err != nil {
		return nil, AskedNot, err
	}
	out := make(map[int64]int, len(ids))
	for _, id := range ids {
		out[id] = RecheckNoFile
	}
	for _, it := range items {
		if r, ok := results[it.ID]; ok {
			out[it.ID] = r
		}
	}
	return out, asked, nil
}

// recheck reads the files of the items again and records what it found. The
// result names every item that was read or tried; one whose rule is switched
// off, or whose backup did not answer, is missing from it.
func (s *Service) recheck(ctx context.Context, set *engine.Set, items []store.RecheckItem) (map[int64]int, error) {
	// A rule that is only switched off has not changed its mind about a file.
	// Its findings wait, unread, until it is on again or deleted.
	off, err := s.Store.DisabledYara(ctx)
	if err != nil {
		return nil, err
	}
	paused := map[string]bool{}
	for _, body := range off {
		for _, name := range engine.RuleNames(body) {
			paused[name] = true
		}
	}
	results := make(map[int64]int, len(items))
	byWorkload := map[int64][]store.RecheckItem{}
	for _, it := range items {
		if it.Engine == "yara" && paused[it.Rule] {
			continue
		}
		results[it.ID] = store.RecheckUnread
		byWorkload[it.WorkloadID] = append(byWorkload[it.WorkloadID], it)
	}
	failed := map[int64]bool{}
	for id, list := range byWorkload {
		if err := s.recheckWorkload(ctx, set, id, list, results); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			s.Log.Warn("read the files of findings again", "workload", id, "error", err)
			// A backup or an engine that did not answer is asked again later.
			for _, it := range list {
				if results[it.ID] == store.RecheckUnread {
					delete(results, it.ID)
					failed[it.ID] = true
				}
			}
		}
	}
	if err := s.Store.RecheckDone(ctx, set.ID, results); err != nil {
		return nil, err
	}
	for id := range failed {
		results[id] = store.RecheckUnread
	}
	return results, nil
}

func (s *Service) recheckWorkload(ctx context.Context, set *engine.Set, id int64, items []store.RecheckItem, results map[int64]int) error {
	defer s.begin(WorkRecheck)()
	wl, err := s.Store.Workload(ctx, id)
	if err != nil || wl.Kind != source.KindFiles {
		return err
	}
	snaps, err := s.Store.HuntSnapshots(ctx, id)
	if err != nil {
		return err
	}
	// Each file is read from the newest backup that still holds it.
	bySnap := map[int][]store.RecheckItem{}
	for _, it := range items {
		for i := len(snaps) - 1; i >= 0; i-- {
			if seq := *snaps[i].Seq; seq >= it.FirstSeq && (it.LastSeq == nil || seq <= *it.LastSeq) {
				bySnap[i] = append(bySnap[i], it)
				break
			}
		}
	}
	if len(bySnap) == 0 {
		return nil
	}
	a, err := s.Open(ctx, wl.SourceID)
	if err != nil {
		return err
	}
	var errs []error
	for i, list := range bySnap {
		if err := s.recheckSnapshot(ctx, a, set, wl, snaps[i], list, results); err != nil {
			errs = append(errs, fmt.Errorf("snapshot %s: %w", snaps[i].Name, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) recheckSnapshot(ctx context.Context, a source.Source, set *engine.Set, wl store.Workload,
	sn store.Snapshot, items []store.RecheckItem, results map[int64]int) error {

	need := map[string][]store.RecheckItem{}
	for _, it := range items {
		need[it.Path] = append(need[it.Path], it)
	}
	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}
	var want []source.Entry
	err := a.Manifest(ctx, snap, func(e source.Entry) error {
		snap.Size += e.Size
		for _, it := range need[e.Path] {
			if it.Size == e.Size {
				want = append(want, e)
				break
			}
		}
		return nil
	})
	if err != nil || len(want) == 0 {
		return err
	}

	if err := os.MkdirAll(s.cfg.Scan.SpoolDir, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(s.cfg.Scan.SpoolDir, "recheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	spooled := map[string][]store.RecheckItem{}
	var bytes int64
	flush := func() error {
		if len(spooled) == 0 {
			return nil
		}
		res, err := set.ScanDir(ctx, dir)
		if err != nil {
			return err
		}
		for name, list := range spooled {
			os.Remove(filepath.Join(dir, name))
			if res.Failed[name] || res.Refused[name] {
				continue
			}
			for _, it := range list {
				if r := judgeAgain(it, res.Matches[name], set.Weak); r != store.RecheckGone || set.Runs(it.Engine) {
					results[it.ID] = r
				}
			}
		}
		spooled, bytes = map[string][]store.RecheckItem{}, 0
		return nil
	}
	seq := 0
	err = a.Contents(ctx, snap, want, false, func(e source.Entry, r io.Reader) error {
		seq++
		name := fmt.Sprintf("f%08d", seq)
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		sum := sha256.New()
		in := &trackedReader{r: r}
		n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(in, s.cfg.Scan.EngineMaxSize+1))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			return in.skip(ctx, err)
		}
		// Only the very content that was flagged tells anything about the finding.
		var same []store.RecheckItem
		for _, it := range need[e.Path] {
			if n == it.Size && hex.EncodeToString(sum.Sum(nil)) == it.SHA256 {
				same = append(same, it)
			}
		}
		if len(same) == 0 {
			return os.Remove(f.Name())
		}
		spooled[name] = same
		bytes += n
		if len(spooled) >= huntBatchFiles || bytes >= huntBatchBytes {
			return flush()
		}
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return err
	}
	return flush()
}

// judgeAgain says what the matches of today mean for a finding. Its own rule
// keeps it alive with the rank that rule has today; so does any other rule
// that calls the content malware. A rule that only calls it unusual does not
// stand in for one that is gone.
func judgeAgain(it store.RecheckItem, matches []engine.Match, weak func(rule string) bool) int {
	result := store.RecheckGone
	for _, m := range matches {
		switch {
		case m.Engine == it.Engine && m.Rule == it.Rule && m.Engine == "yara" && (m.Weak || weak(m.Rule)):
			return store.RecheckWeak
		case m.Engine == it.Engine && m.Rule == it.Rule && m.Engine == "yara":
			return store.RecheckStrong
		case m.Engine == "clamav" || !m.Weak && !weak(m.Rule):
			result = store.RecheckMatched
		}
	}
	return result
}
