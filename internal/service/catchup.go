package service

import (
	"context"
	"errors"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	catchUpEvery = time.Minute
	// catchUpRetry is how long a machine whose backup did not answer rests.
	catchUpRetry = time.Hour
	// checkedBefore is set once files scanned by a version that did not
	// record which engines saw them have been looked up.
	checkedBefore = "checked_before"
)

// catchUpLoop brings the newest backup of each machine up to the engines in
// use. A scan reads new and changed files only, so without it a virus scanner
// that is switched on later would never see the files that do not change.
func (s *Service) catchUpLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(catchUpEvery)
	defer t.Stop()
	// What was tried last for each machine. Files that cannot be read stay
	// open and are tried again with the next backup, not every minute.
	tried := map[int64]catchUpTry{}
	for {
		if err := s.catchUp(ctx, tried); err != nil && ctx.Err() == nil {
			s.Log.Error("check stored backups with the signature engines", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type catchUpTry struct {
	snapshot   int64
	yara, clam bool
	failed     time.Time // zero once it went through
}

func (s *Service) catchUp(ctx context.Context, tried map[int64]catchUpTry) error {
	set, err := s.Engines.Ready()
	if err != nil || !set.Active() || !s.auto(ctx) {
		return nil //nolint:nilerr // nothing to check with yet
	}
	if done, err := s.Store.Setting(ctx, checkedBefore); err != nil {
		return err
	} else if done != "1" {
		if err := s.Store.MarkCheckedBefore(ctx, set.ID, set.Runs("clamav")); err != nil {
			return err
		}
		if err := s.Store.SetSetting(ctx, checkedBefore, "1"); err != nil {
			return err
		}
	}
	list, err := s.Store.Machines(ctx, 0)
	if err != nil {
		return err
	}
	for _, w := range list {
		if w.Kind != source.KindFiles || w.LatestID == nil || !w.Auto {
			continue
		}
		try := catchUpTry{snapshot: *w.LatestID, yara: set.Runs("yara"), clam: set.Runs("clamav")}
		if last, ok := tried[w.ID]; ok {
			since := last.failed
			last.failed = time.Time{}
			if last == try && (since.IsZero() || time.Since(since) < catchUpRetry) {
				continue
			}
		}
		// New backups come first; they bring the engines along.
		o, err := s.Store.Overview(ctx)
		if err != nil {
			return err
		}
		if o.Scanning > 0 || !s.auto(ctx) {
			return nil
		}
		err = s.catchUpOne(ctx, w.Workload, *w.LatestID)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, engine.ErrNotReady):
			return nil // goes on when they are
		case err != nil:
			s.Log.Warn("check a stored backup with the signature engines", "workload", w.Name, "error", err)
			try.failed = time.Now()
		}
		tried[w.ID] = try
	}
	return nil
}

func (s *Service) catchUpOne(ctx context.Context, wl store.Workload, snapshotID int64) error {
	sn, err := s.Store.Snapshot(ctx, snapshotID)
	if err != nil {
		return err
	}
	a, err := s.Open(ctx, wl.SourceID)
	if err != nil {
		return err
	}
	defer s.begin(WorkCatchUp)()
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ScanTimeout)
	defer cancel()
	left, found, err := s.Scanner.CatchUp(ctx, a, wl, sn)
	if left > 0 {
		s.Log.Info("stored backup checked with the signature engines", "workload", wl.Name, "files", left, "findings", found, "complete", err == nil)
	}
	if found > 0 {
		s.kickAlerts()
	}
	return err
}
