package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestBackupsOfAReportedMachineAreNotCleanFromThatTimeOn(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 1)
	run(t, svc)
	list, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 || list[0].Verdict != store.VerdictClean {
		t.Fatalf("%+v %v", list, err)
	}
	id := list[0].ID
	since := time.Now().AddDate(0, 0, -3).Add(-12 * time.Hour)
	until := time.Now()
	if err := svc.Store.SetReported(ctx, id, &store.Reported{Since: since, Note: "case 1", By: "token:edr"}); err != nil {
		t.Fatal(err)
	}
	state := func() (clean, suspicious int, lastClean time.Time) {
		t.Helper()
		had, err := svc.Store.Snapshots(ctx, id, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		for _, sn := range had {
			switch sn.Verdict {
			case store.VerdictClean:
				clean++
				if sn.TakenAt.After(since) && sn.TakenAt.Before(until) {
					t.Errorf("the backup of %s is clean", sn.TakenAt)
				}
			case store.VerdictSuspicious:
				suspicious++
			}
		}
		w, err := svc.Store.WorkloadSummary(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if w.LastCleanAt != nil {
			lastClean = *w.LastCleanAt
		}
		return
	}
	clean, suspicious, last := state()
	if clean+suspicious != 8 || suspicious < 2 || suspicious > 3 || last.IsZero() || !last.Before(since) {
		t.Fatalf("%d clean, %d suspicious, last clean %s", clean, suspicious, last)
	}
	if w, err := svc.Store.WorkloadSummary(ctx, id); err != nil || !w.Told || w.Deletion ||
		judgeGate(w, GateOptions{}).Reason != "the machine is reported as compromised" {
		t.Errorf("why the machine is suspicious: %+v %v", w, err)
	}
	// The next backup is scanned as ever and is not clean either. Nobody has
	// to be told: the report came from outside.
	put(t, filepath.Join(snaps, time.Now().Format("2006-01-02"), "a.txt"), "a")
	run(t, svc)
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if c, s, _ := state(); c != clean || s != suspicious+1 {
		t.Errorf("after the next backup: %d clean, %d suspicious", c, s)
	}
	if strings.Contains(h.got(), "Suspicious") {
		t.Errorf("an alert for what was reported: %s", h.got())
	}
	if err := svc.Store.SetReported(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	until = since
	if c, s, _ := state(); c != 9 || s != 0 {
		t.Errorf("after the report was withdrawn: %d clean, %d suspicious", c, s)
	}
	if err := svc.Store.SetReported(ctx, 999, nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown machine: %v", err)
	}
}
