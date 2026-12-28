package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

// daily writes a snapshot per day, the newest one age days ago.
func daily(t *testing.T, snaps string, age int) {
	t.Helper()
	for d := range 8 {
		put(t, filepath.Join(snaps, time.Now().AddDate(0, 0, -age-d).Format("2006-01-02"), "a.txt"), "a")
	}
}

func TestAMissingBackupAlertsOnce(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 5)
	run(t, svc)
	for range 3 {
		if err := svc.announceOverdue(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(h.got(), "No new backup of"); n != 1 {
		t.Fatalf("%d alerts: %s", n, h.got())
	}
	// The backup runs again, and stops again.
	put(t, filepath.Join(snaps, time.Now().AddDate(0, 0, -4).Format("2006-01-02"), "a.txt"), "a")
	run(t, svc)
	if err := svc.announceOverdue(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(h.got(), "No new backup of"); n != 2 {
		t.Errorf("the second outage: %s", h.got())
	}
}

func TestReportDates(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range [][3]string{
		{"weekly", "2026-12-24 15:00", "2026-12-28 08:00"}, // Thursday
		{"weekly", "2026-12-28 08:00", "2027-01-04 08:00"}, // right after a report
		{"weekly", "2026-12-27 20:00", "2027-01-04 08:00"}, // Sunday evening
		{"monthly", "2026-12-24 15:00", "2027-01-01 08:00"},
		{"monthly", "2027-01-01 08:00", "2027-02-01 08:00"},
	} {
		if got := reportDue(c[0], at(c[1])); !got.Equal(at(c[2])) {
			t.Errorf("%v: %s", c, got)
		}
	}
}

func TestReportIsSentWhateverTheSeverity(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 0)
	run(t, svc)
	list, err := svc.Store.Channels(ctx)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	c := list[0]
	c.MinSeverity, c.Report = "critical", "weekly"
	if err := svc.Store.UpdateChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{0, 9, 9} {
		if err := svc.queueReports(ctx, time.Now().AddDate(0, 0, days)); err != nil {
			t.Fatal(err)
		}
	}
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if got := h.got(); got != "Backup report: all clean (1)" {
		t.Errorf("reports: %q", got)
	}
}

func TestDrillsRunOnTheirOwnAndOnRequest(t *testing.T) {
	svc, _, snaps := setup(t)
	for i := range 60 {
		put(t, filepath.Join(snaps, "2026-11-01", fmt.Sprintf("%d.txt", i)), strings.Repeat("ordinary words\n", 600))
	}
	run(t, svc)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); svc.Wait() }()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	wait := func() store.WorkloadSummary {
		t.Helper()
		for range 200 {
			if list, err := svc.Store.WorkloadSummaries(ctx, 0); err == nil && list[0].Drill != nil {
				return list[0]
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("no drill")
		return store.WorkloadSummary{}
	}
	w := wait()
	if w.Drill.Error != "" || !strings.Contains(string(w.Drill.Result), `"detected":true`) {
		t.Errorf("%s %s", w.Drill.Error, w.Drill.Result)
	}
	if err := svc.RequestDrill(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	wait()
	if _, err := os.Stat(filepath.Join(snaps, "2026-11-01", "0.txt.locked")); err == nil {
		t.Error("the drill touched the backup")
	}
}

func TestAnOutageWaitsForAChannel(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 5)
	list, err := svc.Store.Channels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := list[0]
	for _, c.Enabled = range []bool{false, true} {
		if err := svc.Store.UpdateChannel(ctx, c); err != nil {
			t.Fatal(err)
		}
		run(t, svc)
		if err := svc.announceOverdue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(h.got(), "No new backup of"); n != 1 {
		t.Errorf("alerts: %q", h.got())
	}
}

func TestReportDoesNotCallAnUncheckedBackupClean(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 1)
	run(t, svc)
	put(t, filepath.Join(snaps, time.Now().Format("2006-01-02"), "a.txt"), "b")
	src, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Sync(ctx, src[0]); err != nil {
		t.Fatal(err)
	}
	ev, err := svc.Report(ctx, time.Now().AddDate(0, 0, -7))
	if err != nil || ev.Title != "Backup report: no findings, 1 of 1 still waiting for a scan" {
		t.Errorf("%+v %v", ev, err)
	}
	sn, ok, err := svc.Store.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := svc.Store.FailScan(ctx, sn.ID, "unreadable", 1, 0); err != nil {
		t.Fatal(err)
	}
	ev, err = svc.Report(ctx, time.Now().AddDate(0, 0, -7))
	if err != nil || ev.Title != "Backup report: 1 of 1 need attention" {
		t.Errorf("%+v %v", ev, err)
	}
}
