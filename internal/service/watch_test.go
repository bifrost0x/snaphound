package service

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestABackupTheServerFoundDamagedIsNotCleanAndAlertsOnce(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 0)
	run(t, svc)
	list, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	w := list[0]
	had, err := svc.Store.Snapshots(ctx, w.ID, store.Page{})
	if err != nil || len(had) != 8 {
		t.Fatalf("%d snapshots: %v", len(had), err)
	}
	// The source reports the same backups, one of them with a failed check.
	sync := func(damaged string) {
		t.Helper()
		var found []store.DiscoveredSnapshot
		for _, sn := range had {
			state := "ok"
			if sn.NativeID == damaged {
				state = "failed"
			}
			found = append(found, store.DiscoveredSnapshot{WorkloadKey: w.Key, WorkloadName: w.Name, WorkloadKind: w.Kind,
				NativeID: sn.NativeID, Label: sn.Label, TakenAt: sn.TakenAt, Size: sn.Size, Verify: state})
		}
		if _, err := svc.Store.SyncSnapshots(ctx, w.SourceID, 100, found); err != nil {
			t.Fatal(err)
		}
	}
	verdict := func() string {
		t.Helper()
		sn, err := svc.Store.Snapshot(ctx, had[3].ID)
		if err != nil {
			t.Fatal(err)
		}
		return sn.Verdict + "/" + sn.Verify
	}
	if v := verdict(); v != "clean/" {
		t.Fatalf("before: %s", v)
	}
	sync(had[3].NativeID)
	if v := verdict(); v != "unknown/failed" {
		t.Errorf("a damaged backup is %s", v)
	}
	for range 3 {
		if err := svc.announceFailedChecks(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(h.got(), "is damaged"); n != 1 {
		t.Errorf("%d alerts: %s", n, h.got())
	}
	sync("")
	if v := verdict(); v != "clean/ok" {
		t.Errorf("after the server found it intact again: %s", v)
	}
}

func TestStorageThatRunsFullAlertsOncePerOccasion(t *testing.T) {
	svc, h, _ := setup(t)
	ctx := context.Background()
	sources, err := svc.Store.Sources(ctx)
	if err != nil || len(sources) != 1 {
		t.Fatal(err)
	}
	id := sources[0].ID
	read := func(used int64, want int) {
		t.Helper()
		if err := svc.Store.SetSourceUsage(ctx, id, used, 100<<30); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := svc.announceStorage(ctx); err != nil {
				t.Fatal(err)
			}
			if err := pump(svc); err != nil {
				t.Fatal(err)
			}
		}
		if n := strings.Count(h.got(), "is running full"); n != want {
			t.Errorf("at %d GiB: %d alerts, want %d: %s", used>>30, n, want, h.got())
		}
	}
	read(50<<30, 0)
	read(95<<30, 1)
	read(96<<30, 1)
	read(60<<30, 1)
	read(97<<30, 2)
	days := 9
	if got := storageText(store.Usage{Used: 97 << 30, Total: 100 << 30, FullInDays: &days}); got !=
		"97 % of 100.0 GiB are in use. At the pace of the last two weeks it is full in about 9 days." {
		t.Errorf("message: %s", got)
	}
}

func TestABackupOfHalfTheSizeAlertsOnce(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	big := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB of text
	for d := 1; d <= 5; d++ {
		day := time.Now().AddDate(0, 0, -d).Format("2006-01-02")
		for i := range 160 {
			put(t, filepath.Join(snaps, day, fmt.Sprintf("data/%03d.txt", i)), big)
		}
		// The newest one lacks most of it, but not so many files that the scan calls it a deletion.
	}
	run(t, svc)
	today := time.Now().Format("2006-01-02")
	for i := range 160 {
		body := "x"
		if i < 40 {
			body = big
		}
		put(t, filepath.Join(snaps, today, fmt.Sprintf("data/%03d.txt", i)), body)
	}
	run(t, svc)
	list, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 || list[0].Size == nil || list[0].Size.Unusual != "smaller" || list[0].Verdict != store.VerdictClean {
		t.Fatalf("%+v %v", list, err)
	}
	for range 3 {
		if err := svc.announceSizes(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(h.got(), "much smaller than usual"); n != 1 {
		t.Errorf("%d alerts: %s", n, h.got())
	}
}

func TestWhatTheBackupServerTellsIsAnnouncedOnce(t *testing.T) {
	svc, h, _ := setup(t)
	ctx := context.Background()
	src, err := svc.Store.Sources(ctx)
	if err != nil || len(src) != 1 {
		t.Fatalf("%v %v", src, err)
	}
	at := func(days int) time.Time { return time.Now().AddDate(0, 0, -days).Truncate(time.Second) }
	snap := func(id string, days int, verify, owner, crypt string) store.DiscoveredSnapshot {
		return store.DiscoveredSnapshot{WorkloadKey: "host/h1", WorkloadName: "h1", WorkloadKind: "files", NativeID: id,
			TakenAt: at(days), Verify: verify, Owner: owner, Crypt: crypt}
	}
	// An old change of the key is history. The newest backup has no key at
	// all and another owner, and three old backups never saw the check.
	found := []store.DiscoveredSnapshot{
		snap("a", 40, "none", "writer@pbs", "aa:aa"), snap("b", 39, "none", "writer@pbs", "bb:bb"),
		snap("c", 38, "none", "writer@pbs", "bb:bb"), snap("d", 3, "ok", "writer@pbs", "bb:bb"),
		snap("e", 1, "none", "other@pbs", "none"),
	}
	if _, err := svc.Store.SyncSnapshots(ctx, src[0].ID, 100, found); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSourceTasks(ctx, src[0].ID, []store.SourceTask{
		{ID: "UPID:1", Kind: "prunejob", Target: "main:daily", Status: "ENOENT: No such file or directory", At: at(1)},
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := svc.announceServer(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	all := func() string {
		h.mu.Lock()
		defer h.mu.Unlock()
		return strings.Join(h.titles, "|") + "|" + strings.Join(h.texts, "|")
	}
	got := all()
	for want, n := range map[string]int{
		"it is not encrypted, the one before it was": 1,
		"encrypted with another key":                 0,
		"has not checked 3 backups for two weeks":    1,
		"1 task failed on nas":                       1,
		"Prune main:daily":                           1,
	} {
		if c := strings.Count(got, want); c != n {
			t.Errorf("%q %d times, want %d: %s", want, c, n, got)
		}
	}
	// A new failure is news, the old one is not.
	if err := svc.Store.SetSourceTasks(ctx, src[0].ID, []store.SourceTask{
		{ID: "UPID:1", Kind: "prunejob", Target: "main:daily", Status: "ENOENT", At: at(1)},
		{ID: "UPID:2", Kind: "backup", Target: "main:host/h1", Status: "connection reset", At: at(0)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.announceServer(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if got := all(); strings.Count(got, "Backup main:host/h1") != 1 || strings.Count(got, "Prune main:daily") != 1 {
		t.Errorf("after a second failure: %s", got)
	}
}

func TestADumpThatWasCutShortAlertsOnceAndStaysClean(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	dump := "-- MySQL dump 10.13\n" + strings.Repeat("INSERT INTO t VALUES (1,'text');\n", 5000) + "-- Dump completed on 2026-01-31\n"
	days := func(d int) string { return time.Now().AddDate(0, 0, -d).Format("2006-01-02") }
	for d := 1; d >= 0; d-- {
		for i := range 30 {
			put(t, filepath.Join(snaps, days(d), fmt.Sprintf("data/%03d.txt", i)), fmt.Sprintf("file %d", i))
		}
		body := dump
		if d == 0 {
			body = dump[:len(dump)/2]
		}
		put(t, filepath.Join(snaps, days(d), "dumps/shop.sql"), body)
	}
	run(t, svc)
	for range 3 {
		if err := svc.announceDumps(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	found, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindIndicator}, store.Page{})
	if err != nil || len(found) != 1 || found[0].Rule != store.RuleIncomplete || found[0].Severity != "high" ||
		found[0].Path != "/dumps/shop.sql" || !strings.Contains(string(found[0].Detail), "MySQL dump") {
		t.Fatalf("findings: %+v %v", found, err)
	}
	list, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 || list[0].Verdict != store.VerdictClean {
		t.Fatalf("%+v %v", list, err)
	}
	if n := strings.Count(h.got(), "A database dump in a backup of"); n != 1 {
		t.Errorf("%d alerts: %s", n, h.got())
	}
}
