package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func TestReadTestNoticesWhatTheRepositoryLost(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	day := filepath.Join(snaps, "2026-11-01")
	for _, n := range []string{"a", "b", "c"} {
		put(t, filepath.Join(day, "docs", n+".txt"), strings.Repeat(n, 5000))
	}
	run(t, svc)
	test := func() store.WorkloadSummary {
		t.Helper()
		wl, ok, err := svc.Store.DueReadTest(ctx, 0, 0, true, nil)
		if err != nil || !ok {
			t.Fatalf("no test is due: %v", err)
		}
		if err := svc.runReadTest(ctx, wl); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
		w, err := svc.Store.WorkloadSummary(ctx, wl.ID)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if w := test(); w.ReadTest.Error != "" || !strings.Contains(string(w.ReadTest.Result), `"files":3,"bytes":15000,"bad":0`) {
		t.Fatalf("%s %s", w.ReadTest.Error, w.ReadTest.Result)
	}
	if _, ok, _ := svc.Store.DueReadTest(ctx, readTestEvery, readTestRetry, true, nil); ok {
		t.Error("the test is due again at once")
	}

	rotten := filepath.Join(day, "docs", "b.txt")
	info, _ := os.Stat(rotten)
	put(t, rotten, strings.Repeat("b", 4999)+"x")
	if err := os.Chtimes(rotten, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(day, "docs", "c.txt"))
	w := test()
	if !strings.Contains(string(w.ReadTest.Result), `"bad":2,"bad_paths":["/`) {
		t.Fatalf("%s", w.ReadTest.Result)
	}
	test() // the same trouble again
	if n := strings.Count(h.got(), "cannot be read back"); n != 1 {
		t.Errorf("%d alerts: %s", n, h.got())
	}
	// Now the whole backup is gone, which is worse than a few files.
	if err := os.RemoveAll(day); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		w = test()
	}
	if n := strings.Count(h.got(), "cannot be read back"); n != 2 || w.ReadTest.Error == "" {
		t.Errorf("%d alerts, error %q", n, w.ReadTest.Error)
	}
	ev, err := svc.Report(ctx, time.Now().Add(-time.Hour))
	if err != nil || !strings.Contains(strings.Join(ev.Reasons, "\n"), "Backup cannot be read back: ") {
		t.Errorf("report: %v %v", ev.Reasons, err)
	}
}

func TestAnIncompleteBackupAlertsOnce(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "a")
	run(t, svc)
	list, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	wl, err := svc.Store.Workload(ctx, list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	sn, err := svc.Store.SnapshotBySeq(ctx, wl.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := svc.verdictEvent(ctx, wl, sn); ev != nil || err != nil {
		t.Fatalf("a clean snapshot alerts: %v %v", ev, err)
	}
	sn.Verdict = store.VerdictUnknown
	ev, err := svc.verdictEvent(ctx, wl, sn)
	if err != nil || ev == nil || ev.Type != "snapshot_incomplete" {
		t.Fatalf("%v %v", ev, err)
	}
}

type listing struct {
	source.Source
	files []string
	seen  int
}

func (l *listing) Manifest(_ context.Context, _ source.Snapshot, fn func(source.Entry) error) error {
	for _, p := range l.files {
		l.seen++
		if err := fn(source.Entry{Path: p, Size: 1}); err != nil {
			return errors.New("the tool was stopped") // not every adapter passes the error on
		}
	}
	return nil
}

func TestTheSearchEndsWithTheLastFile(t *testing.T) {
	l := &listing{files: []string{"/a/1", "/a/2", "/b/3", "/b/4"}}
	all := func(source.Entry) bool { return true }
	got, err := find(context.Background(), l, source.Snapshot{}, map[string]int{"/a/1": 0, "/b/3": 0}, all)
	if err != nil || len(got) != 2 || l.seen != 3 {
		t.Errorf("%v %v after %d files", got, err, l.seen)
	}
	l.seen = 0
	if got, err := find(context.Background(), l, source.Snapshot{}, map[string]int{"/a/1": 0, "/gone": 0}, all); err != nil || len(got) != 1 || l.seen != 4 {
		t.Errorf("%v %v after %d files", got, err, l.seen)
	}
}
