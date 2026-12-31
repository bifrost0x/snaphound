package service

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestTheWindowOpensWhenItShould(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, berlin)
		if err != nil {
			t.Fatal(err)
		}
		return v.UTC()
	}
	night := Window{Days: []int{1, 2, 3, 4, 5}, From: "22:00", To: "06:00", Zone: "Europe/Berlin"}
	day := Window{Days: []int{0}, From: "08:00", To: "12:30", Zone: "Europe/Berlin"}
	whole := Window{Days: []int{6}, From: "00:00", To: "00:00", Zone: "Europe/Berlin"}
	for _, c := range []struct {
		name      string
		w         Window
		now, next string
	}{
		{"before the evening", night, "2026-12-28 12:00", "2026-12-28 22:00"}, // a Monday
		{"in the evening", night, "2026-12-28 22:00", "2026-12-28 22:00"},
		{"after midnight", night, "2026-12-29 05:59", "2026-12-29 05:59"},
		{"it is over", night, "2026-12-29 06:00", "2026-12-29 22:00"},
		{"the night of Friday", night, "2027-01-02 03:00", "2027-01-02 03:00"},
		{"the weekend", night, "2027-01-02 23:00", "2027-01-04 22:00"},
		{"once a week, just missed", day, "2027-01-03 12:30", "2027-01-10 08:00"},
		{"all of Saturday", whole, "2027-01-02 23:59", "2027-01-02 23:59"},
		{"Sunday is another day", whole, "2027-01-03 00:00", "2027-01-09 00:00"},
		{"the clocks change that night", night, "2027-03-29 12:00", "2027-03-29 22:00"},
	} {
		if got := c.w.next(at(c.now)); !got.Equal(at(c.next)) {
			t.Errorf("%s: %s, want %s", c.name, got.In(berlin), c.next)
		}
	}
	for _, bad := range []Window{
		{From: "1:00", To: "2:00", Zone: "UTC"}, {Days: []int{7}, From: "01:00", To: "02:00", Zone: "UTC"},
		{Days: []int{1}, From: "25:00", To: "02:00", Zone: "UTC"}, {Days: []int{1}, From: "01:00", To: "02:00", Zone: "Nowhere"},
	} {
		if bad.Check() == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

// waitFor polls until ok holds.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 400 {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("waited in vain: " + what)
}

func TestAPauseHoldsWhatNobodyAskedFor(t *testing.T) {
	svc, _, snaps := setup(t)
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "one")
	if err := svc.Pause(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); svc.Wait() }()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	state := func() store.Overview {
		o, err := svc.Store.Overview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	// The list of backups is read all the same.
	waitFor(t, "the backup to be found", func() bool { return state().Pending == 1 })
	svc.kick()
	time.Sleep(200 * time.Millisecond)
	if o := state(); o.Pending != 1 || o.Scanned != 0 {
		t.Fatalf("scanned during a pause: %+v", o)
	}
	if n, err := svc.Store.Held(ctx, svc.auto(ctx)); err != nil || n != 1 {
		t.Errorf("%d held, %v", n, err)
	}

	// What somebody asks for is scanned, with what turned up since.
	put(t, filepath.Join(snaps, "2026-11-02", "a.txt"), "two")
	if n, err := svc.ScanNow(ctx, 1); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	waitFor(t, "both scans", func() bool { return state().Scanned == 2 })

	// The next one waits again until the pause ends.
	put(t, filepath.Join(snaps, "2026-11-03", "a.txt"), "three")
	src, _ := svc.Store.Source(ctx, 1)
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if o := state(); o.Scanned != 2 {
		t.Fatalf("the request went on for good: %+v", o)
	}
	if err := svc.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the scan after the pause", func() bool { return state().Scanned == 3 })
}

func TestAMachineIsOnlyReadOnRequest(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "one")
	run(t, svc)
	if err := svc.Store.SetAutoScan(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(snaps, "2026-11-02", "a.txt"), "two")
	put(t, filepath.Join(snaps, "2026-11-03", "a.txt"), "three")
	run(t, svc)
	list, err := svc.Store.Snapshots(ctx, 1, store.Page{})
	if err != nil || list[0].State != store.StatePending || list[1].State != store.StatePending {
		t.Fatalf("%+v %v", list, err)
	}
	if _, ok, err := svc.Store.DueReadTest(ctx, 0, 0, true, nil); err != nil || ok {
		t.Errorf("its backups are read by themselves: %v", err)
	}
	if _, ok, err := svc.Store.DueReadTest(ctx, 0, 0, false, []int64{1}); err != nil || !ok {
		t.Errorf("a test on request does not run: %v", err)
	}
	// Asking for the second of the waiting ones takes the first along: a
	// history has an order.
	if err := svc.Store.AskSnapshot(ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	run(t, svc)
	if w, err := svc.Store.WorkloadSummary(ctx, 1); err != nil || w.Pending != 0 || len(w.Recent) != 3 {
		t.Errorf("%+v %v", w, err)
	}
	if err := svc.Store.AskSnapshot(ctx, list[0].ID); err == nil {
		t.Error("a scanned backup was scanned into the history again")
	}
}

func TestAStoppedScanStaysStopped(t *testing.T) {
	svc, hook, snaps := setup(t)
	ctx := context.Background()
	for i := range 3000 {
		put(t, filepath.Join(snaps, "2026-11-01", fmt.Sprintf("%d.txt", i)), fmt.Sprint(i))
	}
	src, _ := svc.Store.Source(ctx, 1)
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := svc.Store.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	// A machine whose only open backup is read now has none that waits.
	if w, err := svc.Store.WorkloadSummary(ctx, 1); err != nil || w.Pending != 1 || w.Scanning != 1 {
		t.Errorf("while it is scanned: %d open, %d scanning, %v", w.Pending, w.Scanning, err)
	}
	go func() {
		for svc.StopScan(sn.ID, "admin") != nil {
			time.Sleep(time.Millisecond)
		}
	}()
	svc.runScan(ctx, sn)
	got, err := svc.Store.Snapshot(ctx, sn.ID)
	if err != nil || got.State != store.StateFailed || got.Error != "Stopped by admin" {
		t.Fatalf("%+v %v", got, err)
	}
	run(t, svc)
	if got, _ = svc.Store.Snapshot(ctx, sn.ID); got.State != store.StateFailed {
		t.Errorf("it was started again: %s", got.State)
	}
	if err := pump(svc); err != nil || hook.got() != "" {
		t.Errorf("a message about it: %q %v", hook.got(), err)
	}
	if err := svc.Store.AskSnapshot(ctx, sn.ID); err != nil {
		t.Fatal(err)
	}
	run(t, svc)
	if got, _ = svc.Store.Snapshot(ctx, sn.ID); got.State != store.StateScanned {
		t.Errorf("it cannot be asked for: %s", got.State)
	}
}

func TestChecksRunInTurnAndCanBeStopped(t *testing.T) {
	svc, _, snaps := setup(t)
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "one")
	put(t, filepath.Join(snaps, "2026-11-02", "a.txt"), "two")
	run(t, svc)
	bg := context.Background()
	ids, err := svc.Store.ScannedSnapshots(bg, 1)
	if err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	if n, err := svc.Check(bg, ids, false, false, "admin"); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if n, err := svc.Check(bg, ids, false, false, "admin"); err != nil || n != 0 {
		t.Errorf("the same check waits twice: %d %v", n, err)
	}
	// One was under way when the service stopped, the other is not wanted any more.
	first, ok, err := svc.Store.ClaimCheck(bg)
	if err != nil || !ok || first.SnapshotID != ids[0] {
		t.Fatal(first, ok, err)
	}
	if err := svc.StopCheck(bg, first.ID+1); err != nil {
		t.Fatal(err)
	}
	if err := svc.StopCheck(bg, first.ID+1); err == nil {
		t.Error("stopped twice")
	}
	ctx, cancel := context.WithCancel(bg)
	defer func() { cancel(); svc.Wait() }()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the check", func() bool {
		c, err := svc.Store.Check(ctx, first.ID)
		return err == nil && c.State == store.CheckDone && strings.Contains(string(c.Result), `"done":1`)
	})
	if c, _ := svc.Store.Check(ctx, first.ID+1); c.State != store.CheckCancelled {
		t.Errorf("the stopped one: %s", c.State)
	}
}

func TestWaitingOnPurposeIsNoTrouble(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	long, short := now.Add(-8*24*time.Hour), now.Add(-time.Hour)
	if _, waits, forgotten := (control{PausedAt: &short}).stalled(now); waits || forgotten {
		t.Error("a pause of an hour is trouble")
	}
	if _, _, forgotten := (control{PausedAt: &long}).stalled(now); !forgotten {
		t.Error("nobody is told of a forgotten pause")
	}
	if since, waits, _ := (control{}).stalled(now); !waits || !since.Equal(now.Add(-scanStalled)) {
		t.Error("without a schedule a day is too long")
	}
	// The first hours after a pause of two weeks may still lie outside the window.
	start, end := now.Add(-14*24*time.Hour), now.Add(-time.Hour)
	daily := &Window{Days: []int{0, 1, 2, 3, 4, 5, 6}, From: "22:00", To: "06:00", Zone: "UTC"}
	if _, waits, _ := (control{Window: daily, PausedAt: &start, PausedUntil: &end, ChangedAt: start}).stalled(now); waits {
		t.Error("the backups of the pause are trouble as soon as it ends")
	}
	if _, waits, _ := (control{Window: daily, ChangedAt: end}).stalled(now); waits {
		t.Error("new hours are trouble before they begin")
	}
	if _, waits, _ := (control{Window: daily, ChangedAt: start}).stalled(now); !waits {
		t.Error("nothing is trouble any more after a change")
	}
	if since, _, _ := (control{Window: &Window{Days: []int{1}}}).stalled(now); !since.Before(now.AddDate(0, 0, -7)) {
		t.Error("a weekly window needs a week")
	}
}

func TestAPauseAlsoHoldsWhatWasAskedForBefore(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "one")
	src, _ := svc.Store.Source(ctx, 1)
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.ScanNow(ctx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if err := svc.Pause(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := svc.Store.ClaimNextScan(ctx, svc.auto(ctx)); err != nil || ok {
		t.Fatalf("scanned after the pause began: %v", err)
	}
	if n, err := svc.ScanNow(ctx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, ok, err := svc.Store.ClaimNextScan(ctx, svc.auto(ctx)); err != nil || !ok {
		t.Errorf("a request during the pause does nothing: %v", err)
	}
}

func TestACheckStartsOverWhenItsSourceChanges(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	for i := range 3000 {
		put(t, filepath.Join(snaps, "2026-11-01", fmt.Sprintf("%d.txt", i)), fmt.Sprint(i))
	}
	run(t, svc)
	ids, err := svc.Store.ScannedSnapshots(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Check(ctx, ids, false, false, "admin"); err != nil {
		t.Fatal(err)
	}
	state := func() store.Check {
		c, err := svc.Store.Checks(ctx, 0, 1)
		if err != nil || len(c) != 1 {
			t.Fatal(c, err)
		}
		return c[0]
	}
	c, ok, err := svc.Store.ClaimCheck(ctx)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	go func() {
		for len(svc.Checking()) == 0 || svc.Checking()[c.ID].Total == 0 {
			time.Sleep(time.Millisecond)
		}
		svc.Forget(1, false)
	}()
	svc.runCheck(ctx, c)
	if got := state(); got.State != store.CheckQueued {
		t.Fatalf("%s: %s", got.State, got.Error)
	}

	src, _ := svc.Store.Source(ctx, 1)
	src.Enabled = false
	if err := svc.Store.UpdateSource(ctx, src); err != nil {
		t.Fatal(err)
	}
	if c, ok, err = svc.Store.ClaimCheck(ctx); err != nil || !ok {
		t.Fatal(ok, err)
	}
	svc.runCheck(ctx, c)
	if got := state(); got.State != store.CheckFailed || !strings.Contains(got.Error, "switched off") {
		t.Errorf("%s: %s", got.State, got.Error)
	}
}

func TestHowManyMachinesAreReadAtOnce(t *testing.T) {
	ctx := context.Background()
	s, _, _ := setup(t)
	automatic := 1
	if runtime.GOMAXPROCS(0) >= 4 {
		automatic = 2
	}
	for _, c := range []struct{ configured, chosen, want int }{
		{1, 0, automatic}, {5, 0, 5}, {5, 1, 1}, {1, 3, 3},
	} {
		s.cfg.ScanWorkers = c.configured
		if err := s.SetParallel(ctx, c.chosen); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Control(ctx); err != nil || got.Machines != c.want || got.Parallel != c.chosen {
			t.Errorf("%+v: %+v %v", c, got, err)
		}
		taken := 0
		for s.seat(ctx) {
			taken++
		}
		s.seated.Store(0)
		if taken != c.want {
			t.Errorf("%+v: %d scans at once", c, taken)
		}
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(1 << 30 / 10 * 7))
	if n := s.machines(control{}); n != 1 {
		t.Errorf("%d scans at once with 1 GB of memory", n)
	}
}
