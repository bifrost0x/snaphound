package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/secret"
	"github.com/bifrost0x/snaphound/internal/store"
)

type hook struct {
	mu     sync.Mutex
	titles []string
	texts  []string // message and reasons
	links  []string
	down   atomic.Bool
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.down.Load() {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var ev struct {
		Title   string   `json:"title"`
		Message string   `json:"message"`
		Reasons []string `json:"reasons"`
		URL     string   `json:"url"`
	}
	_ = json.Unmarshal(body, &ev)
	h.mu.Lock()
	h.titles = append(h.titles, ev.Title)
	h.links = append(h.links, ev.URL)
	h.texts = append(h.texts, ev.Message+"\n"+strings.Join(ev.Reasons, "\n"))
	h.mu.Unlock()
}

func (h *hook) got() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.titles, "|")
}

func setup(t *testing.T) (*Service, *hook, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box := secret.NewForTest()
	snaps := filepath.Join(dir, "snaps")
	svc, err := New(st, box, Config{DataDir: dir, RunDir: filepath.Join(dir, "run"), AllowedRoots: []string{dir},
		ScanTimeout: time.Minute, Scan: scan.Options{MaxFileSize: 1 << 20, EngineMaxSize: 1 << 20},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadRules(ctx); err != nil {
		t.Fatal(err)
	}
	h := &hook{}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	id, err := st.CreateChannel(ctx, store.Channel{Name: "hook", Kind: "webhook", MinSeverity: "high", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := svc.SealChannelConfig(id, map[string]string{"url": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetChannelConfig(ctx, id, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSource(ctx, store.Source{Name: "nas", Kind: "dir", Config: map[string]string{"path": snaps, "name": "nas"},
		IntervalSec: 3600, Backfill: 100, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return svc, h, snaps
}

// pump does what the alert loop does.
func pump(svc *Service) error {
	if err := svc.announce(context.Background()); err != nil {
		return err
	}
	return svc.deliver(context.Background())
}

func put(t *testing.T, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// run syncs and scans everything that is due.
func run(t *testing.T, svc *Service) {
	t.Helper()
	ctx := context.Background()
	list, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Sync(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	for {
		sn, ok, err := svc.Store.ClaimNextScan(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return
		}
		svc.runScan(ctx, sn)
	}
}

func TestNewMalwareAlertsWhileOldMalwareRemains(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	const one = "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed" // "one"
	const two = "3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3" // "two"
	if _, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "l", Enabled: true, Body: one + "\n" + two + "\n"}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	day := func(d, name, body string) {
		p := filepath.Join(snaps, d, name)
		put(t, p, body)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	day("2026-11-01", "a", "one")
	run(t, svc)
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 1 {
		t.Fatalf("first alert: %q %v", h.got(), err)
	}
	day("2026-11-02", "a", "one")
	run(t, svc)
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 1 {
		t.Fatalf("a lasting infection alerted again: %q %v", h.got(), err)
	}

	// Something new next to it, while the receiver is down.
	day("2026-11-03", "a", "one")
	day("2026-11-03", "b", "two")
	h.down.Store(true)
	run(t, svc)
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	h.down.Store(false)
	if due, err := svc.Store.DueNotifications(ctx, 1); err != nil || len(due) != 0 {
		t.Fatalf("no pause before the retry: %v %v", due, err)
	}
	for id := range int64(10) {
		if err := svc.Store.DeferNotification(ctx, id, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 2 {
		t.Errorf("the second alert was lost: %q %v", h.got(), err)
	}
}

func TestFailedScanWaitsAndThenAlerts(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a"), "x")
	list, _ := svc.Store.Sources(ctx)
	if _, err := svc.Sync(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := svc.Store.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := os.RemoveAll(filepath.Join(snaps, "2026-11-01")); err != nil {
		t.Fatal(err)
	}
	svc.runScan(ctx, sn)
	if _, ok, _ := svc.Store.ClaimNextScan(ctx, true); ok {
		t.Fatal("retried without a pause")
	}
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(snaps), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 2; i <= maxScanAttempts; i++ {
		if _, err := db.Exec(`UPDATE snapshots SET retry_at = 0`); err != nil {
			t.Fatal(err)
		}
		next, ok, err := svc.Store.ClaimNextScan(ctx, true)
		if err != nil || !ok {
			t.Fatalf("attempt %d: %v %v", i, ok, err)
		}
		svc.runScan(ctx, next)
	}
	if err := pump(svc); err != nil || !strings.Contains(h.got(), "could not be scanned") {
		t.Errorf("alerts %q, %v", h.got(), err)
	}
}

func TestAScanThatKillsTheProcessIsGivenUp(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a"), "x")
	list, _ := svc.Store.Sources(ctx)
	if _, err := svc.Sync(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := svc.Store.ClaimNextScan(ctx, true); err != nil || !ok {
		t.Fatal(ok, err)
	}
	stopped, cancel := context.WithCancel(ctx)
	if err := svc.Start(stopped); err != nil {
		t.Fatal(err)
	}
	cancel()
	svc.Wait()
	if ids, _ := svc.Store.InterruptedScans(ctx); len(ids) != 0 {
		t.Error("still marked as running")
	}
	if _, ok, _ := svc.Store.ClaimNextScan(ctx, true); ok {
		t.Error("repeated at once, ahead of everything else")
	}
}

func TestAHangingChannelDoesNotHoldUpTheOthers(t *testing.T) {
	svc, h, _ := setup(t)
	ctx := context.Background()
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hang.Close()
	defer close(release)
	id, err := svc.Store.CreateChannel(ctx, store.Channel{Name: "hang", Kind: "webhook", MinSeverity: "high", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := svc.SealChannelConfig(id, map[string]string{"url": hang.URL})
	if err := svc.Store.SetChannelConfig(ctx, id, sealed); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.QueueNotification(ctx, []int64{id, 1}, "not json"); err != nil {
		t.Fatal(err)
	}
	svc.notify(ctx, notify.Event{Title: "one", Severity: "critical"})
	go pump(svc)
	for range 50 {
		if h.got() == "one" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("the healthy channel got %q", h.got())
}

func TestAnEditedSourceIsNotReadFromItsOldLocation(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "old")
	moved := snaps + "-new"
	put(t, filepath.Join(moved, "2026-11-02", "a.txt"), "new")
	list, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stale, edited := list[0], list[0]
	edited.Config = map[string]string{"path": moved, "name": "nas"}
	if err := svc.Store.UpdateSource(ctx, edited); err != nil {
		t.Fatal(err)
	}
	svc.Forget(stale.ID, false)
	// The sync loop still holds what it read before the edit.
	if _, err := svc.Sync(ctx, stale); err != nil {
		t.Fatal(err)
	}
	a, err := svc.Open(ctx, stale.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Snapshots(ctx)
	if err != nil || len(got) != 1 || got[0].Label != "2026-11-02" {
		t.Errorf("%+v %v", got, err)
	}
}

func TestALostMountIsAnError(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "a")
	run(t, svc)
	if err := os.RemoveAll(filepath.Join(snaps, "2026-11-01")); err != nil {
		t.Fatal(err)
	}
	list, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Sync(ctx, list[0]); err == nil {
		t.Error("an empty root was accepted")
	}
	if had, err := svc.Store.HasSnapshots(ctx, list[0].ID); err != nil || !had {
		t.Errorf("the known snapshots were given up: %v", err)
	}
	if src, err := svc.Store.Source(ctx, list[0].ID); err != nil || src.LastError == "" {
		t.Errorf("the source looks healthy: %v", err)
	}
}

func TestAnUnfinishedHashListIsMatchedAtTheNextStart(t *testing.T) {
	svc, _, snaps := setup(t)
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "dropper")
	run(t, svc)
	ctx, cancel := context.WithCancel(context.Background())
	sum := sha256.Sum256([]byte("dropper"))
	if _, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "list", Body: hex.EncodeToString(sum[:]), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); svc.Wait() }()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if list, err := svc.Store.WorkloadSummaries(ctx, 0); err == nil && list[0].Verdict == store.VerdictInfected {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the history was never checked against the list")
}

func TestScansWaitWhileTheSourceIsAway(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "a")
	list, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Sync(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(snaps, snaps+"-away"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Sync(ctx, list[0]); err == nil {
		t.Fatal("the missing directory went unnoticed")
	}
	if _, ok, err := svc.Store.ClaimNextScan(ctx, true); ok || err != nil {
		t.Errorf("a scan was started without its source: %v", err)
	}
	if err := os.Rename(snaps+"-away", snaps); err != nil {
		t.Fatal(err)
	}
	run(t, svc)
	if w, err := svc.Store.WorkloadSummaries(ctx, 0); err != nil || w[0].Verdict != store.VerdictClean {
		t.Errorf("not scanned after the source came back: %+v %v", w, err)
	}
}

func TestABackupThatLeftTheSourceTakesItsFindingsAlong(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	const one = "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed" // "one"
	if _, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "l", Enabled: true, Body: one + "\n"}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, day := range []string{"2026-11-01", "2026-11-02"} {
		p := filepath.Join(snaps, day, "a")
		put(t, p, "one")
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	put(t, filepath.Join(snaps, "2026-11-03", "a"), "harmless")
	run(t, svc)

	state := func() (shown, open, backups int, verdict string) {
		t.Helper()
		_, shown, err := svc.Store.Findings(ctx, store.FindingFilter{}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := svc.Store.WorkloadSummaries(ctx, 0)
		if err != nil || len(w) != 1 {
			t.Fatal(w, err)
		}
		list, err := svc.Store.Snapshots(ctx, w[0].ID, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		if o, err := svc.Store.Overview(ctx); err != nil || len(list) > 0 && o.Verdicts[w[0].Verdict] != 1 {
			t.Errorf("the overview counts %v, the machine is %s: %v", o.Verdicts, w[0].Verdict, err)
		}
		return shown, w[0].OpenFindings, len(list), w[0].Verdict
	}
	if shown, open, backups, verdict := state(); shown != 1 || open != 1 || backups != 3 || verdict != store.VerdictClean {
		t.Fatalf("before: %d shown, %d open, %d backups, %s", shown, open, backups, verdict)
	}

	// One of the two backups with the file is removed: the other still holds it.
	away := filepath.Join(t.TempDir(), "away")
	if err := os.MkdirAll(away, 0o755); err != nil {
		t.Fatal(err)
	}
	move := func(day string, back bool) {
		t.Helper()
		from, to := filepath.Join(snaps, day), filepath.Join(away, day)
		if back {
			from, to = to, from
		}
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
		run(t, svc)
	}
	move("2026-11-01", false)
	if shown, open, backups, _ := state(); shown != 1 || open != 1 || backups != 2 {
		t.Errorf("one of two gone: %d shown, %d open, %d backups", shown, open, backups)
	}
	move("2026-11-02", false)
	if shown, open, backups, verdict := state(); shown != 0 || open != 0 || backups != 1 || verdict != store.VerdictClean {
		t.Errorf("both gone: %d shown, %d open, %d backups, %s", shown, open, backups, verdict)
	}
	// A datastore that was only away brings everything back without a scan.
	move("2026-11-02", true)
	if shown, open, backups, verdict := state(); shown != 1 || open != 1 || backups != 2 || verdict != store.VerdictClean {
		t.Errorf("back again: %d shown, %d open, %d backups, %s", shown, open, backups, verdict)
	}
	// Without the newest backup the machine is judged by the newest one that is left.
	move("2026-11-03", false)
	if _, _, backups, verdict := state(); backups != 1 || verdict != store.VerdictInfected {
		t.Errorf("newest gone: %d backups, %s", backups, verdict)
	}
}
