package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/secret"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func dated(snaps string, age int) string {
	return filepath.Join(snaps, time.Now().AddDate(0, 0, -age).Format("2006-01-02"))
}

// fill writes n files into the snapshot of a day.
func fill(t *testing.T, snaps string, age, n int) {
	t.Helper()
	put(t, filepath.Join(dated(snaps, age), "kept.txt"), "kept")
	for i := 1; i < n; i++ {
		put(t, filepath.Join(dated(snaps, age), fmt.Sprintf("%03d.txt", i)), "a")
	}
}

func source1(t *testing.T, svc *Service) store.Source {
	t.Helper()
	list, err := svc.Store.Sources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return list[0]
}

func TestMissingFilesAlertAndTheLastCleanBackupIsNamed(t *testing.T) {
	ctx := context.Background()
	svc, h, snaps := setup(t)
	for age := 6; age >= 3; age-- {
		fill(t, snaps, age, 50)
	}
	run(t, svc)
	if err := svc.Store.SetSourceSync(ctx, source1(t, svc).ID, ""); err != nil {
		t.Fatal(err)
	}
	// The backup program keeps four, and the files are gone.
	fill(t, snaps, 2, 1)
	if err := os.RemoveAll(dated(snaps, 6)); err != nil {
		t.Fatal(err)
	}
	run(t, svc)
	for range 2 {
		if err := svc.announceExpiry(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	got := h.got()
	if n := strings.Count(got, "Many files are missing from a backup of nas"); n != 1 {
		t.Errorf("%d alerts about missing files: %s", n, got)
	}
	// The next backup is as empty. It is bad as well, but no news.
	fill(t, snaps, 1, 1)
	run(t, svc)
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	if again := h.got(); again != got {
		t.Errorf("the day after sent more: %s", again)
	}
	texts := strings.Join(h.texts, "\n")
	if !strings.Contains(texts, "49 of 50 files disappeared") || strings.Contains(texts, "encryption event") {
		t.Errorf("the alert has the wrong reason: %s", texts)
	}
	// The last clean one is three days old, and they are deleted after six.
	if n := strings.Count(got, "will soon be deleted"); n != 1 {
		t.Errorf("%d alerts about the last clean backup: %s", n, got)
	}
}

func TestGate(t *testing.T) {
	ctx := context.Background()
	svc, _, snaps := setup(t)
	check := func(opt GateOptions, want, reason string) {
		t.Helper()
		g, err := svc.CheckGate(ctx, source1(t, svc), opt)
		if err != nil {
			t.Fatal(err)
		}
		if g.State != want || reason != "" && (len(g.Machines) != 1 || g.Machines[0].Reason != reason) {
			t.Errorf("got %+v, want %s (%s)", g, want, reason)
		}
	}
	check(GateOptions{}, GateWaiting, "") // nothing is there to read

	fill(t, snaps, 3, 50)
	run(t, svc)
	check(GateOptions{}, GateClean, "")
	check(GateOptions{Machines: []string{"nas"}}, GateClean, "")
	// A machine keeps answering to the name it had before a name from the
	// notes of its backups was added.
	named := "vm/121" + source.NameSep + "webserver"
	for _, name := range []string{"vm/121", named, "key"} {
		wanted := map[string]bool{name: false, "vm/12": false}
		if !asked(wanted, named, "key") || !wanted[name] || wanted["vm/12"] {
			t.Errorf("asked for %q: %v", name, wanted)
		}
	}
	if _, err := svc.CheckGate(ctx, source1(t, svc), GateOptions{Machines: []string{"typo"}}); !errors.Is(err, ErrUnknownMachine) {
		t.Errorf("an unknown machine: %v", err)
	}

	// A backup Snaphound has not heard of yet must not pass on the strength
	// of the one before.
	fill(t, snaps, 2, 1)
	check(GateOptions{}, GateWaiting, "the scan is not finished")
	run(t, svc)
	check(GateOptions{}, GateBlocked, "many files disappeared")

	src := source1(t, svc)
	src.Enabled = false
	if g, err := svc.CheckGate(ctx, src, GateOptions{}); err != nil || g.State != GateBlocked {
		t.Errorf("a source that is off: %+v %v", g, err)
	}
}

func TestGateVerdicts(t *testing.T) {
	id := int64(1)
	for _, tc := range []struct {
		name string
		w    store.WorkloadSummary
		opt  GateOptions
		want string
	}{
		{"clean", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictClean}, GateOptions{}, GateClean},
		{"infected", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictInfected}, GateOptions{Incomplete: true, Unscanned: true}, GateBlocked},
		{"suspicious", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictSuspicious}, GateOptions{Incomplete: true, Unscanned: true}, GateBlocked},
		{"incomplete", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictUnknown}, GateOptions{}, GateBlocked},
		{"incomplete, accepted", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictUnknown}, GateOptions{Incomplete: true}, GateClean},
		{"never scanned", store.WorkloadSummary{Verdict: store.VerdictUnknown}, GateOptions{}, GateBlocked},
		{"never scanned, accepted", store.WorkloadSummary{Verdict: store.VerdictUnknown}, GateOptions{Unscanned: true}, GateClean},
		{"newest failed", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictClean, Unscanned: &store.Unscanned{}}, GateOptions{}, GateBlocked},
		{"newest failed, older infected", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictInfected, Unscanned: &store.Unscanned{}}, GateOptions{Unscanned: true}, GateBlocked},
		{"waiting", store.WorkloadSummary{LatestID: &id, Verdict: store.VerdictClean, Pending: 1}, GateOptions{Unscanned: true}, GateWaiting},
	} {
		if got := judgeGate(tc.w, tc.opt); got.State != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
	}
}

func TestHeartbeatStopsWhenTheWorkDoes(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := setup(t)
	var calls atomic.Int32
	status := atomic.Int32{}
	status.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	beat := func(want int32) {
		t.Helper()
		if err := svc.beat(ctx); err != nil {
			t.Fatal(err)
		}
		if got := calls.Load(); got != want {
			t.Errorf("%d signals, want %d", got, want)
		}
	}
	beat(0) // not set up

	address := srv.URL + "/ping/secret-token"
	if err := svc.SetHeartbeat(ctx, "ftp://example.com"); err == nil {
		t.Error("an address that is not HTTP was accepted")
	}
	status.Store(500)
	if err := svc.SetHeartbeat(ctx, address); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("a refused first signal: %v", err)
	}
	// A transport error of the standard library names the whole address.
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if err := svc.SetHeartbeat(ctx, closed.URL+"/ping/secret-token"); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("a monitor that is down: %v", err)
	}
	status.Store(200)
	if err := svc.SetHeartbeat(ctx, address); err != nil {
		t.Fatal(err)
	}
	if v, _ := svc.Store.Setting(ctx, heartbeatKey); v == "" || strings.Contains(v, "secret-token") {
		t.Errorf("the address is not sealed: %q", v)
	}
	beat(3)

	// The process runs, but nobody looks for new backups.
	svc.lastPass.Store(time.Now().Add(-3 * time.Hour).Unix())
	beat(3)
	if h, err := svc.Heartbeat(ctx); err != nil || !h.On || h.Trouble == "" || strings.Contains(fmt.Sprint(h), "secret-token") {
		t.Errorf("state: %+v %v", h, err)
	}
	svc.lastPass.Store(time.Now().Unix())
	beat(4)

	status.Store(404)
	beat(5)
	if h, _ := svc.Heartbeat(ctx); h.Error == "" || h.LastAt == nil {
		t.Errorf("a refused signal is not shown: %+v", h)
	}
	if err := svc.SetHeartbeat(ctx, ""); err != nil {
		t.Fatal(err)
	}
	beat(5)
}

// After the key was lost the page that asks for a new address has to work.
func TestHeartbeatSurvivesALostKey(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := setup(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	if err := svc.SetHeartbeat(ctx, srv.URL); err != nil {
		t.Fatal(err)
	}
	svc.Box = secret.NewForTest()
	if h, err := svc.Heartbeat(ctx); err != nil || !h.On || h.Trouble == "" {
		t.Errorf("state: %+v %v", h, err)
	}
	if err := svc.beat(ctx); err == nil || calls.Load() != 1 {
		t.Errorf("%d signals, error %v", calls.Load(), err)
	}
	if err := svc.SetHeartbeat(ctx, srv.URL); err != nil {
		t.Fatal(err)
	}
	if h, err := svc.Heartbeat(ctx); err != nil || h.Trouble != "" {
		t.Errorf("state after a new address: %+v %v", h, err)
	}
}
