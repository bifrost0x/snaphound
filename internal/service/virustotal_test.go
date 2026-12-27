package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestVirusTotalConfirmsOrRulesOutAFindingWithOneSource(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "tool.bin"), "a dropper, says the first signature")
	run(t, svc)
	list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || len(list) != 1 {
		t.Fatalf("findings %v %v", list, err)
	}
	id, sha := list[0].ID, list[0].SHA256

	key := strings.Repeat("0123456789abcdef", 4)
	var answer atomic.Value
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Header.Get("x-apikey") != key || r.URL.Path != "/"+sha || r.Method != http.MethodGet || r.ContentLength > 0 {
			t.Errorf("request %s %s, key %q", r.Method, r.URL.Path, r.Header.Get("x-apikey"))
		}
		a := answer.Load().(string)
		if code, ok := strings.CutPrefix(a, "status "); ok {
			var n int
			fmt.Sscan(code, &n)
			w.WriteHeader(n)
			return
		}
		fmt.Fprint(w, a)
	}))
	defer srv.Close()
	oldURL := vtURL
	vtURL = srv.URL + "/"
	defer func() { vtURL = oldURL }()
	reply := func(flagged, silent int, first time.Time) string {
		return fmt.Sprintf(`{"data":{"attributes":{"first_submission_date":%d,"last_analysis_stats":{"malicious":%d,"suspicious":0,"undetected":%d,"harmless":0,"timeout":3}}}}`,
			first.Unix(), flagged, silent)
	}
	old, fresh := time.Now().Add(-90*24*time.Hour), time.Now().Add(-2*24*time.Hour)
	check := func(want int, wantAsked string) store.Finding {
		t.Helper()
		got, said, err := svc.RecheckNow(ctx, []int64{id})
		if err != nil || got[id] != want || said != wantAsked {
			t.Fatalf("result %v, asked %q, %v; want %d %q", got, said, err, want, wantAsked)
		}
		f, err := svc.Store.Finding(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	// Without a key nobody is asked.
	answer.Store(reply(0, 70, old))
	if f := check(store.RecheckMatched, AskedNot); asked.Load() != 0 || f.Status != store.StatusOpen {
		t.Fatalf("asked %d times without a key, finding %s", asked.Load(), f.Status)
	}
	if err := svc.SetVirusTotalKey(ctx, "not a key"); err == nil {
		t.Error("a key of the wrong form was stored")
	}
	if err := svc.SetVirusTotalKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	if raw, _ := svc.Store.Setting(ctx, vtSetting); raw == "" || strings.Contains(raw, key) {
		t.Errorf("the key is stored as %q", raw)
	}

	// Silence about a file that is new there, unknown, or seen by few says nothing.
	for name, a := range map[string]string{
		"new":     reply(0, 70, fresh),
		"few":     reply(0, 5, old),
		"unknown": "status 404",
	} {
		answer.Store(a)
		if f := check(store.RecheckMatched, AskedOK); f.Status != store.StatusOpen || f.Evidence.Confirmed {
			t.Errorf("%s: %s, evidence %+v", name, f.Status, f.Evidence)
		}
	}
	// Neither does an answer that is none.
	for a, want := range map[string]string{"status 429": AskedLimit, "status 500": AskedFailed, "{": AskedFailed} {
		answer.Store(a)
		if f := check(store.RecheckMatched, want); f.Status != store.StatusOpen {
			t.Errorf("%s: %s", a, f.Status)
		}
	}
	// One scanner is not a second source, three are, and then nobody asks again.
	answer.Store(reply(1, 70, old))
	if f := check(store.RecheckMatched, AskedOK); f.Status != store.StatusOpen || f.Evidence.Confirmed || f.Evidence.Flagged != 1 {
		t.Errorf("one scanner: %s, evidence %+v", f.Status, f.Evidence)
	}
	answer.Store(reply(3, 70, old))
	if f := check(store.RecheckMatched, AskedOK); f.Status != store.StatusOpen || !f.Evidence.Confirmed {
		t.Errorf("three scanners: %s, evidence %+v", f.Status, f.Evidence)
	}
	n := asked.Load()
	answer.Store(reply(0, 70, old))
	if f := check(store.RecheckMatched, AskedNot); asked.Load() != n || f.Status != store.StatusOpen {
		t.Errorf("a confirmed finding was asked about again, now %s", f.Status)
	}
}

func TestSilenceOfVirusTotalRulesOutAFindingWithOneSource(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "tool.bin"), "a dropper, says the first signature")
	run(t, svc)
	list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || len(list) != 1 {
		t.Fatalf("findings %v %v", list, err)
	}
	id := list[0].ID
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"data":{"attributes":{"first_submission_date":%d,"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":60,"harmless":10}}}}`,
			time.Now().Add(-90*24*time.Hour).Unix())
	}))
	defer srv.Close()
	oldURL := vtURL
	vtURL = srv.URL + "/"
	defer func() { vtURL = oldURL }()
	if err := svc.SetVirusTotalKey(ctx, strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	got, said, err := svc.RecheckNow(ctx, []int64{id})
	if err != nil || got[id] != store.RecheckGone || said != AskedOK {
		t.Fatalf("result %v, asked %q, %v", got, said, err)
	}
	f, _ := svc.Store.Finding(ctx, id)
	if f.Status != store.StatusFalsePositive || f.StatusBy != store.VirusTotalBy {
		t.Errorf("the finding is %s by %q", f.Status, f.StatusBy)
	}
	w, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil || len(w) != 1 || w[0].Verdict != store.VerdictClean {
		t.Errorf("the machine: %+v %v", w, err)
	}
	// The next reading by the rules leaves the decision alone.
	if got, _, err = svc.RecheckNow(ctx, []int64{id}); err != nil || got[id] != store.RecheckMatched {
		t.Fatalf("read again: %v %v", got, err)
	}
	if f, _ = svc.Store.Finding(ctx, id); f.Status != store.StatusFalsePositive || f.StatusBy != store.VirusTotalBy {
		t.Errorf("after the next reading the finding is %s by %q", f.Status, f.StatusBy)
	}
	// Removing the key ends the asking.
	if err := svc.SetVirusTotalKey(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if on, err := svc.VirusTotalOn(ctx); err != nil || on {
		t.Errorf("still on: %v %v", on, err)
	}
}
