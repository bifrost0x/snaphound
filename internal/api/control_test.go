package api

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScansAreSteeredByAdministrators(t *testing.T) {
	e := newEnv(t)
	e.setup()
	for _, day := range []string{"2026-11-01", "2026-11-02", "2026-11-03"} {
		dir := filepath.Join(e.root, "nas", day)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(day), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var control struct {
		Paused, Open bool
		Next         *time.Time
	}
	if code := e.do("POST", "/api/v1/scans/pause", map[string]int{"hours": 2}, &control); code != 200 || !control.Paused || control.Open || control.Next == nil {
		t.Fatalf("pause: %d %+v", code, control)
	}
	if code := e.do("POST", "/api/v1/scans/pause", map[string]int{"hours": -1}, nil); code != 400 {
		t.Errorf("a pause into the past: %d", code)
	}
	var parallel struct{ Parallel, Machines int }
	if code := e.do("POST", "/api/v1/scans/parallel", map[string]int{"machines": 3}, &parallel); code != 200 || parallel.Parallel != 3 || parallel.Machines != 3 {
		t.Errorf("machines at once: %d %+v", code, parallel)
	}
	for _, n := range []int{-1, 17} {
		if code := e.do("POST", "/api/v1/scans/parallel", map[string]int{"machines": n}, nil); code != 400 {
			t.Errorf("%d machines at once: %d", n, code)
		}
	}
	in := map[string]any{"name": "nas", "kind": "dir", "enabled": true, "interval_sec": 3600, "backfill": 2,
		"values": map[string]string{"path": filepath.Join(e.root, "nas")}}
	if code := e.do("POST", "/api/v1/sources", in, nil); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	type scans struct {
		Queue []struct {
			SnapshotID int64 `json:"snapshot_id"`
			Asked      bool
		}
		Checks []struct {
			ID         int64
			SnapshotID int64 `json:"snapshot_id"`
			State      string
		}
	}
	state := func() (s scans) {
		e.do("GET", "/api/v1/scans", nil, &s)
		return s
	}
	var overview struct {
		Summary struct{ Pending, Held, Scanned int }
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 400 {
			if ok() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("%s: %+v %+v", what, state(), overview)
	}
	until("found", func() bool { e.do("POST", "/api/v1/sources/1/sync", nil, nil); return len(state().Queue) == 2 })
	if e.do("GET", "/api/v1/overview", nil, &overview); overview.Summary.Held != 2 {
		t.Errorf("held: %+v", overview)
	}

	if code := e.do("POST", "/api/v1/workloads/1/scan", nil, nil); code != http.StatusAccepted {
		t.Fatalf("scan a machine: %d", code)
	}
	until("scanned", func() bool { e.do("GET", "/api/v1/overview", nil, &overview); return overview.Summary.Scanned == 2 })

	var list []struct {
		ID    int64
		State string
	}
	e.do("GET", "/api/v1/workloads/1/snapshots", nil, &list)
	newest, oldest := list[0].ID, list[2].ID
	for path, want := range map[string]int{
		"/api/v1/snapshots/99/scan":  404,
		"/api/v1/workloads/99/scan":  404,
		"/api/v1/checks/99/stop":     409,
		"/api/v1/workloads/99/check": 404,
	} {
		if code := e.do("POST", path, map[string]bool{}, nil); code != want {
			t.Errorf("%s: %d, want %d", path, code, want)
		}
	}
	at := func(id int64, what string) string { return "/api/v1/snapshots/" + string(rune('0'+id)) + "/" + what }
	for _, id := range []int64{newest, oldest} {
		if code := e.do("POST", at(id, "scan"), nil, nil); code != 409 {
			t.Errorf("a backup with a place in the past was scanned: %d", code)
		}
	}
	if code := e.do("POST", at(newest, "stop"), nil, nil); code != 409 {
		t.Errorf("stop what does not run: %d", code)
	}
	if code := e.do("POST", at(newest, "check"), map[string]bool{"clamav": true}, nil); code != 409 {
		t.Errorf("a check with an engine that is off: %d", code)
	}
	if code := e.do("POST", at(oldest, "check"), map[string]bool{}, nil); code != http.StatusAccepted {
		t.Errorf("check a backup outside the history: %d", code)
	}
	if code := e.do("POST", "/api/v1/workloads/1/check", map[string]bool{"all": true}, nil); code != http.StatusAccepted {
		t.Errorf("check a machine: %d", code)
	}
	if code := e.do("POST", "/api/v1/checks", map[string]bool{}, nil); code != http.StatusAccepted {
		t.Errorf("check all: %d", code)
	}
	until("checked", func() bool {
		s := state()
		for _, c := range s.Checks {
			if c.State != "done" {
				return false
			}
		}
		return len(s.Checks) >= 3
	})

	window := map[string]any{"window": map[string]any{"days": []int{1}, "from": "22:00", "to": "06:00", "zone": "Europe/Berlin"}}
	if code := e.do("PUT", "/api/v1/scans/window", window, nil); code != 200 {
		t.Errorf("window: %d", code)
	}
	if code := e.do("PUT", "/api/v1/scans/window", map[string]any{"window": map[string]any{"days": []int{}}}, nil); code != 400 {
		t.Errorf("a window that never opens: %d", code)
	}
	if code := e.do("PUT", "/api/v1/scans/window", map[string]any{"window": nil}, nil); code != 200 {
		t.Errorf("no window: %d", code)
	}
	if code := e.do("POST", "/api/v1/scans/resume", nil, &control); code != 200 || control.Paused || !control.Open {
		t.Errorf("resume: %d %+v", code, control)
	}
	var wl struct{ Auto bool }
	if code := e.do("PUT", "/api/v1/workloads/1", map[string]bool{"auto": false}, nil); code != 204 {
		t.Errorf("only on request: %d", code)
	}
	if e.do("GET", "/api/v1/workloads/1", nil, &wl); wl.Auto {
		t.Error("the setting was not kept")
	}

	var tok struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]string{"name": "monitor", "role": "viewer"}, &tok); code != 201 {
		t.Fatalf("token: %d", code)
	}
	e.token = tok.Token
	if code := e.do("GET", "/api/v1/scans", nil, nil); code != 200 {
		t.Errorf("a viewer may look: %d", code)
	}
	for _, path := range []string{"scans/pause", "scans/resume", "scans/now", "workloads/1/scan", "workloads/1/check", "snapshots/1/scan",
		"snapshots/1/stop", "snapshots/1/check", "checks", "checks/stop", "checks/1/stop"} {
		if code := e.do("POST", "/api/v1/"+path, map[string]any{}, nil); code != http.StatusForbidden {
			t.Errorf("a viewer at %s: %d", path, code)
		}
	}
	if code := e.do("PUT", "/api/v1/scans/window", map[string]any{"window": nil}, nil); code != http.StatusForbidden {
		t.Errorf("a viewer sets the window: %d", code)
	}
}
