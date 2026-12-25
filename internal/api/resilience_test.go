package api

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Scripts look at nothing but the status, and use a token that can only read.
func TestGateAnswersWithItsStatus(t *testing.T) {
	e := newEnv(t)
	e.setup()
	if err := os.MkdirAll(filepath.Join(e.root, "nas", "2026-11-01"), 0o755); err != nil {
		t.Fatal(err)
	}
	var src struct{ ID int64 }
	in := map[string]any{"name": "nas", "kind": "dir", "enabled": true, "interval_sec": 3600,
		"values": map[string]string{"path": filepath.Join(e.root, "nas")}}
	if code := e.do("POST", "/api/v1/sources", in, &src); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	var token struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]string{"name": "copy", "role": "viewer"}, &token); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	e.token = token.Token
	for path, want := range map[string]int{
		"/api/v1/sources/99/gate":               http.StatusNotFound,
		"/api/v1/sources/1/gate?allow=infected": http.StatusBadRequest,
		"/api/v1/sources/1/gate?machine=typo":   http.StatusBadRequest,
	} {
		if got := e.do("POST", path, nil, nil); got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
	// Until the scan is done the script is told to come back.
	got := 0
	for range 100 {
		if got = e.do("POST", "/api/v1/sources/1/gate", nil, nil); got != http.StatusServiceUnavailable {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got != http.StatusOK {
		t.Errorf("a clean source: %d", got)
	}
	if got := e.do("PUT", "/api/v1/heartbeat", map[string]string{"url": ""}, nil); got != http.StatusForbidden {
		t.Errorf("a viewer changes the heartbeat: %d", got)
	}
	e.token = ""
	src2 := map[string]any{"name": "nas", "kind": "dir", "enabled": false, "interval_sec": 3600, "values": in["values"]}
	if code := e.do("PUT", "/api/v1/sources/1", src2, nil); code >= 300 {
		t.Fatalf("switch the source off: %d", code)
	}
	if got := e.do("POST", "/api/v1/sources/1/gate", nil, nil); got != http.StatusConflict {
		t.Errorf("a source that is off: %d", got)
	}
}
