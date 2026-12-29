package api

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestDownloadHoldsTheFilesOfTheBackup(t *testing.T) {
	e := newEnv(t)
	e.setup()
	day := filepath.Join(e.root, "nas", "daily-2026-11-01")
	text := strings.Repeat("ordinary words\n", 400)
	for name, body := range map[string]string{"docs/a.txt": text, "docs/sub/b.txt": "b", "docs2/c.txt": "c"} {
		p := filepath.Join(day, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if code := e.do("POST", "/api/v1/sources", map[string]any{"name": "nas", "kind": "dir", "enabled": true, "interval_sec": 3600,
		"values": map[string]string{"path": filepath.Join(e.root, "nas")}}, nil); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	e.do("POST", "/api/v1/sources/1/sync", nil, nil)
	var wl []struct {
		Verdict  string
		ReadTest *struct {
			Error  string
			Result struct{ Files, Bad int }
		} `json:"read_test"`
	}
	for end := time.Now().Add(30 * time.Second); len(wl) == 0 || wl[0].Verdict == store.VerdictUnknown; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no scan")
		}
		e.do("GET", "/api/v1/workloads", nil, &wl)
	}
	var backups []store.Snapshot
	e.do("GET", "/api/v1/workloads/1/snapshots", nil, &backups)
	if want := (store.Coverage{Files: 3, YaraOpen: 3, ClamOpen: 3}); len(backups) != 1 || backups[0].Coverage == nil || *backups[0].Coverage != want {
		t.Errorf("which engines have seen the backup: %+v", backups)
	}

	get := func(query string, header ...string) (int, map[string]string) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.url+"/api/v1/snapshots/1/download"+query, nil)
		if len(header) > 0 {
			req.Header.Set(header[0], header[1])
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			return resp.StatusCode, nil
		}
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range zr.File {
			r, _ := f.Open()
			b, _ := io.ReadAll(r)
			out[f.Name] = string(b)
		}
		return 200, out
	}
	if _, got := get(""); len(got) != 3 || got["docs/a.txt"] != text || got["docs2/c.txt"] != "c" {
		t.Errorf("whole snapshot: %d files", len(got))
	}
	// A folder does not bring along others whose name starts the same.
	if _, got := get("?path=/docs"); len(got) != 2 || got["docs/sub/b.txt"] != "b" {
		t.Errorf("one folder: %d files", len(got))
	}
	if code, _ := get("?path=/nothing"); code != 404 {
		t.Errorf("missing path: %d", code)
	}
	if code, _ := get("", "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("link on another site: %d", code)
	}
	var size struct{ Files, Bytes, Flagged int }
	if e.do("GET", "/api/v1/snapshots/1/download-size?path=docs", nil, &size); size.Files != 2 || size.Bytes != len(text)+1 {
		t.Errorf("size: %+v", size)
	}
	var hint struct{ Command string }
	if e.do("GET", "/api/v1/snapshots/1/restore-hint?path=docs", nil, &hint); !strings.Contains(hint.Command, "daily-2026-11-01/docs ") {
		t.Errorf("a path without a slash at the front: %s", hint.Command)
	}

	// The repository loses a file and another one rots.
	os.Remove(filepath.Join(day, "docs2", "c.txt"))
	rotten := filepath.Join(day, "docs", "a.txt")
	info, _ := os.Stat(rotten)
	os.WriteFile(rotten, []byte(strings.Replace(text, "words", "w0rds", 1)), 0o644)
	os.Chtimes(rotten, info.ModTime(), info.ModTime())
	_, got := get("")
	if note := got["SNAPHOUND-INCOMPLETE.txt"]; !strings.Contains(note, "/docs/a.txt") || !strings.Contains(note, "/docs2/c.txt") || strings.Contains(note, "b.txt") {
		t.Errorf("note: %q", note)
	}

	var user struct{ ID int64 }
	e.do("POST", "/api/v1/users", map[string]string{"username": "eve", "password": "another long one", "role": "viewer"}, &user)
	var tok struct{ Token string }
	e.do("POST", "/api/v1/tokens", map[string]any{"name": "view", "role": "viewer"}, &tok)
	viewer := &env{t: t, url: e.url, client: &http.Client{}, token: tok.Token}
	if code := viewer.do("GET", "/api/v1/snapshots/1/download", nil, nil); tok.Token == "" || code != 403 {
		t.Errorf("a viewer can download: %d", code)
	}
}
