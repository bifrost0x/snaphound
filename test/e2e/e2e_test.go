//go:build e2e

// Package e2e drives a running Snaphound instance that has the fixture
// repositories mounted at /backups. See run.sh.
package e2e

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

type client struct {
	t    *testing.T
	url  string
	http *http.Client
	csrf string
}

func (c *client) do(method, path string, body, out any) int {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, c.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		c.t.Logf("%s %s -> %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

func (c *client) waitReady() {
	c.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		resp, err := http.Get(c.url + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("service did not come up: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// signIn creates the administrator on a fresh instance.
func (c *client) signIn() {
	c.t.Helper()
	var sess struct{ CSRF string }
	if code := c.do("POST", "/api/v1/setup", map[string]string{"username": "admin", "password": "e2e admin password",
		"code": os.Getenv("SNAPHOUND_E2E_SETUP_CODE")}, &sess); code != 200 {
		c.t.Fatalf("setup: %d", code)
	}
	c.csrf = sess.CSRF
}

func (c *client) waitScans(limit time.Duration) []workload {
	c.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		var wls []workload
		c.do("GET", "/api/v1/workloads", nil, &wls)
		pending := 0
		for _, w := range wls {
			pending += w.Pending
		}
		if len(wls) > 0 && pending == 0 {
			return wls
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("scans did not finish: %+v", wls)
		}
		time.Sleep(2 * time.Second)
	}
}

type snapshot struct {
	ID      int64     `json:"id"`
	Native  string    `json:"native_id"`
	TakenAt time.Time `json:"taken_at"`
	State   string    `json:"state"`
	Verdict string    `json:"verdict"`
	Error   string    `json:"error"`
	Stats   struct {
		Files       int64    `json:"files"`
		Encrypted   int64    `json:"encrypted"`
		AppendedExt string   `json:"appended_ext"`
		Reasons     []string `json:"reasons"`
	} `json:"stats"`
}

type workload struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	SourceName string `json:"source_name"`
	Pending    int    `json:"pending"`
	Failed     int    `json:"failed"`
	Snapshots  int    `json:"snapshots"`
	Verdict    string `json:"verdict"`
}

const pass = "e2e-test-passphrase"

var sources = []map[string]any{
	{"name": "restic", "kind": "restic", "values": map[string]string{"repository": "/backups/restic", "password": pass}},
	{"name": "borg", "kind": "borg", "values": map[string]string{"repository": "/backups/borg", "passphrase": pass}},
	{"name": "kopia", "kind": "kopia", "values": map[string]string{"storage": "filesystem", "path": "/backups/kopia", "password": pass}},
	{"name": "dir", "kind": "dir", "values": map[string]string{"path": "/backups/dir"}},
}

// What the fixture history must look like once scanned, oldest first.
var wantVerdicts = []string{"clean", "clean", "clean", "infected", "infected", "clean", "clean", "suspicious", "suspicious"}

func TestEndToEnd(t *testing.T) {
	base := os.Getenv("SNAPHOUND_E2E_URL")
	if base == "" {
		t.Skip("SNAPHOUND_E2E_URL is not set")
	}
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, url: base, http: &http.Client{Jar: jar, Timeout: 10 * time.Minute}}

	c.waitReady()
	c.signIn()

	var system struct {
		Tools   map[string]bool `json:"tools"`
		Engines struct {
			YaraAvailable bool `json:"yara_available"`
		} `json:"engines"`
	}
	c.do("GET", "/api/v1/system", nil, &system)
	for _, tool := range []string{"restic", "borg", "kopia", "yara"} {
		if !system.Tools[tool] {
			t.Errorf("tool %s is not available in the image", tool)
		}
	}

	rule := "rule EICAR_Test_File {\n  strings:\n    $a = \"EICAR-STANDARD-ANTIVIRUS-\" \n    $b = \"TEST-FILE!\"\n  condition:\n    $a and $b\n}\n"
	if code := c.do("POST", "/api/v1/rules", map[string]any{"kind": "yara", "name": "eicar", "body": rule, "enabled": true}, nil); code != 200 {
		t.Fatalf("save YARA rule: %d", code)
	}
	if code := c.do("POST", "/api/v1/rules", map[string]any{"kind": "yara", "name": "broken", "body": "rule x { condition: nonsense }", "enabled": true}, nil); code != 400 {
		t.Errorf("a rule that does not compile was accepted: %d", code)
	}

	for _, src := range sources {
		src["enabled"] = true
		src["backfill"] = 100
		name := src["name"].(string)
		var probe struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		c.do("POST", "/api/v1/sources/test", src, &probe)
		if !probe.OK {
			t.Errorf("%s: connection test failed: %s", name, probe.Error)
			continue
		}
		var created struct{ ID int64 }
		if code := c.do("POST", "/api/v1/sources", src, &created); code != 201 {
			t.Errorf("%s: create: %d", name, code)
			continue
		}
		var res struct {
			OK    bool   `json:"ok"`
			New   int    `json:"new"`
			Error string `json:"error"`
		}
		c.do("POST", fmt.Sprintf("/api/v1/sources/%d/sync", created.ID), nil, &res)
		if !res.OK || res.New != len(wantVerdicts) {
			t.Errorf("%s: sync found %d new snapshots (ok=%v, error=%q), want %d", name, res.New, res.OK, res.Error, len(wantVerdicts))
		}
	}

	// A wrong password must fail the probe with a useful message.
	var probe struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	c.do("POST", "/api/v1/sources/test", map[string]any{"name": "wrong", "kind": "restic",
		"values": map[string]string{"repository": "/backups/restic", "password": "not the password"}}, &probe)
	if probe.OK || probe.Error == "" {
		t.Errorf("restic probe with a wrong password: ok=%v error=%q", probe.OK, probe.Error)
	}
	if strings.Contains(probe.Error, "not the password") {
		t.Errorf("probe error reveals the password: %q", probe.Error)
	}

	wls := c.waitScans(20 * time.Minute)
	if len(wls) != len(sources) {
		t.Errorf("got %d workloads, want one per source: %+v", len(wls), wls)
	}

	for _, w := range wls {
		w := w
		t.Run(w.SourceName, func(t *testing.T) {
			c := &client{t: t, url: c.url, http: c.http, csrf: c.csrf}
			var snaps []snapshot
			c.do("GET", fmt.Sprintf("/api/v1/workloads/%d/snapshots?limit=100", w.ID), nil, &snaps)
			sort.Slice(snaps, func(i, j int) bool { return snaps[i].TakenAt.Before(snaps[j].TakenAt) })
			if len(snaps) != len(wantVerdicts) {
				t.Fatalf("%d snapshots, want %d", len(snaps), len(wantVerdicts))
			}
			for i, sn := range snaps {
				if sn.State != "scanned" || sn.Verdict != wantVerdicts[i] {
					t.Errorf("snapshot %d (%s): %s/%s, want scanned/%s; error=%q reasons=%v",
						i+1, sn.Native, sn.State, sn.Verdict, wantVerdicts[i], sn.Error, sn.Stats.Reasons)
				}
			}
			// Borg stores the second name of a hard-linked file as a link.
			files := int64(192)
			if w.SourceName == "borg" {
				files = 191
			}
			if got := snaps[0].Stats.Files; got != files {
				t.Errorf("first snapshot lists %d files, want %d", got, files)
			}
			c.checkDownload(w, snaps[0].ID, c.checkOddName(w))
			if got := snaps[7].Stats; got.AppendedExt != "locked" || got.Encrypted < 150 {
				t.Errorf("ransomware snapshot: appended_ext=%q encrypted=%d", got.AppendedExt, got.Encrypted)
			}

			var found struct {
				Items []struct {
					Kind, Engine, Rule, Path string
				} `json:"items"`
			}
			c.do("GET", fmt.Sprintf("/api/v1/findings?workload=%d&kind=malware", w.ID), nil, &found)
			if len(found.Items) != 1 || !strings.HasSuffix(found.Items[0].Path, "downloads/eicar.com") ||
				found.Items[0].Rule != "EICAR_Test_File" {
				t.Errorf("malware findings: %+v", found.Items)
			}
			c.do("GET", fmt.Sprintf("/api/v1/findings?workload=%d&kind=anomaly", w.ID), nil, &found)
			if len(found.Items) != 1 {
				t.Errorf("anomaly findings: %+v", found.Items)
			}
			c.do("GET", fmt.Sprintf("/api/v1/findings?workload=%d&kind=indicator", w.ID), nil, &found)
			if len(found.Items) != 1 || !strings.HasSuffix(found.Items[0].Path, "HOW_TO_DECRYPT.txt") {
				t.Errorf("ransom note findings: %+v", found.Items)
			}

			var changes struct {
				Total int `json:"total"`
			}
			c.do("GET", fmt.Sprintf("/api/v1/snapshots/%d/changes?kind=encrypted", snaps[7].ID), nil, &changes)
			if changes.Total < 150 {
				t.Errorf("encrypted-looking changes: %d", changes.Total)
			}
			var hint struct{ Command string }
			c.do("GET", fmt.Sprintf("/api/v1/snapshots/%d/restore-hint", snaps[6].ID), nil, &hint)
			if hint.Command == "" || strings.Contains(hint.Command, pass) {
				t.Errorf("restore hint: %q", hint.Command)
			}
			var summary struct {
				LastCleanID *int64 `json:"last_clean_id"`
				Incident    *struct {
					FirstID  int64 `json:"first_id"`
					Affected int   `json:"affected"`
				} `json:"incident"`
			}
			c.do("GET", fmt.Sprintf("/api/v1/workloads/%d", w.ID), nil, &summary)
			if summary.LastCleanID == nil || *summary.LastCleanID != snaps[6].ID {
				t.Errorf("last clean snapshot is %v, want %d", summary.LastCleanID, snaps[6].ID)
			}
			if in := summary.Incident; in == nil || in.FirstID != snaps[7].ID || in.Affected < 150 {
				t.Errorf("incident: %+v", in)
			}
		})
	}

	c.checkAgain()

	// A content hunt with a rule that was not active during the scans has
	// to read history back from every repository.
	hunt := map[string]any{"name": "decrypt note", "spec": map[string]any{
		"yara":  "rule Note { strings: $a = \"have been encrypted\" condition: $a }",
		"paths": []string{"eicar"},
	}}
	var created struct{ ID int64 }
	if code := c.do("POST", "/api/v1/hunts", hunt, &created); code != 201 {
		t.Fatalf("create hunt: %d", code)
	}
	var got struct {
		Hunt struct {
			State string `json:"state"`
			Error string `json:"error"`
		} `json:"hunt"`
		Results []struct {
			WorkloadName string `json:"workload_name"`
			Path         string `json:"path"`
			Indicator    string `json:"indicator"`
		} `json:"results"`
	}
	deadline := time.Now().Add(15 * time.Minute)
	for {
		c.do("GET", fmt.Sprintf("/api/v1/hunts/%d", created.ID), nil, &got)
		if got.Hunt.State != "queued" && got.Hunt.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hunt did not finish")
		}
		time.Sleep(2 * time.Second)
	}
	if got.Hunt.State != "done" {
		t.Fatalf("hunt ended %s: %s", got.Hunt.State, got.Hunt.Error)
	}
	byPath, byYara := 0, 0
	for _, r := range got.Results {
		switch {
		case strings.HasPrefix(r.Indicator, "path:") && strings.HasSuffix(r.Path, "eicar.com"):
			byPath++
		case r.Indicator == "yara:Note" && strings.HasSuffix(r.Path, "HOW_TO_DECRYPT.txt"):
			byYara++
		default:
			t.Errorf("unexpected hunt result: %+v", r)
		}
	}
	if byPath != len(wls) || byYara != len(wls) {
		t.Errorf("hunt matched %d paths and %d contents, want %d each: %+v", byPath, byYara, len(wls), got.Results)
	}
}

// checkAgain reads every scanned backup once more on request and expects each
// file to be what the scan saw.
func (c *client) checkAgain() {
	c.t.Helper()
	var queued struct{ Queued int }
	if code := c.do("POST", "/api/v1/checks", map[string]bool{"yara": true, "all": true}, &queued); code != 202 || queued.Queued == 0 {
		c.t.Fatalf("check again: %d, %+v", code, queued)
	}
	var scans struct {
		Checks []struct {
			Name   string `json:"workload_name"`
			State  string `json:"state"`
			Error  string `json:"error"`
			Result struct {
				Files, Done, Known, Missed, Unreadable, Changed, Found int
				Bad                                                    []string
			} `json:"result"`
		} `json:"checks"`
		Open int `json:"checks_open"`
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		c.do("GET", "/api/v1/scans", nil, &scans)
		if scans.Open == 0 {
			break
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("%d checks did not end", scans.Open)
		}
		time.Sleep(time.Second)
	}
	for _, k := range scans.Checks {
		if r := k.Result; k.State != "done" || r.Done == 0 || r.Missed+r.Unreadable+r.Changed+r.Found > 0 {
			c.t.Errorf("check of %s: %s %s %+v", k.Name, k.State, k.Error, r)
		}
	}
}

// checkOddName makes sure that a source lists and reads the file whose name
// is not valid UTF-8. A source that dropped it would call snapshots clean
// without having seen every file.
func (c *client) checkOddName(w workload) string {
	c.t.Helper()
	var files []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		First  int64  `json:"first_seq"`
	}
	c.do("GET", fmt.Sprintf("/api/v1/search?q=name.txt&workload=%d", w.ID), nil, &files)
	for _, f := range files {
		if strings.Contains(f.Path, "docs/odd") && f.First == 1 && f.SHA256 != "" {
			return f.Path
		}
	}
	c.t.Errorf("%s: the file with an undecodable name was not read: %+v", w.Name, files)
	return ""
}

// holds tells whether the first backup has a file with this path.
func (c *client) holds(w workload, path string) bool {
	c.t.Helper()
	var files []struct {
		Path  string `json:"path"`
		First int64  `json:"first_seq"`
	}
	c.do("GET", fmt.Sprintf("/api/v1/search?q=%s&workload=%d", url.QueryEscape(path), w.ID), nil, &files)
	for _, f := range files {
		if f.Path == path && f.First == 1 {
			return true
		}
	}
	return false
}

// checkDownload gets single files back. The archive carries a note when one
// of them is missing or differs from what the scan read.
func (c *client) checkDownload(w workload, snap int64, odd string) {
	c.t.Helper()
	dir := odd[:strings.LastIndex(odd, "/")+1]
	paths := []string{dir + "report-001.txt", dir + "report-050.txt"}
	if w.SourceName == "borg" && !c.holds(w, paths[1]) {
		// Borg keeps the content under the name it read first, which is up to
		// the file system.
		paths[1] = dir + "linked.txt"
	}
	if w.SourceName == "borg" || w.SourceName == "kopia" {
		paths = append(paths, odd) // the others cannot fetch it by its name
	}
	for _, p := range paths {
		resp, err := c.http.Get(fmt.Sprintf("%s/api/v1/snapshots/%d/download?path=%s", c.url, snap, url.QueryEscape(p)))
		if err != nil {
			c.t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			c.t.Errorf("%s: download of %q: %d %v", w.SourceName, p, resp.StatusCode, err)
			continue
		}
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(zr.File) != 1 || strings.Contains(zr.File[0].Name, "INCOMPLETE") || zr.File[0].UncompressedSize64 == 0 {
			c.t.Errorf("%s: download of %q: %v %d bytes", w.SourceName, p, err, len(raw))
		}
	}
}
