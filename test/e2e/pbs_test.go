//go:build e2e

package e2e

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestProxmoxBackupServer runs against a real server that fill.sh has
// populated. It expects a fresh Snaphound instance.
func TestProxmoxBackupServer(t *testing.T) {
	base, server := os.Getenv("SNAPHOUND_E2E_URL"), os.Getenv("SNAPHOUND_E2E_PBS")
	if base == "" || server == "" {
		t.Skip("SNAPHOUND_E2E_PBS is not set")
	}
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, url: base, http: &http.Client{Jar: jar, Timeout: 10 * time.Minute}}
	c.waitReady()
	c.signIn()

	rule := "rule EICAR_Test_File { strings: $a = \"EICAR-STANDARD-ANTIVIRUS-\" condition: $a }"
	c.do("POST", "/api/v1/rules", map[string]any{"kind": "yara", "name": "eicar", "body": rule, "enabled": true}, nil)

	values := map[string]string{"server": server, "datastore": "main",
		"token_id": os.Getenv("SNAPHOUND_E2E_PBS_TOKEN_ID"), "token_secret": os.Getenv("SNAPHOUND_E2E_PBS_TOKEN"),
		"fingerprint": os.Getenv("SNAPHOUND_E2E_PBS_FINGERPRINT")}
	src := map[string]any{"name": "pbs", "kind": "pbs", "enabled": true, "backfill": 100, "values": values}

	var probe struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	for field, val := range map[string]string{
		"fingerprint":  strings.Repeat("00", 32), // somebody else's certificate
		"token_secret": "00000000-0000-0000-0000-000000000000",
	} {
		wrong := map[string]string{}
		for k, v := range values {
			wrong[k] = v
		}
		wrong[field] = val
		c.do("POST", "/api/v1/sources/test", map[string]any{"name": "x", "kind": "pbs", "values": wrong}, &probe)
		if probe.OK {
			t.Errorf("connection succeeded with a wrong %s", field)
		}
		t.Logf("wrong %s: %s", field, probe.Error)
	}
	delete(values, "fingerprint")
	c.do("POST", "/api/v1/sources/test", src, &probe)
	if probe.OK {
		t.Error("a self-signed certificate was accepted without a fingerprint")
	}
	values["fingerprint"] = os.Getenv("SNAPHOUND_E2E_PBS_FINGERPRINT")
	c.do("POST", "/api/v1/sources/test", src, &probe)
	if !probe.OK {
		t.Fatalf("connection test: %s", probe.Error)
	}
	var created struct{ ID int64 }
	if code := c.do("POST", "/api/v1/sources", src, &created); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	c.do("POST", fmt.Sprintf("/api/v1/sources/%d/sync", created.ID), nil, nil)

	// The same server again, this time with the encryption key.
	key, err := base64.StdEncoding.DecodeString(os.Getenv("SNAPHOUND_E2E_PBS_KEY"))
	if err != nil || len(key) == 0 {
		t.Fatalf("no encryption key: %v", err)
	}
	open := map[string]string{"vm_files": "Files and blocks", "key": string(key), "key_password": "wrong"}
	for k, v := range values {
		open[k] = v
	}
	src = map[string]any{"name": "pbs with key", "kind": "pbs", "enabled": true, "backfill": 100, "values": open}
	if c.do("POST", "/api/v1/sources/test", src, &probe); probe.OK {
		t.Error("a wrong password for the key was accepted")
	}
	open["key_password"] = "locked-key-pw"
	if code := c.do("POST", "/api/v1/sources", src, &created); code != 201 {
		t.Fatalf("create source with key: %d", code)
	}
	c.do("POST", fmt.Sprintf("/api/v1/sources/%d/sync", created.ID), nil, nil)

	// A failed scan is tried again after a minute, so this is long enough.
	wls := c.waitScans(3 * time.Minute)
	var sources []struct {
		Name      string `json:"name"`
		CanDelete string `json:"can_delete"`
	}
	c.do("GET", "/api/v1/sources", nil, &sources)
	for _, src := range sources {
		if strings.HasPrefix(src.Name, "pbs") && src.CanDelete != "no" {
			t.Errorf("%s: a token that can only read is said to delete backups: %q", src.Name, src.CanDelete)
		}
	}
	if len(wls) != 7+10 {
		t.Fatalf("workloads: %+v", wls)
	}
	for _, w := range wls {
		var snaps []snapshot
		c.do("GET", fmt.Sprintf("/api/v1/workloads/%d/snapshots?limit=100", w.ID), nil, &snaps)
		sort.Slice(snaps, func(i, j int) bool { return snaps[i].TakenAt.Before(snaps[j].TakenAt) })
		var got []string
		for _, sn := range snaps {
			got = append(got, sn.State+"/"+sn.Verdict)
			if sn.Error != "" {
				t.Logf("%s %s: %s", w.Name, sn.Native, sn.Error)
			}
		}
		var want []string
		switch {
		case w.SourceName == "pbs" && (strings.Contains(w.Name, "sealed") || strings.Contains(w.Name, "201")):
			want = []string{"skipped/unknown", "skipped/unknown"}
		case strings.Contains(w.Name, "sealed"), strings.Contains(w.Name, "201") && w.Kind == "files":
			// Both days hold files that were encrypted before the first backup.
			want = []string{"scanned/clean", "scanned/clean"}
			if snaps[0].Stats.Files < 190 {
				t.Errorf("%s: %d files", w.Name, snaps[0].Stats.Files)
			}
		case strings.Contains(w.Name, "201"):
			want = []string{"scanned/clean", "scanned/clean"}
		case strings.Contains(w.Name, "100") && w.Kind == "files":
			for range wantVerdicts { // no file system on this disk
				want = append(want, "skipped/unknown")
			}
		case strings.Contains(w.Name, "200") && w.Kind == "files":
			for _, v := range wantVerdicts {
				want = append(want, "scanned/"+v)
			}
		case strings.Contains(w.Name, "200"):
			for range wantVerdicts {
				want = append(want, "scanned/clean")
			}
		case strings.Contains(w.Name, "100"):
			// The blocks alone show the encryption event.
			for i := 0; i < 7; i++ {
				want = append(want, "scanned/clean")
			}
			want = append(want, "scanned/suspicious", "scanned/suspicious")
		default:
			for _, v := range wantVerdicts {
				want = append(want, "scanned/"+v)
			}
			c.checkOddName(w)
			// The second name of a hard-linked file is listed as a link.
			if snaps[0].Stats.Files != 191 {
				t.Errorf("%s: %d files in the first snapshot, want 191", w.Name, snaps[0].Stats.Files)
			}
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s / %s:\n got %v\nwant %v", w.SourceName, w.Name, got, want)
			for _, sn := range snaps {
				t.Logf("%s %s reasons=%v files=%d enc=%d", w.Name, sn.Native, sn.Stats.Reasons, sn.Stats.Files, sn.Stats.Encrypted)
			}
		}
		if len(snaps) > 0 {
			var hint struct{ Command string }
			c.do("GET", fmt.Sprintf("/api/v1/snapshots/%d/restore-hint", snaps[0].ID), nil, &hint)
			t.Logf("%s restore: %s", w.Name, hint.Command)
		}
		// Either half of a virtual machine stands for its files.
		if w.SourceName != "pbs" && strings.Contains(w.Name, "200") {
			if code := c.do("POST", fmt.Sprintf("/api/v1/workloads/%d/check", w.ID), map[string]bool{"yara": true}, nil); code != 202 {
				t.Errorf("check of the %s of %s: %d", w.Kind, w.Name, code)
			}
		}
	}
	c.checkAgain()
}
