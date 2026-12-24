//go:build e2e

package e2e

import (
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
	wls := c.waitScans(15 * time.Minute)
	if len(wls) != 4 {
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
		case strings.Contains(w.Name, "sealed"):
			want = []string{"skipped/unknown"}
		case strings.Contains(w.Name, "100"):
			// No file view into a disk image: only the encryption event shows.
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
			t.Errorf("%s:\n got %v\nwant %v", w.Name, got, want)
			for _, sn := range snaps {
				t.Logf("%s %s reasons=%v files=%d enc=%d", w.Name, sn.Native, sn.Stats.Reasons, sn.Stats.Files, sn.Stats.Encrypted)
			}
		}
		if len(snaps) > 0 {
			var hint struct{ Command string }
			c.do("GET", fmt.Sprintf("/api/v1/snapshots/%d/restore-hint", snaps[0].ID), nil, &hint)
			t.Logf("%s restore: %s", w.Name, hint.Command)
		}
	}
}
