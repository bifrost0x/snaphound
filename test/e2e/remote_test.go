//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestRemoteRepositories reads the fixture repositories over the network
// protocols homelabs use. It expects a fresh Snaphound instance.
func TestRemoteRepositories(t *testing.T) {
	base, host, dir := os.Getenv("SNAPHOUND_E2E_URL"), os.Getenv("SNAPHOUND_E2E_REMOTE"), os.Getenv("SNAPHOUND_E2E_REMOTE_DIR")
	if base == "" || host == "" {
		t.Skip("SNAPHOUND_E2E_REMOTE is not set")
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	key, known, ca := read("id"), read("known_hosts"), read("ca.pem")
	files, hostKey := read("id_files"), strings.TrimSpace(read("host_key"))
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, url: base, http: &http.Client{Jar: jar, Timeout: 10 * time.Minute}}
	c.waitReady()
	c.signIn()

	type m = map[string]string
	list := []struct {
		name, kind string
		values     m
		breakWith  m // a change that has to make the connection fail
	}{
		{"borg-ssh", "borg", m{"repository": "ssh://repo@" + host + "/fixtures/borg", "passphrase": pass, "ssh_key": key, "ssh_known_hosts": known},
			m{"ssh_known_hosts": strings.ReplaceAll(known, host, "other.host")}},
		{"restic-sftp", "restic", m{"repository": "sftp:repo@" + host + ":/fixtures/restic", "password": pass, "ssh_key": key, "ssh_known_hosts": known},
			m{"ssh_known_hosts": ""}},
		{"kopia-sftp", "kopia", m{"storage": "sftp", "host": host, "username": "repo", "path": "/fixtures/kopia", "password": pass, "ssh_key": key, "ssh_known_hosts": known},
			m{"ssh_known_hosts": strings.ReplaceAll(known, host, "other.host")}},
		{"dir-sftp", "dir", m{"storage": "sftp", "host": host, "username": "repo", "path": "/fixtures/dir", "ssh_key": files, "host_key": hostKey},
			m{"ssh_key": key[:len(key)/2]}},
		{"restic-rest", "restic", m{"repository": "rest:https://" + host + ":8000/restic/", "password": pass, "rest_username": "scan", "rest_password": "rest-password", "ca_cert": ca},
			m{"ca_cert": ""}},
		{"restic-s3", "restic", m{"repository": "s3:http://" + host + ":7070/restic", "password": pass, "aws_access_key_id": "e2eaccess", "aws_secret_access_key": "e2esecretkey"},
			m{"aws_secret_access_key": "wrong-secret"}},
		{"kopia-s3", "kopia", m{"storage": "s3", "bucket": "kopia", "endpoint": "http://" + host + ":7070", "region": "us-east-1", "access_key": "e2eaccess", "secret_key": "e2esecretkey", "password": pass},
			m{"secret_key": "wrong-secret"}},
	}
	for _, src := range list {
		var probe struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		broken := m{}
		for k, v := range src.values {
			broken[k] = v
		}
		for k, v := range src.breakWith {
			broken[k] = v
		}
		c.do("POST", "/api/v1/sources/test", map[string]any{"name": "x", "kind": src.kind, "values": broken}, &probe)
		if probe.OK {
			t.Errorf("%s: connected although %v was changed", src.name, keys(src.breakWith))
		}
		t.Logf("%s, broken: %s", src.name, strings.ReplaceAll(probe.Error, "\n", " | "))
		if probe.Error == "context deadline exceeded" {
			t.Errorf("%s: a failed connection is reported without its cause", src.name)
		}
		body := map[string]any{"name": src.name, "kind": src.kind, "values": src.values, "enabled": true, "backfill": 100}
		c.do("POST", "/api/v1/sources/test", body, &probe)
		if !probe.OK {
			t.Errorf("%s: %s", src.name, probe.Error)
			continue
		}
		var created struct{ ID int64 }
		c.do("POST", "/api/v1/sources", body, &created)
		c.do("POST", fmt.Sprintf("/api/v1/sources/%d/sync", created.ID), nil, nil)
	}
	wls := c.waitScans(20 * time.Minute)
	if len(wls) != len(list) {
		t.Errorf("%d workloads, want %d", len(wls), len(list))
	}
	for _, w := range wls {
		var snaps []snapshot
		c.do("GET", fmt.Sprintf("/api/v1/workloads/%d/snapshots?limit=100", w.ID), nil, &snaps)
		sort.Slice(snaps, func(i, j int) bool { return snaps[i].TakenAt.Before(snaps[j].TakenAt) })
		c.checkOddName(w)
		var got []string
		for _, sn := range snaps {
			got = append(got, sn.Verdict)
			if sn.Error != "" {
				t.Logf("%s: %s", w.SourceName, sn.Error)
			}
		}
		// No signature rule is loaded here, so the test file goes unnoticed.
		want := strings.ReplaceAll(strings.Join(wantVerdicts, " "), "infected", "clean")
		if strings.Join(got, " ") != want {
			t.Errorf("%s:\n got %v\nwant %v", w.SourceName, got, want)
		}
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
