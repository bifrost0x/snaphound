package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoveryTellsWhatIsConnected(t *testing.T) {
	e := newEnv(t)
	e.setup()
	for _, dir := range []string{"nas/daily-2026-11-01", "nas/daily-2026-11-02", "pc/daily-2026-11-01", "pc/daily-2026-11-02"} {
		if err := os.MkdirAll(filepath.Join(e.root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A trailing separator names the same directory.
	in := map[string]any{"name": "nas", "kind": "dir", "enabled": false, "interval_sec": 3600,
		"values": map[string]string{"path": filepath.Join(e.root, "nas") + string(filepath.Separator)}}
	if code := e.do("POST", "/api/v1/sources", in, nil); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	var got struct {
		Found []struct {
			Name      string
			Kind      string
			Connected bool
		}
	}
	if code := e.do("GET", "/api/v1/sources/discover", nil, &got); code != 200 {
		t.Fatalf("discover: %d", code)
	}
	connected := map[string]bool{}
	for _, f := range got.Found {
		connected[f.Name] = f.Connected
	}
	if len(got.Found) != 2 || !connected["nas"] || connected["pc"] {
		t.Fatalf("found: %+v", got.Found)
	}
}

// Two servers may both have a datastore called main. The name alone must not
// hide the way to connect the second one.
func TestDiscoveryDoesNotTakeADatastoreForConnectedByName(t *testing.T) {
	e := newEnv(t)
	e.setup()
	for _, dir := range []string{"main/.chunks", "other/.chunks"} {
		if err := os.MkdirAll(filepath.Join(e.root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	in := map[string]any{"name": "pbs", "kind": "pbs", "enabled": false, "interval_sec": 3600,
		"values": map[string]string{"server": "pbs.example.com", "datastore": "main", "token_id": "u@pbs!t", "token_secret": "synthetic"}}
	if code := e.do("POST", "/api/v1/sources", in, nil); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	var got struct {
		Found []struct {
			Name      string
			Connected bool
			SameName  bool `json:"same_name"`
		}
	}
	if code := e.do("GET", "/api/v1/sources/discover", nil, &got); code != 200 {
		t.Fatalf("discover: %d", code)
	}
	if len(got.Found) != 2 {
		t.Fatalf("found: %+v", got.Found)
	}
	for _, f := range got.Found {
		if f.Connected || f.SameName != (f.Name == "main") {
			t.Errorf("%+v", f)
		}
	}
}

func TestConnectingIsForAdministrators(t *testing.T) {
	e := newEnv(t)
	e.setup()
	var created struct{ Token string }
	e.do("POST", "/api/v1/tokens", map[string]any{"name": "wall", "role": "viewer"}, &created)
	viewer := &env{t: t, url: e.url, client: &http.Client{}, token: created.Token}
	asked := false
	pbs := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer pbs.Close()
	server := map[string]string{"server": strings.TrimPrefix(pbs.URL, "https://")}
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/sources/discover", nil},
		{"POST", "/api/v1/sources/pbs/certificate", server},
		{"POST", "/api/v1/sources/pbs/datastores", server},
		{"POST", "/api/v1/sources/sftp/hostkey", map[string]string{"host": "127.0.0.1"}},
		{"POST", "/api/v1/sources/sftp/folders", map[string]string{"host": "127.0.0.1"}},
	} {
		if code := viewer.do(c.method, c.path, c.body, nil); code != 403 {
			t.Errorf("viewer %s: %d", c.path, code)
		}
	}
	if asked {
		t.Error("a viewer made the server connect")
	}
}

func TestDatastoresNeedTheConfirmedCertificate(t *testing.T) {
	e := newEnv(t)
	e.setup()
	const token = "11111111-2222-3333-4444-555555555555"
	var auth []string
	pbs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		w.Write([]byte(`{"data":[{"store":"main"}]}`))
	}))
	defer pbs.Close()
	in := map[string]string{"server": strings.TrimPrefix(pbs.URL, "https://"), "token_id": "a@pbs!read", "token_secret": token}

	var cert struct {
		Fingerprint string
		Trusted     bool
	}
	if code := e.do("POST", "/api/v1/sources/pbs/certificate", in, nil); code != 400 {
		t.Fatalf("a token was accepted with the certificate request: %d", code)
	}
	if code := e.do("POST", "/api/v1/sources/pbs/certificate", map[string]string{"server": in["server"]}, &cert); code != 200 || cert.Trusted {
		t.Fatalf("certificate: %d %+v", code, cert)
	}
	for _, fingerprint := range []string{"", strings.Repeat("00:", 31) + "00"} {
		in["fingerprint"] = fingerprint
		var failed json.RawMessage
		if code := e.do("POST", "/api/v1/sources/pbs/datastores", in, &failed); code != 400 || strings.Contains(string(failed), token) {
			t.Fatalf("fingerprint %q: %d %s", fingerprint, code, failed)
		}
	}
	if len(auth) != 0 {
		t.Fatalf("the token went to an unconfirmed server: %q", auth)
	}
	in["fingerprint"] = cert.Fingerprint
	var got struct{ Datastores []string }
	if code := e.do("POST", "/api/v1/sources/pbs/datastores", in, &got); code != 200 || len(got.Datastores) != 1 || got.Datastores[0] != "main" {
		t.Fatalf("datastores: %d %+v", code, got)
	}
}

func TestALoginIsNotKeptForAnotherMachine(t *testing.T) {
	e := newEnv(t)
	e.setup()
	const password = "synthetic-password"
	values := map[string]string{"storage": "sftp", "host": "nas.invalid", "username": "scan", "path": "/srv/backups", "password": password,
		"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"}
	var created map[string]any
	if code := e.do("POST", "/api/v1/sources", map[string]any{"name": "nas", "kind": "dir", "values": values}, &created); code != 201 {
		t.Fatalf("create: %d %v", code, created)
	}
	if raw, _ := json.Marshal(created); strings.Contains(string(raw), password) {
		t.Error("the password is handed out again")
	}
	url := fmt.Sprintf("/api/v1/sources/%v", created["id"])
	delete(values, "password")
	for _, change := range []struct {
		key, value string
		code       int
	}{{"path", "/srv/other", 200}, {"host", "elsewhere.invalid", 400}} {
		values[change.key] = change.value
		if code := e.do("PUT", url, map[string]any{"name": "nas", "values": values}, nil); code != change.code {
			t.Errorf("%s changed: %d, want %d", change.key, code, change.code)
		}
	}
}
