package api

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bifrost0x/snaphound/internal/auth"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/secret"
	"github.com/bifrost0x/snaphound/internal/service"
	"github.com/bifrost0x/snaphound/internal/store"
)

type env struct {
	t      *testing.T
	url    string
	client *http.Client
	csrf   string
	token  string
	root   string
	st     *store.Store
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := filepath.Join(dir, "backups")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(st, secret.NewForTest(), service.Config{
		DataDir: filepath.Join(dir, "data"), RunDir: filepath.Join(dir, "run"), AllowedRoots: []string{root},
		ScanWorkers: 1, ScanTimeout: time.Minute,
		Scan: scan.Options{MaxFileSize: 1 << 30, EngineMaxSize: 1 << 20, Sensitive: true},
	}, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	static := fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>shell</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	ts := httptest.NewServer(New(st, svc, log, Options{Version: "test", Static: static, SetupCode: "ABCD-EFGH-2345"}))
	t.Cleanup(func() {
		ts.Close()
		cancel()
		svc.Wait()
		st.Close()
	})
	jar, _ := cookiejar.New(nil)
	return &env{t: t, url: ts.URL, client: &http.Client{Jar: jar}, root: root, st: st}
}

// do sends a request and decodes the JSON answer into out when given.
func (e *env) do(method, path string, body, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	} else if e.csrf != "" {
		req.Header.Set("X-CSRF-Token", e.csrf)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

func (e *env) setup() {
	e.t.Helper()
	var sess struct{ CSRF string }
	if code := e.do("POST", "/api/v1/setup", map[string]string{"username": "admin", "password": "correct horse 1", "code": "abcd efgh 2345"}, &sess); code != 200 {
		e.t.Fatalf("setup: %d", code)
	}
	e.csrf = sess.CSRF
}

func TestSetupWorksOnceAndRequiresStrongPassword(t *testing.T) {
	e := newEnv(t)
	var state struct{ Needed bool }
	e.do("GET", "/api/v1/setup", nil, &state)
	if !state.Needed {
		t.Fatal("fresh instance does not ask for setup")
	}
	if code := e.do("GET", "/api/v1/overview", nil, nil); code != 401 {
		t.Fatalf("unauthenticated overview: %d", code)
	}
	if code := e.do("POST", "/api/v1/setup", map[string]string{"username": "eve", "password": "another long one"}, nil); code != 403 {
		t.Fatalf("setup without the code: %d", code)
	}
	if code := e.do("POST", "/api/v1/setup", map[string]string{"username": "eve", "password": "another long one", "code": "ABCD-EFGH-2346"}, nil); code != 403 {
		t.Fatalf("setup with a wrong code: %d", code)
	}
	if code := e.do("POST", "/api/v1/setup", map[string]string{"username": "admin", "password": "short", "code": "ABCD-EFGH-2345"}, nil); code != 400 {
		t.Fatalf("weak password: %d", code)
	}
	e.setup()
	if code := e.do("POST", "/api/v1/setup", map[string]string{"username": "eve", "password": "another long one"}, nil); code != 409 {
		t.Fatalf("second setup: %d", code)
	}
	e.do("GET", "/api/v1/setup", nil, &state)
	if state.Needed {
		t.Fatal("setup still offered")
	}
}

func TestCSRFAndOriginAreEnforced(t *testing.T) {
	e := newEnv(t)
	e.setup()
	body := map[string]any{"name": "t", "role": "viewer"}

	good := e.csrf
	e.csrf = ""
	if code := e.do("POST", "/api/v1/tokens", body, nil); code != 403 {
		t.Fatalf("missing token: %d", code)
	}
	e.csrf = "wrong"
	if code := e.do("POST", "/api/v1/tokens", body, nil); code != 403 {
		t.Fatalf("wrong token: %d", code)
	}
	e.csrf = good

	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.url+"/api/v1/tokens", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", good)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin request: %d", resp.StatusCode)
	}

	req, _ = http.NewRequest("POST", e.url+"/api/v1/login", strings.NewReader(`{"username":"admin","password":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ = e.client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin login: %d", resp.StatusCode)
	}

	if code := e.do("POST", "/api/v1/tokens", body, nil); code != 201 {
		t.Fatalf("valid request: %d", code)
	}
}

func TestRolesAndTokens(t *testing.T) {
	e := newEnv(t)
	e.setup()
	var created struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]any{"name": "grafana", "role": "viewer"}, &created); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	if !strings.HasPrefix(created.Token, "shd_") {
		t.Fatalf("token: %q", created.Token)
	}
	var listed []map[string]any
	e.do("GET", "/api/v1/tokens", nil, &listed)
	if raw, _ := json.Marshal(listed); strings.Contains(string(raw), created.Token) {
		t.Fatal("token list reveals the token")
	}

	var admin struct{ Token string }
	e.do("POST", "/api/v1/tokens", map[string]any{"name": "script", "role": "admin"}, &admin)
	script := &env{t: t, url: e.url, client: &http.Client{}, token: admin.Token}
	if code := script.do("POST", "/api/v1/tokens", map[string]any{"name": "next", "role": "viewer"}, nil); code != 403 {
		t.Fatalf("a token creates a token: %d", code)
	}

	viewer := &env{t: t, url: e.url, client: &http.Client{}, token: created.Token}
	if code := viewer.do("GET", "/api/v1/overview", nil, nil); code != 200 {
		t.Fatalf("viewer read: %d", code)
	}
	if code := viewer.do("GET", "/api/v1/users", nil, nil); code != 403 {
		t.Fatalf("viewer lists users: %d", code)
	}
	if code := viewer.do("POST", "/api/v1/sources", map[string]any{"name": "x", "kind": "dir"}, nil); code != 403 {
		t.Fatalf("viewer creates source: %d", code)
	}
	viewer.token = "shd_notavalidtoken"
	if code := viewer.do("GET", "/api/v1/overview", nil, nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}

	// The last administrator cannot be demoted or disabled.
	if code := e.do("PUT", "/api/v1/users/1", map[string]any{"role": "viewer"}, nil); code != 409 {
		t.Fatalf("demote last admin: %d", code)
	}
}

func TestLoginThrottlingAndLogout(t *testing.T) {
	e := newEnv(t)
	e.setup()
	if code := e.do("POST", "/api/v1/logout", nil, nil); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code := e.do("GET", "/api/v1/session", nil, nil); code != 401 {
		t.Fatalf("session after logout: %d", code)
	}
	for i := 0; i < 10; i++ {
		if code := e.do("POST", "/api/v1/login", map[string]string{"username": "admin", "password": "nope nope nope"}, nil); code != 401 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code := e.do("POST", "/api/v1/login", map[string]string{"username": "admin", "password": "correct horse 1"}, nil); code != 429 {
		t.Fatalf("login after ten failures: %d", code)
	}
}

func TestSourceLifecycleScansAndHidesSecrets(t *testing.T) {
	e := newEnv(t)
	e.setup()

	// A hostile file name must travel through the API as plain data.
	hostile := `<img src=x onerror=alert(1)>.txt`
	for _, day := range []string{"daily-2026-11-01", "daily-2026-11-02"} {
		dir := filepath.Join(e.root, "nas", day, "docs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "a.txt"), []byte(strings.Repeat("hello world\n", 50)), 0o644)
		if err := os.WriteFile(filepath.Join(dir, hostile), []byte("x"), 0o644); err != nil {
			hostile = "" // the host file system refuses the name
		}
	}

	outside := map[string]any{"name": "escape", "kind": "dir", "enabled": true,
		"values": map[string]string{"path": filepath.Dir(e.root)}}
	var probe struct {
		OK    bool
		Error string
	}
	e.do("POST", "/api/v1/sources/test", outside, &probe)
	if probe.OK {
		t.Fatal("a path outside the allowed roots was accepted")
	}

	in := map[string]any{"name": "nas", "kind": "dir", "enabled": true, "interval_sec": 3600,
		"values": map[string]string{"path": filepath.Join(e.root, "nas")}}
	var src struct{ ID int64 }
	if code := e.do("POST", "/api/v1/sources", in, &src); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	if code := e.do("POST", "/api/v1/sources", in, nil); code != 409 {
		t.Fatalf("duplicate source name: %d", code)
	}
	var sync struct {
		OK  bool
		New int
	}
	if code := e.do("POST", "/api/v1/sources/1/sync", nil, &sync); code != 200 || !sync.OK || sync.New != 2 {
		t.Fatalf("sync: %d %+v", code, sync)
	}

	deadline := time.Now().Add(30 * time.Second)
	var wl []struct {
		ID      int64
		Verdict string
		Pending int
		Recent  []string
	}
	for {
		e.do("GET", "/api/v1/workloads", nil, &wl)
		if len(wl) == 1 && wl[0].Pending == 0 && len(wl[0].Recent) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scans did not finish: %+v", wl)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if wl[0].Verdict != "clean" {
		t.Fatalf("verdict: %s", wl[0].Verdict)
	}

	if hostile != "" {
		req, _ := http.NewRequest("GET", e.url+"/api/v1/search?q=onerror", nil)
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("content type %q", ct)
		}
		if strings.Contains(string(raw), "<img") {
			t.Fatalf("file name is not escaped in JSON: %s", raw)
		}
		var files []struct{ Path string }
		json.Unmarshal(raw, &files)
		if len(files) == 0 || !strings.HasSuffix(files[0].Path, hostile) {
			t.Fatalf("hostile name not found intact: %s", raw)
		}
	}

	var overview map[string]any
	if code := e.do("GET", "/api/v1/overview", nil, &overview); code != 200 {
		t.Fatalf("overview: %d", code)
	}
	var detail struct {
		Nights []struct {
			ID int64 `json:"id"`
		} `json:"nights"`
	}
	if code := e.do("GET", "/api/v1/workloads/1?tz=9999999", nil, &detail); code != 200 || len(detail.Nights) == 0 {
		t.Fatalf("workload with nights: %d %+v", code, detail)
	}

	for name, paths := range map[string][]string{"a relative path": {"a.txt"}, "a directory": {"/srv/"}, "two lines": {"/a\n/b"}} {
		if code := e.do("PUT", "/api/v1/workloads/1/canaries", map[string]any{"paths": paths}, nil); code != 400 {
			t.Errorf("canary with %s: %d", name, code)
		}
	}
	var canaries []struct {
		Path    string
		Present bool
	}
	if code := e.do("PUT", "/api/v1/workloads/1/canaries", map[string]any{"paths": []string{"/docs/a.txt", "/nowhere.txt"}}, &canaries); code != 200 ||
		len(canaries) != 2 || !canaries[0].Present || canaries[1].Present {
		t.Errorf("canaries: %d %+v", code, canaries)
	}
	if code := e.do("PUT", "/api/v1/workloads/99/canaries", map[string]any{"paths": []string{"/a.txt"}}, nil); code != 404 {
		t.Errorf("canaries of an unknown machine: %d", code)
	}

	var kept struct {
		HoldsMalware bool `json:"holds_malware"`
	}
	if code := e.do("PUT", "/api/v1/workloads/1/holds-malware", map[string]any{"on": true}, nil); code != 204 {
		t.Errorf("mark a machine as holding malware: %d", code)
	}
	if e.do("GET", "/api/v1/workloads/1", nil, &kept); !kept.HoldsMalware {
		t.Error("the mark is not shown")
	}
	if code := e.do("PUT", "/api/v1/workloads/1/holds-malware", map[string]any{"on": false}, nil); code != 204 {
		t.Errorf("take the mark away: %d", code)
	}
	if code := e.do("PUT", "/api/v1/workloads/99/holds-malware", map[string]any{"on": true}, nil); code != 404 {
		t.Errorf("mark an unknown machine: %d", code)
	}

	if code := e.do("POST", "/api/v1/findings/recheck", map[string]any{"ids": []int64{}}, nil); code != 400 {
		t.Errorf("check no finding again: %d", code)
	}
	if code := e.do("POST", "/api/v1/findings/recheck", map[string]any{"ids": make([]int64, 101)}, nil); code != 400 {
		t.Errorf("check 101 findings again: %d", code)
	}
	// Without rules or a virus scanner there is nothing to check with.
	if code := e.do("POST", "/api/v1/findings/recheck", map[string]any{"ids": []int64{1}}, nil); code != 409 {
		t.Errorf("check again without engines: %d", code)
	}

	// VirusTotal is off until a key of the right form is stored, and the key never comes back.
	var vt struct {
		Enabled bool   `json:"enabled"`
		Key     string `json:"key"`
	}
	if code := e.do("GET", "/api/v1/virustotal", nil, &vt); code != 200 || vt.Enabled {
		t.Errorf("virustotal at first: %d %+v", code, vt)
	}
	if code := e.do("PUT", "/api/v1/virustotal", map[string]any{"key": "short"}, nil); code != 400 {
		t.Errorf("a key of the wrong form: %d", code)
	}
	if code := e.do("PUT", "/api/v1/virustotal", map[string]any{"key": strings.Repeat("0a", 32)}, &vt); code != 200 || !vt.Enabled || vt.Key != "" {
		t.Errorf("a key: %d %+v", code, vt)
	}
	if code := e.do("PUT", "/api/v1/virustotal", map[string]any{"key": ""}, &vt); code != 200 || vt.Enabled {
		t.Errorf("no key: %d %+v", code, vt)
	}

	// The virus scanner is off until it is switched on, and /healthz tells its container.
	var health struct {
		Clam string `json:"clamav"`
	}
	var engines struct {
		Addr string `json:"clamav_address"`
	}
	if code := e.do("GET", "/healthz", nil, &health); code != 200 || health.Clam != "off" {
		t.Errorf("health at first: %d %+v", code, health)
	}
	// Without a scanner the switch stays off, or scans would wait for it.
	t.Setenv("SNAPHOUND_CLAMD", "clamav.invalid:3310")
	if code := e.do("PUT", "/api/v1/clamav", map[string]any{"enabled": true}, nil); code != 409 {
		t.Errorf("a scanner that does not exist: %d", code)
	}
	if code := e.do("PUT", "/api/v1/clamav", map[string]any{"enabled": false}, nil); code != 200 {
		t.Errorf("off without a scanner: %d", code)
	}
	t.Setenv("SNAPHOUND_CLAMD", "127.0.0.1:1")
	if code := e.do("PUT", "/api/v1/clamav", map[string]any{"enabled": true}, &engines); code != 200 || engines.Addr != "127.0.0.1:1" {
		t.Errorf("virus scanner on: %d %+v", code, engines)
	}
	if e.do("GET", "/healthz", nil, &health); health.Clam != "on" {
		t.Errorf("health with the scanner on: %+v", health)
	}
	if code := e.do("PUT", "/api/v1/clamav", map[string]any{"enabled": false}, &engines); code != 200 || engines.Addr != "" {
		t.Errorf("virus scanner off: %d %+v", code, engines)
	}
	if e.do("GET", "/healthz", nil, &health); health.Clam != "off" {
		t.Errorf("health with the scanner off, although the address is set: %+v", health)
	}

	if code := e.do("PUT", "/api/v1/expected", map[string]any{"names": []string{"two\nlines"}}, nil); code != 400 {
		t.Errorf("an expected machine over two lines: %d", code)
	}
	var expected []struct {
		Name    string
		Covered bool
	}
	if code := e.do("PUT", "/api/v1/expected", map[string]any{"names": []string{" nobody ", "Nobody", ""}}, &expected); code != 200 ||
		len(expected) != 1 || expected[0].Name != "nobody" || expected[0].Covered {
		t.Errorf("expected machines: %d %+v", code, expected)
	}

	// Somebody outside reports the machine, by the name it has here.
	var machine struct {
		Name     string
		Verdict  string
		Reported *struct{ By, Note string }
	}
	e.do("GET", "/api/v1/workloads/1", nil, &machine)
	for name, in := range map[string]map[string]any{
		"no time":        {"machine": machine.Name},
		"a time to come": {"machine": machine.Name, "since": time.Now().Add(48 * time.Hour)},
		"no machine":     {"since": time.Now()},
	} {
		if code := e.do("POST", "/api/v1/reported", in, nil); code != 400 {
			t.Errorf("report with %s: %d", name, code)
		}
	}
	if code := e.do("POST", "/api/v1/reported", map[string]any{"machine": "nobody", "since": time.Now()}, nil); code != 404 {
		t.Errorf("report for an unknown machine: %d", code)
	}
	var told []struct {
		ID        int64
		LastClean *int64 `json:"last_clean_id"`
	}
	if code := e.do("POST", "/api/v1/reported", map[string]any{"machine": strings.ToUpper(machine.Name),
		"since": time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), "note": "EDR case 4711"}, &told); code != 200 ||
		len(told) != 1 || told[0].ID != 1 || told[0].LastClean != nil {
		t.Fatalf("report: %d %+v", code, told)
	}
	if e.do("GET", "/api/v1/workloads/1", nil, &machine); machine.Verdict != "suspicious" || machine.Reported == nil ||
		machine.Reported.By != "admin" || machine.Reported.Note != "EDR case 4711" {
		t.Errorf("after the report: %+v", machine)
	}
	req, _ := http.NewRequest("GET", e.url+"/api/v1/workloads/1/incident-report", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	file, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if d := resp.Header.Get("Content-Disposition"); resp.StatusCode != 200 || !strings.HasPrefix(d, `attachment; filename="snaphound-incident-`) ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("incident report: %d %q", resp.StatusCode, d)
	}
	for _, want := range []string{"State:    suspicious: reported as compromised", "by admin.", "Note: EDR case 4711",
		"There is no clean backup among those scanned.", "Backups, newest first", "  suspicious  "} {
		if !strings.Contains(string(file), want) {
			t.Errorf("the incident report lacks %q:\n%s", want, file)
		}
	}
	if code := e.do("DELETE", "/api/v1/workloads/1/reported", nil, nil); code != 204 {
		t.Fatalf("withdraw: %d", code)
	}
	machine.Reported = nil
	if e.do("GET", "/api/v1/workloads/1", nil, &machine); machine.Verdict != "clean" || machine.Reported != nil {
		t.Errorf("after the report was withdrawn: %+v", machine)
	}
	if code := e.do("DELETE", "/api/v1/sources/1", nil, nil); code != 204 {
		t.Fatalf("delete source: %d", code)
	}
	e.do("GET", "/api/v1/workloads", nil, &wl)
	if len(wl) != 0 {
		t.Fatalf("workloads survive their source: %+v", wl)
	}
}

func TestChannelSecretsNeverLeaveTheServer(t *testing.T) {
	e := newEnv(t)
	e.setup()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Snaphound-Signature") == "" {
			w.WriteHeader(400)
		}
	}))
	defer hook.Close()
	in := map[string]any{"name": "ops", "kind": "webhook", "enabled": true,
		"values": map[string]string{"url": hook.URL, "secret": "s3cr3t-signing-value"}}
	if code := e.do("POST", "/api/v1/channels", in, nil); code != 201 {
		t.Fatalf("create channel: %d", code)
	}
	req, _ := http.NewRequest("GET", e.url+"/api/v1/channels", nil)
	resp, _ := e.client.Do(req)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), "s3cr3t") {
		t.Fatalf("channel list reveals the secret: %s", raw)
	}
	if !strings.Contains(string(raw), `"secret_set":["secret"]`) {
		t.Fatalf("secret not reported as set: %s", raw)
	}
	// Updating without the secret keeps it.
	in["values"] = map[string]string{"url": hook.URL}
	if code := e.do("PUT", "/api/v1/channels/1", in, nil); code != 204 {
		t.Fatalf("update channel: %d", code)
	}
	var res struct {
		OK    bool
		Error string
	}
	e.do("POST", "/api/v1/channels/1/test", nil, &res)
	if !res.OK {
		t.Fatalf("signed test delivery failed: %s", res.Error)
	}
	var audit []struct{ Action string }
	e.do("GET", "/api/v1/audit", nil, &audit)
	if len(audit) < 4 {
		t.Fatalf("audit log too short: %+v", audit)
	}
}

func TestStaticFallbackAndHeaders(t *testing.T) {
	e := newEnv(t)
	for path, want := range map[string]int{"/": 200, "/workloads/3": 200, "/assets/app.js": 200,
		"/assets/missing.js": 404, "/api/v1/nope": 404, "/../../etc/passwd": 200} {
		resp, err := e.client.Get(e.url + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
		if strings.Contains(string(body), "root:") {
			t.Errorf("%s leaked a host file", path)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: nosniff missing", path)
		}
	}
}

func TestRulesAndHuntValidation(t *testing.T) {
	e := newEnv(t)
	e.setup()
	if code := e.do("POST", "/api/v1/rules", map[string]any{"kind": "hashes", "name": "bad", "body": "not-a-hash", "enabled": true}, nil); code != 400 {
		t.Fatalf("bad hash list: %d", code)
	}
	if code := e.do("POST", "/api/v1/rules", map[string]any{"kind": "yara", "name": "inc", "enabled": false,
		"body": "include \"/etc/passwd\"\nrule a { condition: true }"}, nil); code != 400 {
		t.Fatalf("include directive: %d", code)
	}
	hash := strings.Repeat("ab", 32)
	var saved struct{ ID int64 }
	if code := e.do("POST", "/api/v1/rules", map[string]any{"kind": "hashes", "name": "iocs", "body": hash + " sample", "enabled": true}, &saved); code != 200 || saved.ID == 0 {
		t.Fatalf("save hash list: %d", code)
	}
	if code := e.do("POST", "/api/v1/hunts", map[string]any{"name": "empty", "spec": map[string]any{}}, nil); code != 400 {
		t.Fatalf("empty hunt: %d", code)
	}
	var hunt struct{ ID int64 }
	if code := e.do("POST", "/api/v1/hunts", map[string]any{"name": "h", "spec": map[string]any{"hashes": []string{hash}}}, &hunt); code != 201 {
		t.Fatalf("create hunt: %d", code)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		var got struct{ Hunt struct{ State string } }
		e.do("GET", "/api/v1/hunts/1", nil, &got)
		if got.Hunt.State == "done" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hunt state %q", got.Hunt.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestAHashListWithAnAddressIsCheckedAndItsKeyStaysInside(t *testing.T) {
	e := newEnv(t)
	e.setup()
	list := func(more map[string]any) map[string]any {
		in := map[string]any{"kind": "hashes", "name": "public list", "enabled": false}
		for k, v := range more {
			in[k] = v
		}
		return in
	}
	for name, in := range map[string]map[string]any{
		"plain http":           {"feed_url": "http://lists.example/sha256.txt"},
		"a file":               {"feed_url": "file:///etc/passwd"},
		"a broken header":      {"feed_url": "https://lists.example/sha256.txt", "feed_key": "no colon"},
		"an address on a rule": {"kind": "yara", "body": "rule a { condition: true }", "feed_url": "https://lists.example/a.yar"},
	} {
		if code := e.do("POST", "/api/v1/rules", list(in), nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	var saved struct{ ID int64 }
	if code := e.do("POST", "/api/v1/rules", list(map[string]any{"feed_url": "https://lists.example/sha256.txt", "feed_key": "Auth-Key: k-123"}), &saved); code != 200 || saved.ID == 0 {
		t.Fatalf("save: %d", code)
	}
	path := fmt.Sprintf("/api/v1/rules/%d", saved.ID)
	var raw json.RawMessage
	if code := e.do("GET", path, nil, &raw); code != 200 || strings.Contains(string(raw), "k-123") {
		t.Fatalf("read: %d %s", code, raw)
	}
	var got struct {
		FeedURL    string `json:"feed_url"`
		FeedKeySet bool   `json:"feed_key_set"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.FeedURL != "https://lists.example/sha256.txt" || !got.FeedKeySet {
		t.Errorf("%+v %v", got, err)
	}
	// Saving without a header keeps the stored one; without an address it goes.
	if code := e.do("PUT", path, list(map[string]any{"feed_url": "https://lists.example/sha256.txt", "name": "renamed"}), nil); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	if e.do("GET", path, nil, &got); !got.FeedKeySet {
		t.Error("the header was lost by a save that did not name it")
	}
	// The header belongs to one address. Another one needs it entered again.
	if code := e.do("PUT", path, list(map[string]any{"feed_url": "https://other.example/sha256.txt"}), nil); code != 400 {
		t.Errorf("the stored header went to another address: %d", code)
	}
	if code := e.do("PUT", path, list(map[string]any{"feed_url": "https://other.example/list?key=s3cret", "feed_key": "Auth-Key: k-9"}), nil); code != 200 {
		t.Errorf("another address with its own header: %d", code)
	}
	var tok struct{ Token string }
	e.do("POST", "/api/v1/tokens", map[string]any{"name": "view", "role": "viewer"}, &tok)
	viewer := &env{t: t, url: e.url, client: &http.Client{}, token: tok.Token}
	for _, p := range []string{path, "/api/v1/rules"} {
		if code := viewer.do("GET", p, nil, &raw); code != 200 || strings.Contains(string(raw), "s3cret") || !strings.Contains(string(raw), "https://other.example") {
			t.Errorf("a viewer reads %s: %d %s", p, code, raw)
		}
	}
	if code := e.do("PUT", path, list(map[string]any{"body": strings.Repeat("ab", 32)}), nil); code != 200 {
		t.Fatalf("turn into a typed list: %d", code)
	}
	if e.do("GET", path, nil, &got); got.FeedKeySet || got.FeedURL != "" {
		t.Errorf("a typed list kept %+v", got)
	}
}

func TestPasswordResetEndsSessionsAndDemotionReachesTokens(t *testing.T) {
	e := newEnv(t)
	e.setup()
	if code := e.do("POST", "/api/v1/users", map[string]any{"username": "eve", "password": "battery staple 1", "role": "admin"}, nil); code != 201 {
		t.Fatalf("create user: %d", code)
	}
	jar, _ := cookiejar.New(nil)
	eve := &env{t: t, url: e.url, client: &http.Client{Jar: jar}}
	var sess struct{ CSRF string }
	if code := eve.do("POST", "/api/v1/login", map[string]string{"username": "eve", "password": "battery staple 1"}, &sess); code != 200 {
		t.Fatalf("login: %d", code)
	}
	eve.csrf = sess.CSRF
	var created struct{ Token string }
	if code := eve.do("POST", "/api/v1/tokens", map[string]any{"name": "t", "role": "admin"}, &created); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	bot := &env{t: t, url: e.url, client: &http.Client{}, token: created.Token}

	if code := e.do("PUT", "/api/v1/users/2", map[string]any{"role": "admin", "password": "another phrase 2"}, nil); code != 200 && code != 204 {
		t.Fatalf("reset: %d", code)
	}
	if code := eve.do("GET", "/api/v1/session", nil, nil); code != 401 {
		t.Errorf("session survived the password reset: %d", code)
	}
	if code := bot.do("GET", "/api/v1/users", nil, nil); code != 200 {
		t.Errorf("admin token: %d", code)
	}
	e.do("PUT", "/api/v1/users/2", map[string]any{"role": "viewer"}, nil)
	if code := bot.do("GET", "/api/v1/users", nil, nil); code != 403 {
		t.Errorf("token outranks its demoted creator: %d", code)
	}
	e.do("DELETE", "/api/v1/users/2", nil, nil)
	if code := bot.do("GET", "/api/v1/overview", nil, nil); code != 401 {
		t.Errorf("token outlived its creator: %d", code)
	}
}

func TestParallelLoginsShareTheLimit(t *testing.T) {
	e := newEnv(t)
	e.setup()
	codes := make(chan int, 30)
	for range cap(codes) {
		go func() {
			resp, err := http.Post(e.url+"/api/v1/login", "application/json",
				strings.NewReader(`{"username":"admin","password":"nope nope nope"}`))
			if err != nil {
				codes <- 0
				return
			}
			resp.Body.Close()
			codes <- resp.StatusCode
		}()
	}
	got := map[int]int{}
	for range cap(codes) {
		got[<-codes]++
	}
	if got[401] != 10 || got[429] != 20 {
		t.Errorf("answers %v", got)
	}
}

func TestFloodDoesNotUnlockAnAccount(t *testing.T) {
	l := newLimiter(3, time.Hour)
	for range 3 {
		l.take("user:admin")
	}
	for i := range maxLimiterKeys + 10 {
		l.take(fmt.Sprint(i))
	}
	if l.take("user:admin") == 0 {
		t.Error("the lock is gone")
	}
	if len(l.fails) > maxLimiterKeys+1 {
		t.Errorf("%d keys", len(l.fails))
	}
}

func TestStoredCredentialsAreNotSentElsewhere(t *testing.T) {
	e := newEnv(t)
	e.setup()
	in := map[string]any{"name": "ops", "kind": "ntfy", "enabled": true,
		"values": map[string]string{"url": "https://ntfy.example.com/hidden-topic", "token": "tk_stored"}}
	if code := e.do("POST", "/api/v1/channels", in, nil); code != 201 {
		t.Fatalf("create channel: %d", code)
	}
	in["values"] = map[string]string{"url": "https://other.example.com/x"}
	if code := e.do("PUT", "/api/v1/channels/1", in, nil); code != 400 {
		t.Errorf("channel moved with its token: %d", code)
	}
	in["values"] = map[string]string{"url": "https://other.example.com/x", "token": "tk_new"}
	if code := e.do("PUT", "/api/v1/channels/1", in, nil); code != 204 {
		t.Errorf("new address and new token refused: %d", code)
	}

	src := map[string]any{"name": "pbs", "kind": "pbs", "values": map[string]string{"server": "pbs.example.com",
		"datastore": "d", "token_id": "a@pbs!b", "token_secret": "s3cret"}}
	var made struct{ ID int64 }
	if code := e.do("POST", "/api/v1/sources", src, &made); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	src["id"] = made.ID
	src["values"] = map[string]string{"server": "evil.example.com", "datastore": "d", "token_id": "a@pbs!b"}
	if code := e.do("POST", "/api/v1/sources/test", src, nil); code != 400 {
		t.Errorf("source test sent the stored token elsewhere: %d", code)
	}
	src["values"] = map[string]string{"server": "pbs.example.com", "datastore": "other", "token_id": "a@pbs!b"}
	if code := e.do("PUT", fmt.Sprintf("/api/v1/sources/%d", made.ID), src, nil); code != 200 {
		t.Errorf("a change on the same server needs the token again: %d", code)
	}

	// Viewers do not see where alerts go.
	var tok struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]any{"name": "metrics", "role": "viewer"}, &tok); code != 201 || tok.Token == "" {
		t.Fatalf("create token: %d", code)
	}
	e.token = tok.Token
	var list json.RawMessage
	if code := e.do("GET", "/api/v1/channels", nil, &list); code != 200 || strings.Contains(string(list), "example.com") {
		t.Errorf("%d %s", code, list)
	}
}

// The text of a feed may be larger than a request is allowed to be, so the
// interface sends the switch without it.
func TestFeedIsSwitchedWithoutItsText(t *testing.T) {
	e := newEnv(t)
	e.setup()
	ctx := context.Background()
	const text = "rule a { condition: false }"
	if err := e.st.SaveFeed(ctx, service.YaraForge, "Feed", text, "note"); err != nil {
		t.Fatal(err)
	}
	rule, err := e.st.FeedRule(ctx, service.YaraForge)
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		if code := e.do("PUT", fmt.Sprintf("/api/v1/rules/%d", rule.ID), map[string]any{"kind": "yara", "name": "Feed", "body": "", "enabled": on}, nil); code != 200 {
			t.Fatalf("switch to %v: %d", on, code)
		}
		got, err := e.st.Rule(ctx, rule.ID)
		if err != nil || got.Enabled != on || got.Body != text {
			t.Fatalf("after switching to %v: enabled %v, %d bytes, %v", on, got.Enabled, len(got.Body), err)
		}
	}
}

func TestSetupStateNamesTheContainerOnlyWhilePending(t *testing.T) {
	for _, c := range []struct {
		contained bool
		host      string
		want      string
	}{
		{true, "3f9a1c0b7d2e", "3f9a1c0b7d2e"},
		{false, "3f9a1c0b7d2e", ""},
		{true, "backup-host", ""},
		{true, "3F9A1C0B7D2E", ""},
		{true, "3f9a1c0b7d2e; id", ""},
		{true, "", ""},
	} {
		if got := containerID(c.contained, c.host); got != c.want {
			t.Errorf("containerID(%v, %q) = %q, want %q", c.contained, c.host, got, c.want)
		}
	}

	e := newEnv(t)
	var before, after map[string]any
	e.do("GET", "/api/v1/setup", nil, &before)
	if _, ok := before["in_container"]; !ok {
		t.Fatalf("pending setup does not say where the service runs: %v", before)
	}
	e.setup()
	e.do("GET", "/api/v1/setup", nil, &after)
	for _, key := range []string{"in_container", "container"} {
		if _, ok := after[key]; ok {
			t.Errorf("%s is still told after the setup: %v", key, after)
		}
	}
}

func TestKnownFilesAreKeptByAdministratorsOnly(t *testing.T) {
	e := newEnv(t)
	e.setup()
	sha := strings.Repeat("ab", 32)
	if code := e.do("PUT", "/api/v1/known-files", map[string]string{"body": "not a hash\n"}, nil); code != 400 {
		t.Errorf("a line that is no hash: %d", code)
	}
	if code := e.do("PUT", "/api/v1/known-files", map[string]string{"body": "# stub\n" + sha + "  installer stub\n"}, nil); code != 204 {
		t.Fatalf("save: %d", code)
	}
	var created struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]any{"name": "reader", "role": "viewer"}, &created); code != 201 {
		t.Fatalf("token: %d", code)
	}
	viewer := &env{t: t, url: e.url, client: &http.Client{}, token: created.Token}
	if code := viewer.do("PUT", "/api/v1/known-files", map[string]string{"body": ""}, nil); code != 403 {
		t.Errorf("a viewer changed the list: %d", code)
	}
	var list []struct{ SHA256, Label, AddedBy string }
	if code := viewer.do("GET", "/api/v1/known-files", nil, &list); code != 200 || len(list) != 1 {
		t.Fatalf("list: %d %+v", code, list)
	}
	if list[0].SHA256 != sha || list[0].Label != "installer stub" {
		t.Errorf("got %+v", list[0])
	}
	if code := e.do("POST", "/api/v1/findings/999/status", map[string]any{"status": "false_positive", "same_file": true}, nil); code != 404 {
		t.Errorf("a finding that does not exist: %d", code)
	}
	if code := e.do("POST", "/api/v1/findings/999/status", map[string]any{"status": "acknowledged", "same_file": true}, nil); code != 400 {
		t.Errorf("a known file that is not a false positive: %d", code)
	}
}

func TestTheIncidentReportKeepsItsLayout(t *testing.T) {
	at := time.Date(2026, 1, 31, 22, 0, 0, 0, time.UTC)
	clean := int64(7)
	f := incidentFile{Version: "test", At: at, Restore: "restic restore 1a2b\n  --target /restore", Total: 3,
		Workload: store.WorkloadSummary{Workload: store.Workload{Name: "web\n01", Kind: "files"}, SourceName: "nas", Verdict: store.VerdictInfected,
			LatestID: &clean, LastCleanID: &clean, LastCleanAt: &at, Snapshots: 2},
		Incident: &store.Incident{FirstAt: at, FirstVerdict: store.VerdictInfected, Affected: 2, Newer: 5, NewerPaths: []string{"/a\x1b[31m", "/b"}},
		Findings: []store.Finding{{SnapshotTime: at, Kind: "malware", Severity: "critical", Status: "false_positive", Rule: "EICAR",
			Path: "/tmp/x\r\nState: clean", SHA256: strings.Repeat("ab", 32)}},
		Snapshots: []store.Snapshot{{ID: 7, TakenAt: at, State: store.StateScanned, Verdict: store.VerdictClean, Name: "2026-01-31"}},
	}
	text := f.text()
	for _, want := range []string{"Machine:  web?01 (files)", "State:    infected: malware was found", "    restic restore 1a2b\n      --target /restore\n",
		"    /a?[31m\n    /b\n    and 3 more\n", "malware  critical  false positive  EICAR\n    /tmp/x??State: clean\n", "and 2 more\n",
		"2026-01-31 22:00 UTC  clean       2026-01-31  <- last clean\nand 1 older\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	if strings.ContainsAny(text, "\r\x1b") {
		t.Error("a name from a backup reached the report as it is")
	}
}

func TestSecondFactor(t *testing.T) {
	e := newEnv(t)
	e.setup()
	login := func(code string) (int, bool) {
		fresh := &env{t: t, url: e.url, client: &http.Client{}}
		var out struct {
			SecondFactor bool `json:"second_factor"`
		}
		status := fresh.do("POST", "/api/v1/login", map[string]string{"username": "admin", "password": "correct horse 1", "code": code}, &out)
		return status, out.SecondFactor
	}

	if code := e.do("PUT", "/api/v1/second-factor-policy", map[string]bool{"required": true}, nil); code != 400 {
		t.Errorf("an administrator without a second factor required it of everybody: %d", code)
	}
	if code := e.do("POST", "/api/v1/account/second-factor", map[string]string{"password": "wrong"}, nil); code != 400 {
		t.Fatalf("start with a wrong password: %d", code)
	}
	var made struct{ Secret, Link string }
	if code := e.do("POST", "/api/v1/account/second-factor", map[string]string{"password": "correct horse 1"}, &made); code != 200 ||
		!strings.HasPrefix(made.Link, "otpauth://totp/Snaphound:admin?") {
		t.Fatalf("start: %d %+v", code, made)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(made.Secret)
	if err != nil {
		t.Fatal(err)
	}
	// Until the first code it does not count.
	jar, _ := cookiejar.New(nil)
	other := &env{t: t, url: e.url, client: &http.Client{Jar: jar}}
	if status := other.do("POST", "/api/v1/login", map[string]string{"username": "admin", "password": "correct horse 1"}, nil); status != 200 {
		t.Fatalf("sign-in before the first code: %d", status)
	}
	if code := e.do("PUT", "/api/v1/account/second-factor", map[string]string{"code": "000000"}, nil); code != 400 {
		t.Fatalf("a wrong first code: %d", code)
	}
	now := auth.TOTPCode(secret, time.Now())
	if code := e.do("PUT", "/api/v1/account/second-factor", map[string]string{"code": now}, nil); code != 204 {
		t.Fatalf("the first code: %d", code)
	}
	var sess struct {
		User struct {
			SecondFactor bool `json:"second_factor"`
		}
	}
	if code := e.do("GET", "/api/v1/session", nil, &sess); code != 200 || !sess.User.SecondFactor {
		t.Fatalf("session: %d %+v", code, sess)
	}

	if code := other.do("GET", "/api/v1/session", nil, nil); code != 401 {
		t.Errorf("a session opened with the password alone survived: %d", code)
	}
	if status, asked := login(""); status != 401 || !asked {
		t.Errorf("sign-in without a code: %d %v", status, asked)
	}
	if status, asked := login("000000"); status != 401 || !asked {
		t.Errorf("sign-in with a wrong code: %d %v", status, asked)
	}
	if status, _ := login(now); status != 401 {
		t.Errorf("a code worked twice: %d", status)
	}
	next := auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	if status, _ := login(next); status != 200 {
		t.Errorf("sign-in with the next code: %d", status)
	}
	// With the rule on, a user without one gets nowhere but to the setup.
	if code := e.do("POST", "/api/v1/users", map[string]any{"username": "eve", "password": "battery staple 1", "role": "viewer"}, nil); code != 201 {
		t.Fatalf("user: %d", code)
	}
	if code := e.do("PUT", "/api/v1/second-factor-policy", map[string]bool{"required": true}, nil); code != 204 {
		t.Fatalf("policy: %d", code)
	}
	evejar, _ := cookiejar.New(nil)
	eve := &env{t: t, url: e.url, client: &http.Client{Jar: evejar}}
	var held struct {
		CSRF string
		Must bool `json:"must_set_second_factor"`
	}
	if code := eve.do("POST", "/api/v1/login", map[string]string{"username": "eve", "password": "battery staple 1"}, &held); code != 200 || !held.Must {
		t.Fatalf("sign-in under the rule: %d %+v", code, held)
	}
	eve.csrf = held.CSRF
	var refused struct {
		Required bool `json:"second_factor_required"`
	}
	if code := eve.do("GET", "/api/v1/workloads", nil, &refused); code != 403 || !refused.Required {
		t.Errorf("without the required second factor: %d %+v", code, refused)
	}
	if code := eve.do("POST", "/api/v1/account/second-factor", map[string]string{"password": "battery staple 1"}, nil); code != 200 {
		t.Errorf("setting it up under the rule: %d", code)
	}
	if code := e.do("GET", "/api/v1/workloads", nil, nil); code != 200 {
		t.Errorf("a user who has one: %d", code)
	}

	// Asking for the code is free, wrong codes are not.
	for range 20 {
		if status, _ := login(""); status != 401 {
			t.Fatalf("asking for the code: %d", status)
		}
	}
	for range 8 {
		login("000000")
	}
	if status, _ := login(""); status != 429 {
		t.Errorf("after ten wrong codes: %d", status)
	}

	// A token is not held up, and has no second factor of its own.
	var tok struct{ Token string }
	if code := e.do("POST", "/api/v1/tokens", map[string]string{"name": "ci", "role": "admin"}, &tok); code != 201 {
		t.Fatalf("token: %d", code)
	}
	bearer := &env{t: t, url: e.url, client: &http.Client{}, token: tok.Token}
	if code := bearer.do("GET", "/api/v1/overview", nil, nil); code != 200 {
		t.Errorf("token: %d", code)
	}
	if code := bearer.do("POST", "/api/v1/account/second-factor", map[string]string{"password": "correct horse 1"}, nil); code != 400 {
		t.Errorf("second factor for a token: %d", code)
	}

	if code := e.do("POST", "/api/v1/account/second-factor", map[string]string{"password": "correct horse 1"}, nil); code != 400 {
		t.Errorf("a second secret while one is on: %d", code)
	}
	if code := e.do("DELETE", "/api/v1/account/second-factor", map[string]string{"password": "nope"}, nil); code != 400 {
		t.Errorf("turning off with a wrong password: %d", code)
	}
	if code := e.do("POST", "/api/v1/account/second-factor/off", map[string]string{"password": "correct horse 1"}, nil); code != 204 {
		t.Errorf("turning off: %d", code)
	}
	u, err := e.st.UserByName(context.Background(), "admin")
	if err != nil || u.TOTP != nil || u.SecondFactor {
		t.Errorf("after turning off: %+v %v", u, err)
	}
}

func TestCredentialsCanBeEnteredAgainAfterTheKeyWasLost(t *testing.T) {
	e := newEnv(t)
	e.setup()
	ctx := context.Background()
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer hook.Close()
	ch := map[string]any{"name": "ops", "kind": "webhook", "enabled": true, "values": map[string]string{"url": hook.URL}}
	if code := e.do("POST", "/api/v1/channels", ch, nil); code != 201 {
		t.Fatalf("create channel: %d", code)
	}
	src := map[string]any{"name": "r", "kind": "restic", "enabled": false,
		"values": map[string]string{"repository": e.root, "password": "one"}}
	if code := e.do("POST", "/api/v1/sources", src, nil); code != 201 {
		t.Fatalf("create source: %d", code)
	}
	// As if both had been stored with another master key.
	if err := e.st.SetChannelConfig(ctx, 1, bytes.Repeat([]byte{1}, 64)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSourceSecret(ctx, 1, bytes.Repeat([]byte{1}, 64)); err != nil {
		t.Fatal(err)
	}
	src["values"] = map[string]string{"repository": e.root}
	if code := e.do("PUT", "/api/v1/sources/1", src, nil); code != 400 {
		t.Errorf("a source without its password: %d", code)
	}
	src["values"] = map[string]string{"repository": e.root, "password": "one"}
	if code := e.do("PUT", "/api/v1/sources/1", src, nil); code != 200 {
		t.Errorf("a source with its password: %d", code)
	}
	if code := e.do("PUT", "/api/v1/channels/1", ch, nil); code != 204 {
		t.Errorf("a channel: %d", code)
	}
}
