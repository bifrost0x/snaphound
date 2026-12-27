package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func tree(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		dir, body := p, ""
		if name, content, ok := strings.Cut(f, "="); ok {
			p, body = filepath.Join(root, filepath.FromSlash(name)), content
			dir = filepath.Dir(p)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if dir != p {
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDiscover(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	tree(t, root,
		"nas/restic/config=x", "nas/restic/data", "nas/restic/index", "nas/restic/keys", "nas/restic/snapshots",
		"borg/config=[repository]\nversion = 1", "borg/data",
		"kopia/kopia.repository.f=x",
		"store/.chunks", "store/vm",
		"daily/2026-12-01", "daily/2026-12-02",
		"rsnapshot/daily.0", "rsnapshot/daily.1",
		"home/.snapshots/1/snapshot", "home/.snapshots/1/info.xml=x", "home/.snapshots/2/snapshot", "home/.snapshots/2/info.xml=x",
		"tank/.zfs/snapshot/auto-2026-12-01_00-00", "tank/.zfs/snapshot/auto-2026-12-02_00-00",
		// None of these is a backup.
		"app/config=[section]", "app/data",
		"photos/2026-12-24", "photos/family", "photos/holiday", "photos/cats", "photos/2026-12-25",
		"single/2026-12-24", "years/2024", "years/2025",
		"a/b/c/d/deep/2026-12-01", "a/b/c/d/deep/2026-12-02",
	)
	tree(t, outside, "s/2026-12-01", "s/2026-12-02")
	linked := os.Symlink(outside, filepath.Join(root, "link")) == nil

	found, partial := Discover(context.Background(), []string{root, root, filepath.Join(root, "missing")})
	if partial {
		t.Error("no limit was reached")
	}
	got := map[string]Found{}
	for _, f := range found {
		if _, twice := got[f.Path]; twice {
			t.Errorf("%s listed twice", f.Path)
		}
		got[f.Path] = f
	}
	want := map[string]string{"nas/restic": "restic", "borg": "borg", "kopia": "kopia", "store": "pbs", "daily": "dir",
		"rsnapshot": "dir", "home/.snapshots": "dir", "tank/.zfs/snapshot": "dir"}
	for p, kind := range want {
		f, ok := got[filepath.Join(root, filepath.FromSlash(p))]
		if !ok || f.Kind != kind {
			t.Errorf("%s: got %+v, want %s", p, f, kind)
			continue
		}
		if kind == "dir" && f.Snapshots != 2 {
			t.Errorf("%s: %d snapshots", p, f.Snapshots)
		}
		if _, _, err := Validate(kind, f.Values); err != nil && kind == "dir" {
			t.Errorf("%s: %v", p, err)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d results, want %d (symbolic link: %v): %v", len(got), len(want), linked, got)
	}
	home := got[filepath.Join(root, "home", ".snapshots")]
	if home.Name != "home" || home.Values["subdir"] != "snapshot" {
		t.Errorf("snapper: %+v", home)
	}
	if tank := got[filepath.Join(root, "tank", ".zfs", "snapshot")]; tank.Name != "tank" {
		t.Errorf("zfs: %+v", tank)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, partial := Discover(ctx, []string{root}); !partial {
		t.Error("a cancelled search claims to be complete")
	}
}

func TestDiscoverTellsOfLongDirectories(t *testing.T) {
	root := t.TempDir()
	for i := range discoverEntries {
		if err := os.WriteFile(filepath.Join(root, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, partial := Discover(context.Background(), []string{root}); partial {
		t.Error("a directory that was read to its end counts as cut off")
	}
	if err := os.WriteFile(filepath.Join(root, "one more"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, partial := Discover(context.Background(), []string{root}); !partial {
		t.Error("entries were left out without a word")
	}
}

func TestPBSCertificateSendsNothing(t *testing.T) {
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/api2/json/admin/datastore" || r.Header.Get("Authorization") != "PBSAPIToken=a@pbs!b:secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"store":"tank"},{"store":"nas"},{"store":"../x"}]}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	ctx := context.Background()
	cert, err := PBSCertificate(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	if strings.ReplaceAll(cert.Fingerprint, ":", "") != hex.EncodeToString(sum[:]) || cert.Trusted {
		t.Errorf("certificate: %+v", cert)
	}
	if requests != 0 {
		t.Error("looking at the certificate sent a request")
	}
	if _, err := PBSCertificate(ctx, "http://x/y"); err == nil {
		t.Error("a URL was accepted as a server")
	}

	cfg := map[string]string{"server": addr, "token_id": "a@pbs!b"}
	sec := map[string]string{"token_secret": "secret"}
	if _, err := PBSDatastores(ctx, cfg, sec); err == nil || requests != 0 {
		t.Errorf("the token was sent to an unconfirmed server: %v", err)
	}
	cfg["fingerprint"] = strings.Repeat("00", 32)
	if _, err := PBSDatastores(ctx, cfg, sec); err == nil || requests != 0 {
		t.Errorf("the token was sent to another server: %v", err)
	}
	cfg["fingerprint"] = cert.Fingerprint
	stores, err := PBSDatastores(ctx, cfg, sec)
	if err != nil || strings.Join(stores, ",") != "nas,tank" {
		t.Errorf("datastores: %v, %v", stores, err)
	}
}

func TestPlacesAreKnown(t *testing.T) {
	for _, k := range Kinds() {
		places := map[string]bool{}
		for _, p := range k.Places {
			places[p.ID] = true
		}
		for _, f := range k.Fields {
			hit := len(f.Places) == 0
			for _, p := range f.Places {
				hit = hit || places[p]
			}
			if !hit {
				t.Errorf("%s: %s can never be entered", k.ID, f.Key)
			}
			if f.More && f.Required {
				t.Errorf("%s: %s is required but tucked away", k.ID, f.Key)
			}
		}
	}
}

func TestBrowseStaysBelowTheRootsAndSaysWhatAFolderHolds(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	tree(t, root,
		"nas/restic/config=x", "nas/restic/data", "nas/restic/index", "nas/restic/keys", "nas/restic/snapshots",
		"daily/2026-12-01", "daily/2026-12-02", "photos/cats", "note.txt=x")
	tree(t, outside, "s/2026-12-01", "s/2026-12-02")
	linked := os.Symlink(outside, filepath.Join(root, "link")) == nil

	top, err := Browse([]string{root}, "")
	if err != nil || top.Path != root || top.Parent != "" {
		t.Fatalf("the root: %+v %v", top, err)
	}
	kinds := map[string]string{}
	for _, f := range top.Folders {
		kinds[f.Name] = ""
		if f.Found != nil {
			kinds[f.Name] = f.Found.Kind
		}
	}
	if kinds["daily"] != "dir" || kinds["nas"] != "" || kinds["photos"] != "" || len(kinds) < 3 {
		t.Errorf("folders of the root: %v", kinds)
	}
	if _, isFile := kinds["note.txt"]; isFile {
		t.Error("a file is listed")
	}
	nas, err := Browse([]string{root}, filepath.Join(root, "nas"))
	if err != nil || nas.Parent != root || len(nas.Folders) != 1 || nas.Folders[0].Found == nil || nas.Folders[0].Found.Kind != "restic" {
		t.Errorf("one level down: %+v %v", nas, err)
	}
	for _, p := range []string{outside, filepath.Join(root, ".."), "relative", "/"} {
		if _, err := Browse([]string{root}, p); err == nil {
			t.Errorf("%s is listed although it is outside the root", p)
		}
	}
	if linked {
		if _, err := Browse([]string{root}, filepath.Join(root, "link")); err == nil {
			t.Error("a link out of the root is followed")
		}
	}
	two, err := Browse([]string{root, outside}, "")
	if err != nil || two.Path != "" || len(two.Folders) != 2 {
		t.Errorf("two roots: %+v %v", two, err)
	}
	if in, err := Browse([]string{root, outside}, outside); err != nil || in.Parent != "roots" {
		t.Errorf("below one of two roots: %+v %v", in, err)
	}
}
