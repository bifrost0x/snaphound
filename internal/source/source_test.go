package source

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func TestLocalPathStaysInsideTheAllowedRoots(t *testing.T) {
	base := t.TempDir()
	root, outside := filepath.Join(base, "backups"), filepath.Join(base, "backups-private")
	for _, d := range []string{filepath.Join(root, "repo"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := Env{AllowedRoots: []string{root}}
	for _, p := range []string{root, filepath.Join(root, "repo")} {
		if _, err := localPath(env, p); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
	bad := []string{"repo", outside, filepath.Join(root, "..", "backups-private"), filepath.Join(root, "missing")}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err == nil {
		bad = append(bad, link)
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, p := range bad {
		if _, err := localPath(env, p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestRemoteSettingsThatWouldWeakenAConnectionAreRefused(t *testing.T) {
	env := Env{WorkDir: t.TempDir(), RunDir: t.TempDir()}
	sec := map[string]string{"password": "x", "passphrase": "x", "ssh_key": "k", "token_secret": "s"}
	for name, c := range map[string]struct {
		kind string
		cfg  map[string]string
	}{
		"sftp without host key":    {"restic", map[string]string{"repository": "sftp:u@h:/r"}},
		"borg without host key":    {"borg", map[string]string{"repository": "ssh://u@h/r"}},
		"password in the location": {"restic", map[string]string{"repository": "rest:https://u:p@h/"}},
		"unknown backend":          {"restic", map[string]string{"repository": "rclone:x:y"}},
		"option as repository":     {"restic", map[string]string{"repository": "--password-command=id"}},
		"broken CA":                {"restic", map[string]string{"repository": "rest:https://h/", "ca_cert": "nonsense"}},
		"option as SFTP host":      {"restic", map[string]string{"repository": "sftp:u@-oProxyCommand=id:/r", "ssh_known_hosts": "h k"}},
		"option after a domain":    {"restic", map[string]string{"repository": "sftp:u@d@-oProxyCommand=id:/r", "ssh_known_hosts": "h k"}},
		"option in SFTP URL":       {"restic", map[string]string{"repository": "sftp://u@d@-oProxyCommand=id/r", "ssh_known_hosts": "h k"}},
		"option as SSH host":       {"borg", map[string]string{"repository": "ssh://-oProxyCommand=id/r", "ssh_known_hosts": "h k"}},
		"option as bucket":         {"kopia", map[string]string{"storage": "s3", "bucket": "a b", "access_key": "k"}},
		"short fingerprint":        {"pbs", map[string]string{"server": "h", "datastore": "d", "token_id": "a@pbs!b", "fingerprint": "AA:BB"}},
		"path as datastore":        {"pbs", map[string]string{"server": "h", "datastore": "../x", "token_id": "a@pbs!b"}},
		"URL as server":            {"pbs", map[string]string{"server": "h/evil?", "datastore": "d", "token_id": "a@pbs!b"}},
	} {
		if _, err := Open(c.kind, env, c.cfg, sec); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPreferStream(t *testing.T) {
	for _, c := range []struct {
		n    int
		size int64
		all  bool
		want bool
	}{
		{1, 10 << 20, false, false}, {100, 10 << 20, false, true}, {100, 1 << 40, false, false},
		{1, 1 << 40, true, true}, {10, 0, false, false}, {10_000, 0, false, true},
	} {
		if got := preferStream(c.n, Snapshot{Size: c.size}, c.all, 100*time.Millisecond); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestReadTarPassesOnlyWantedRegularFiles(t *testing.T) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(h tar.Header, body string) {
		h.Size, h.Mode = int64(len(body)), 0o644
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	add(tar.Header{Name: "./a.txt", Typeflag: tar.TypeReg}, "A")
	add(tar.Header{Name: "skip.txt", Typeflag: tar.TypeReg}, "no")
	add(tar.Header{Name: "../../b\n.txt", Typeflag: tar.TypeReg}, "B")
	add(tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, "")
	w.Close()
	got := map[string]string{}
	err := readTar(&buf, tarPath, wantSet([]Entry{{Path: "/a.txt"}, {Path: "/b\n.txt"}, {Path: "/link"}}), func(e Entry, r io.Reader) error {
		b, err := io.ReadAll(r)
		got[e.Path] = string(b)
		return err
	})
	if err != nil || len(got) != 2 || got["/a.txt"] != "A" || got["/b\n.txt"] != "B" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestReadTarPassesFilesWithHoles(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "sparse.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("end"), 1<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	raw, err := exec.Command("tar", "--format=gnu", "--sparse", "-C", dir, "-cf", "-", "sparse.db").Output()
	if err != nil {
		t.Skip("needs GNU tar:", err)
	}
	var size int
	err = readTar(bytes.NewReader(raw), tarPath, wantSet([]Entry{{Path: "/sparse.db"}}), func(_ Entry, r io.Reader) error {
		b, err := io.ReadAll(r)
		if !bytes.HasSuffix(b, []byte("end")) {
			t.Error("the content is not what was packed")
		}
		size = len(b)
		return err
	})
	if err != nil || size != 1<<20+3 {
		t.Errorf("read %d bytes, %v", size, err)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b.txt": "/a/b.txt", "": "''", "a b": "'a b'", "$(id)": "'$(id)'", "it's": `'it'\''s'`,
		"a\n'b\\": `$'a\012\'b\\'`, "\x1b[2J": `$'\033[2J'`, "ü": "'ü'", "x\u202ey\xff": `$'x\342\200\256y\377'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestTimeFromName(t *testing.T) {
	for name, want := range map[string]bool{
		"zfs-auto-snap_daily-2026-12-01-0300": true, "daily.2026-12-01T03:00:00": true, "20261201": true, "daily.0": false,
	} {
		if _, ok := timeFromName(name); ok != want {
			t.Errorf("%s: %v", name, ok)
		}
	}
}

func TestDirSourceReportsWhatItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a user that file permissions apply to")
	}
	root := t.TempDir()
	snap := filepath.Join(root, "daily-2026-11-01")
	locked := filepath.Join(snap, "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	for p, mode := range map[string]os.FileMode{"ok": 0o644, "secret": 0, "locked/x": 0o644} {
		if err := os.WriteFile(filepath.Join(snap, p), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(snap, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	s, err := Open("dir", Env{AllowedRoots: []string{root}}, map[string]string{"path": root, "name": "n"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	snaps, err := s.Snapshots(ctx)
	if err != nil || len(snaps) != 1 {
		t.Fatal(snaps, err)
	}
	var all []Entry
	if err := s.Manifest(ctx, snaps[0], func(e Entry) error { all = append(all, e); return nil }); err != nil {
		t.Fatal(err)
	}
	var read []string
	if err := s.Contents(ctx, snaps[0], all, true, func(e Entry, _ io.Reader) error { read = append(read, e.Path); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || strings.Join(read, " ") != "/ok" {
		t.Errorf("listed %v, read %v", all, read)
	}
}

func TestPBSPinsTheCertificateBeforeSendingTheToken(t *testing.T) {
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Authorization") != "PBSAPIToken=a@pbs!b:s3cret" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])
	open := func(fp string) Source {
		s, err := Open("pbs", Env{}, map[string]string{"server": strings.TrimPrefix(srv.URL, "https://"), "datastore": "d",
			"token_id": "a@pbs!b", "fingerprint": fp}, map[string]string{"token_secret": "s3cret"})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, fp := range []string{"", strings.Repeat("ab", 32)} {
		if _, err := open(fp).Snapshots(context.Background()); err == nil || requests != 0 {
			t.Errorf("fingerprint %q: err %v, %d requests reached the server", fp, err, requests)
		}
	}
	if _, err := open(good).Snapshots(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestTarNamesMatchTheListing(t *testing.T) {
	// As the JSON listings of restic and Borg show the byte 0xff.
	if got := tarPath("d/a\xff\xffb"); got != "/d/a\ufffd\ufffdb" {
		t.Errorf("%q", got)
	}
	if got := borgTarPath("d/a\xffü"); got != "/d/a?ü" {
		t.Errorf("%q", got)
	}
}

func TestADirectoryNamedLikeTheArchiveCannotReplaceAnotherFile(t *testing.T) {
	stream := func(names ...string) io.Reader {
		var buf bytes.Buffer
		zw, _ := zstd.NewWriter(&buf)
		w := tar.NewWriter(zw)
		for _, n := range names {
			_ = w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(n))})
			_, _ = io.WriteString(w, n)
		}
		w.Close()
		zw.Close()
		return &buf
	}
	want := map[string]Entry{"/opt/evil": {Path: "/root.pxar/opt/evil"}}
	for _, c := range [][]string{
		{"etc/passwd", "opt/evil", "root.pxar/opt/evil"},
		{"root.pxar/etc/passwd", "root.pxar/opt/evil", "root.pxar/root.pxar/opt/evil"},
	} {
		var got []string
		err := readArchiveTar(stream(c...), "root.pxar.didx", want, func(_ Entry, r io.Reader) error {
			b, _ := io.ReadAll(r)
			got = append(got, string(b))
			return nil
		})
		if err != nil || len(got) != 1 || got[0] != c[1] {
			t.Errorf("%v: read %v, %v", c, got, err)
		}
	}
}

func TestOrdinarySFTPLocationsAreAccepted(t *testing.T) {
	for _, repo := range []string{"sftp:user@nas:/srv/restic", "sftp:nas:backup@home/r", "sftp://user@nas:2222//srv/r", "sftp:u@corp.example@nas:/r"} {
		_, err := Open("restic", Env{WorkDir: t.TempDir(), RunDir: t.TempDir()},
			map[string]string{"repository": repo, "ssh_known_hosts": "nas ssh-ed25519 AAAA"}, map[string]string{"password": "x"})
		if err != nil {
			t.Errorf("%s: %v", repo, err)
		}
	}
}

func TestAnOutageIsNotAnUnreadableFile(t *testing.T) {
	ctx := context.Background()
	down := errors.New("down")
	f := fileFailures{probe: func(context.Context) error { return down }}
	if f.add(ctx) == nil {
		t.Error("outage at the first file was ignored")
	}
	ok := true
	f = fileFailures{probe: func(context.Context) error {
		if ok {
			return nil
		}
		return down
	}}
	for range 2 {
		if f.add(ctx) != nil {
			t.Error("a single unreadable file ended the scan")
		}
	}
	if f.done(ctx) != nil {
		t.Error("single unreadable files ended the scan")
	}
	if ok = false; f.done(ctx) == nil {
		t.Error("outage after the first failure was ignored")
	}
}

func TestFilesAreFetchedSeveralAtATime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	ctx := context.Background()
	const big = 1<<20 + 1
	var want []Entry
	for i := range 40 {
		want = append(want, Entry{Path: fmt.Sprint(i), Size: int64(len(fmt.Sprint(i)))})
	}
	want = append(want, Entry{Path: "big", Size: big}, Entry{Path: "broken", Size: 3}, Entry{Path: "short", Size: 9})
	cmd := func(e Entry) execx.Cmd {
		script := `printf %s "$1"`
		switch e.Path {
		case "big":
			script = fmt.Sprintf("head -c %d /dev/zero", big)
		case "broken":
			script = "printf abc; exit 1"
		}
		return execx.Cmd{Name: "sh", Args: []string{"-c", script, "sh", e.Path}}
	}
	lost := func(err *execx.Error) bool { return err.ExitCode == 1 }
	up := func(context.Context) error { return nil }
	var busy atomic.Bool
	got := map[string]string{}
	read := func(e Entry, r io.Reader) error {
		if !busy.CompareAndSwap(false, true) {
			t.Error("two files at the same time")
		}
		defer busy.Store(false)
		b, err := io.ReadAll(r)
		got[e.Path] = string(b)
		return err
	}
	if err := fetchEach(ctx, 4, want, cmd, lost, up, read); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["broken"]; ok || len(got) != len(want)-1 || len(got["big"]) != big || got["short"] != "short" || got["17"] != "17" {
		t.Errorf("got %d of %d files", len(got), len(want))
	}

	stop := errors.New("stop")
	if err := fetchEach(ctx, 4, want, cmd, lost, up, func(Entry, io.Reader) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("an error of the reader became %v", err)
	}
	if err := fetchEach(ctx, 4, want, cmd, lost, func(context.Context) error { return stop }, read); !errors.Is(err, stop) {
		t.Errorf("an outage became %v", err)
	}
	if err := fetchEach(ctx, 4, want, cmd, func(*execx.Error) bool { return false }, up, read); err == nil {
		t.Error("a failure of the repository was ignored")
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if err := fetchEach(ended, 4, want, cmd, lost, up, read); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled scan became %v", err)
	}
}

func TestPBSHostWithoutTheExpectedArchiveIsNotAnEmptySnapshot(t *testing.T) {
	file := "disk.img.fidx"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		files := []map[string]any{{"filename": file, "crypt-mode": "none", "size": 1}}
		var data any = []any{}
		switch path.Base(r.URL.Path) {
		case "snapshots":
			if r.URL.Query().Get("ns") == "" {
				data = []any{map[string]any{"backup-type": "host", "backup-id": "nas", "backup-time": 1793491200, "files": files}}
			}
		case "files":
			data = files
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	s, err := Open("pbs", Env{}, map[string]string{"server": strings.TrimPrefix(srv.URL, "https://"), "datastore": "d",
		"token_id": "a@pbs!b", "fingerprint": hex.EncodeToString(sum[:])}, map[string]string{"token_secret": "x"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	images, err := s.Snapshots(ctx)
	if err != nil || len(images) != 1 || images[0].Kind != KindImage {
		t.Fatalf("%+v %v", images, err)
	}
	file = "root.pxar.didx"
	files, err := s.Snapshots(ctx)
	if err != nil || len(files) != 1 || files[0].Kind != KindFiles {
		t.Fatalf("%+v %v", files, err)
	}
	if files[0].Workload == images[0].Workload {
		t.Error("files and disk images of a host share a workload")
	}
	none := func(Entry) error { return nil }
	var unsupported *UnsupportedError
	if err := s.Manifest(ctx, images[0], none); !errors.As(err, &unsupported) {
		t.Errorf("image missing: %v", err)
	}
	file = "disk.img.fidx"
	if err := s.Manifest(ctx, files[0], none); !errors.As(err, &unsupported) {
		t.Errorf("archive missing: %v", err)
	}
}

func TestKopiaConnectsAgainAfterAFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script as a stand-in for kopia")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "up")
	script := "#!/bin/sh\n[ -e '" + marker + "' ] || { echo 'connection refused' >&2; exit 1; }\n"
	if err := os.WriteFile(filepath.Join(dir, "kopia"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	s, err := Open("kopia", Env{WorkDir: t.TempDir(), RunDir: t.TempDir(), AllowedRoots: []string{dir}},
		map[string]string{"storage": "filesystem", "path": dir}, map[string]string{"password": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Probe(context.Background()); err == nil {
		t.Fatal("connected to a repository that is down")
	}
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Probe(context.Background()); err != nil {
		t.Errorf("still failing after the repository came back: %v", err)
	}
}

func TestKopiaReadsAWholeBackupWithoutItsCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script as a stand-in for kopia")
	}
	dir, run := t.TempDir(), t.TempDir()
	calls := filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> '` + calls + `'
case "$*" in
*"snapshot list"*) echo '[{"id":"aaaaaaaa","rootEntry":{"obj":"kbbbbbbbb"}}]' ;;
*" show "*) echo '{"entries":[{"name":"f","type":"f","size":1,"obj":"cccccccc"}]}' ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "kopia"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	s, err := Open("kopia", Env{WorkDir: t.TempDir(), RunDir: run, AllowedRoots: []string{dir}},
		map[string]string{"storage": "filesystem", "path": dir}, map[string]string{"password": "x"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var want []Entry
	if err := s.Manifest(ctx, Snapshot{ID: "aaaaaaaa"}, func(e Entry) error { want = append(want, e); return nil }); err != nil {
		t.Fatal(err)
	}
	// The stand-in delivers no content, which is an error of its own.
	_ = s.Contents(ctx, Snapshot{ID: "aaaaaaaa"}, want, true, func(Entry, io.Reader) error { return nil })
	log, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	config := func(call string) string {
		t.Helper()
		for line := range strings.Lines(string(log)) {
			if strings.Contains(line, call) {
				return strings.Fields(line)[0]
			}
		}
		t.Fatalf("no call with %q in\n%s", call, log)
		return ""
	}
	cached, plain := config("--cache-directory="), config("--content-cache-size-mb=0")
	if cached == plain || config(" show ") != cached || config(" restore ") != plain {
		t.Errorf("wrong connections:\n%s", log)
	}
}

func TestSnapperNumbersOutliveARewrittenDescription(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "7", "snapshot"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := Open("dir", Env{AllowedRoots: []string{root}}, map[string]string{"path": root, "subdir": "snapshot"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := range 2 {
		if err := os.WriteFile(filepath.Join(root, "7", "info.xml"), []byte("<snapshot/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		at := time.Unix(int64(1793491200+i), 0)
		if err := os.Chtimes(filepath.Join(root, "7"), at, at); err != nil {
			t.Fatal(err)
		}
		list, err := s.Snapshots(context.Background())
		if err != nil || len(list) != 1 {
			t.Fatalf("%+v %v", list, err)
		}
		ids = append(ids, list[0].ID)
	}
	if ids[0] != ids[1] {
		t.Errorf("the snapshot changed its identity: %q", ids)
	}
}

func TestAnUnreadableRotatingDirectoryIsNewEveryTime(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that cannot be opened")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "daily.0")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := Open("dir", Env{AllowedRoots: []string{root}}, map[string]string{"path": root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	ids := map[string]bool{}
	for i := range 2 {
		at := time.Unix(int64(1793491200+i), 0)
		_ = os.Chmod(dir, 0o755)
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0)
		list, err := s.Snapshots(context.Background())
		if err != nil || len(list) != 1 {
			t.Fatalf("%+v %v", list, err)
		}
		ids[list[0].ID] = true
		if err := s.Manifest(context.Background(), list[0], nil); !errors.Is(err, os.ErrPermission) {
			t.Errorf("the scan hides the reason: %v", err)
		}
	}
	if err := os.Rename(dir, filepath.Join(root, "daily.1")); err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(root, "daily.1")
	list, err := s.Snapshots(context.Background())
	if err != nil || len(list) != 1 || !ids[list[0].ID] {
		t.Errorf("rotation made it a new snapshot: %+v %v", list, err)
	}
	if len(ids) != 2 {
		t.Errorf("two snapshots share an identity: %v", ids)
	}
}

func TestOneFileIsFoundWithoutListingEverything(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any = []any{}
		switch path.Base(r.URL.Path) {
		case "files":
			data = []any{map[string]any{"filename": "root.pxar.didx", "crypt-mode": "none", "size": 1}}
		case "catalog":
			raw, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("filepath"))
			dir := string(raw)
			mu.Lock()
			asked = append(asked, dir)
			mu.Unlock()
			entry := func(kind, name string) any {
				return map[string]any{"type": kind, "text": name, "size": 1, "filepath": base64.StdEncoding.EncodeToString([]byte(dir + "/" + name))}
			}
			if strings.Count(dir, "/") < 4 {
				data = []any{entry("d", "a"), entry("d", "b"), entry("f", "x")}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	s, err := Open("pbs", Env{}, map[string]string{"server": strings.TrimPrefix(srv.URL, "https://"), "datastore": "d",
		"token_id": "a@pbs!b", "fingerprint": hex.EncodeToString(sum[:])}, map[string]string{"token_secret": "x"})
	if err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{ID: "ct/1/2026-11-01T00:00:00Z", Workload: "\x1fct/1", Kind: KindFiles,
		Dirs: map[string]bool{"/": true, "/root.pxar": true, "/root.pxar/b": true, "/root.pxar/b/a": true}}
	var got []string
	if err := s.Manifest(context.Background(), snap, func(e Entry) error { got = append(got, e.Path); return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, "/root.pxar/b/a/x") || len(asked) != 3 {
		t.Errorf("files %q after %d directories: %q", got, len(asked), asked)
	}

	root := t.TempDir()
	for _, p := range []string{"day/a/x", "day/b/a/x", "day/b/c/x"} {
		_ = os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		_ = os.WriteFile(filepath.Join(root, p), []byte("1"), 0o644)
	}
	d, err := Open("dir", Env{AllowedRoots: []string{root}}, map[string]string{"path": root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	days, err := d.Snapshots(context.Background())
	if err != nil || len(days) != 1 {
		t.Fatalf("%+v %v", days, err)
	}
	days[0].Dirs = map[string]bool{"/": true, "/b": true, "/b/a": true}
	got = nil
	if err := d.Manifest(context.Background(), days[0], func(e Entry) error { got = append(got, e.Path); return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"/b/a/x"}) {
		t.Errorf("folder: %q", got)
	}
}
