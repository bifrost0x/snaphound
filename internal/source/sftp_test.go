package source

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sftpServer serves the files of this machine to one user.
type sftpServer struct {
	config  map[string]string
	secret  map[string]string
	keyText string

	mu     sync.Mutex
	conns  []net.Conn
	logins int
}

func (s *sftpServer) drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
}

func (s *sftpServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func testSigner(t *testing.T, key any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startSFTP(t *testing.T, hostKey ssh.Signer) *sftpServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == "scan" && string(p) == "right" {
				return nil, nil
			}
			return nil, errors.New("no")
		},
		// Refuses without a question, as OpenSSH does without PAM.
		KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			return nil, errors.New("no")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(allowed.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("no")
		},
	}
	cfg.AddHostKey(hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	s := &sftpServer{
		config: map[string]string{"storage": "sftp", "host": host, "port": port, "username": "scan",
			"host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())))},
		secret:  map[string]string{"password": "right"},
		keyText: string(pem.EncodeToMemory(block)),
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			wg.Go(func() { s.serve(conn, cfg) })
		}
	})
	t.Cleanup(func() {
		l.Close()
		s.drop()
		wg.Wait()
	})
	return s
}

func (s *sftpServer) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, in, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range in {
				_ = r.Reply(r.Type == "subsystem", nil)
			}
		}()
		srv, err := sftp.NewServer(ch, sftp.ReadOnly())
		if err != nil {
			return
		}
		go func() {
			_ = srv.Serve()
			ch.Close()
		}()
	}
}

func (s *sftpServer) with(change map[string]string) map[string]string {
	out := maps.Clone(s.config)
	maps.Copy(out, change)
	return out
}

func ed25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner(t, k)
}

func readAll(t *testing.T, s Source, snap Snapshot) (names []string, got map[string]string) {
	t.Helper()
	var want []Entry
	if err := s.Manifest(context.Background(), snap, func(e Entry) error {
		want = append(want, e)
		names = append(names, e.Path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	got = map[string]string{}
	if err := s.Contents(context.Background(), snap, want, true, func(e Entry, r io.Reader) error {
		b, err := io.ReadAll(r)
		if int64(len(b)) != e.Size {
			t.Errorf("%s: %d bytes of %d", e.Path, len(b), e.Size)
		}
		got[e.Path] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return names, got
}

func TestFoldersOnAnotherMachineReadLikeLocalOnes(t *testing.T) {
	root := t.TempDir()
	big := strings.Repeat("0123456789abcdef", 200_000) // several requests long
	for name, text := range map[string]string{
		"daily.0/etc/hosts": "one", "daily.0/empty": "", "daily.0/srv/big": big, "daily.0/a b/ü 'q'": "odd",
		"daily.1/etc/hosts": "two", ".sync/x": "x",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 100 {
		if err := os.WriteFile(filepath.Join(root, "daily.0", "n"+strconv.Itoa(i)), []byte(strconv.Itoa(i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(root, "daily.0", "link")); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"daily.0", "daily.1"} {
		at := time.Date(2026, 12, 20-i, 3, 0, 0, 0, time.UTC)
		if err := os.Chtimes(filepath.Join(root, name), at, at); err != nil {
			t.Fatal(err)
		}
	}
	srv := startSFTP(t, ed25519Signer(t))
	remote, err := Open("dir", Env{}, srv.with(map[string]string{"path": root, "name": "box"}), srv.secret)
	if err != nil {
		t.Fatal(err)
	}
	local, err := Open("dir", Env{AllowedRoots: []string{root}}, map[string]string{"path": root, "name": "box"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := remote.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	here, err := local.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	there, err := remote.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(there) != 2 || !slices.EqualFunc(here, there, func(a, b Snapshot) bool { return a.ID == b.ID && a.Label == b.Label && a.Time.Equal(b.Time) }) {
		t.Fatalf("snapshots differ:\n%v\n%v", here, there)
	}
	for _, snap := range there {
		ln, lc := readAll(t, local, snap)
		rn, rc := readAll(t, remote, snap)
		if !slices.Equal(ln, rn) || !maps.Equal(lc, rc) {
			t.Errorf("%s reads differently: %d and %d files", snap.Label, len(ln), len(rn))
		}
	}
	if used, total, err := Usage(ctx, remote, srv.with(map[string]string{"path": root})); err != nil || used <= 0 || total <= used {
		t.Errorf("usage %d of %d, %v", used, total, err)
	}
	if ok, err := CanDelete(ctx, remote, srv.with(map[string]string{"path": root})); ok != DeleteUnknown || err != nil {
		t.Errorf("deleting on another machine is %q, %v: the folder here was asked", ok, err)
	}

	// A rotation while a snapshot is read must not mix two of them.
	newest := there[1]
	moved := false
	err = remote.Manifest(ctx, newest, func(Entry) error {
		if !moved {
			moved = true
			return errors.Join(os.Rename(filepath.Join(root, "daily.1"), filepath.Join(root, "daily.2")),
				os.Rename(filepath.Join(root, "daily.0"), filepath.Join(root, "daily.1")))
		}
		return nil
	})
	if err == nil {
		t.Error("a snapshot that was renamed meanwhile passed as complete")
	}
	if _, got := readAll(t, remote, newest); got["/etc/hosts"] != "one" {
		t.Errorf("after the rotation the snapshot holds %q", got["/etc/hosts"])
	}
}

func TestSFTPLoginIsRefusedForAReason(t *testing.T) {
	root := t.TempDir()
	tree(t, root, "2026-12-01/a", "2026-12-02/a")
	srv := startSFTP(t, ed25519Signer(t))
	other := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ed25519Signer(t).PublicKey())))
	_, locked, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(locked, "", []byte("phrase"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		cfg, sec map[string]string
		want     string // "" means that it works
	}{
		"password":       {nil, srv.secret, ""},
		"key":            {nil, map[string]string{"ssh_key": srv.keyText}, ""},
		"wrong password": {nil, map[string]string{"password": "s3cret"}, "did not accept the login"},
		"nothing":        {nil, nil, "a password or an SSH key"},
		"locked key":     {nil, map[string]string{"ssh_key": string(pem.EncodeToMemory(block))}, "passphrase"},
		"broken key":     {nil, map[string]string{"ssh_key": "s3cret"}, "cannot be read"},
		"other host key": {map[string]string{"host_key": other}, srv.secret, "another host key"},
		"no host key":    {map[string]string{"host_key": ""}, srv.secret, "host key of the machine is required"},
		"relative path":  {map[string]string{"path": "backups"}, srv.secret, "must be absolute"},
		"missing path":   {map[string]string{"path": "/missing"}, srv.secret, "/missing"},
		"bad host":       {map[string]string{"host": "-oProxyCommand=x"}, srv.secret, "address must be"},
		"no user":        {map[string]string{"username": ""}, srv.secret, "user name"},
	} {
		before := srv.count()
		cfg := srv.with(map[string]string{"path": root})
		maps.Copy(cfg, c.cfg)
		s, err := Open("dir", Env{}, cfg, c.sec)
		if err == nil {
			err = s.Probe(context.Background())
		}
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		case err != nil && strings.Contains(err.Error(), "s3cret"):
			t.Errorf("%s: the message holds the secret", name)
		}
		if name == "other host key" && srv.count() != before {
			t.Error("the password went to a machine nobody confirmed")
		}
	}
}

func TestRSAHostKeysStayUsable(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := startSFTP(t, testSigner(t, k))
	got, err := SFTPHostKey(context.Background(), srv.config["host"], srv.config["port"])
	if err != nil || got.Key != srv.config["host_key"] || !strings.HasPrefix(got.Fingerprint, "SHA256:") {
		t.Fatalf("%+v, %v", got, err)
	}
	if srv.count() != 0 {
		t.Error("asking for the host key signed in")
	}
	if _, err := SFTPFolders(context.Background(), srv.config, srv.secret, t.TempDir()); err != nil {
		t.Error(err)
	}
}

func TestALostConnectionEndsTheScan(t *testing.T) {
	root := t.TempDir()
	for i := range 60 {
		tree(t, root, "2026-12-01/f"+strconv.Itoa(i)+"=x")
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(filepath.Join(root, "2026-12-01", "f3"), 0); err != nil {
			t.Fatal(err)
		}
	}
	srv := startSFTP(t, ed25519Signer(t))
	s, err := Open("dir", Env{}, srv.with(map[string]string{"path": root}), srv.secret)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	snaps, err := s.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var want []Entry
	if err := s.Manifest(ctx, snaps[0], func(e Entry) error { want = append(want, e); return nil }); err != nil {
		t.Fatal(err)
	}
	n := 0
	count := func(Entry, io.Reader) error { n++; return nil }
	if err := s.Contents(ctx, snaps[0], want, true, count); err != nil || os.Getuid() != 0 && n != 59 {
		t.Errorf("one unreadable file: %d read, %v", n, err)
	}
	n = 0
	err = s.Contents(ctx, snaps[0], want, true, func(e Entry, r io.Reader) error {
		if n++; n == 3 {
			srv.drop()
		}
		return nil
	})
	if err == nil {
		t.Errorf("the connection was lost after 3 files and the scan passed with %d", n)
	}
	stopped, cancel := context.WithCancel(ctx)
	if err := s.Contents(stopped, snaps[0], want, true, func(Entry, io.Reader) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled read ended with %v", err)
	}
}

func TestDumpsOnAnotherMachine(t *testing.T) {
	root := t.TempDir()
	const name = "vzdump-lxc-101-2026_12_01-03_00_00"
	for file, data := range map[string][]byte{
		name + ".tar": containerTar(t, map[string]string{"./etc/hostname": "web"}),
		name + ".log": []byte("INFO: CT Name: web\n"),
	} {
		if err := os.WriteFile(filepath.Join(root, file), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv := startSFTP(t, ed25519Signer(t))
	s, err := Open("vzdump", Env{}, srv.with(map[string]string{"path": root}), srv.secret)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := s.Snapshots(context.Background())
	if err != nil || len(snaps) != 1 || !strings.HasSuffix(snaps[0].WorkloadName, "web") {
		t.Fatalf("%+v, %v", snaps, err)
	}
	if _, got := readAll(t, s, snaps[0]); got["/etc/hostname"] != "web" {
		t.Errorf("read %v", got)
	}
	want := "rsync -as -e 'ssh -p " + srv.config["port"] + "' scan@127.0.0.1:" + root + "/" + name + ".tar . && pct restore 101 " + name + ".tar"
	if got := s.RestoreHint(snaps[0], ""); got != want {
		t.Errorf("hint\n%s\nwant\n%s", got, want)
	}
}

func TestBrowsingAnotherMachine(t *testing.T) {
	root := t.TempDir()
	tree(t, root, "tank/.zfs/snapshot/auto-2026-12-01/a", "tank/.zfs/snapshot/auto-2026-12-02/a", "plain/x", "borg/data/0", "borg/README")
	if err := os.WriteFile(filepath.Join(root, "borg", "config"), []byte("[repository]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startSFTP(t, ed25519Signer(t))
	got, err := SFTPFolders(context.Background(), srv.config, srv.secret, root)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, f := range got.Folders {
		if f.Found != nil {
			kinds[f.Name] = f.Found.Kind + " " + f.Found.Path
		}
	}
	want := map[string]string{"tank": "dir " + filepath.Join(root, "tank/.zfs/snapshot"), "borg": "borg " + filepath.Join(root, "borg")}
	if len(got.Folders) != 3 || !maps.Equal(kinds, want) || got.Parent != filepath.Dir(root) {
		t.Errorf("%+v, want %v", got, want)
	}
	here, err := Browse([]string{root}, root)
	if err != nil || len(here.Folders) != 3 || here.Folders[2].Found == nil {
		t.Errorf("snapshots of a ZFS dataset are not offered on this server: %+v, %v", here, err)
	}
	top, err := SFTPFolders(context.Background(), srv.config, srv.secret, "")
	if err != nil || top.Path != "/" || slices.ContainsFunc(top.Folders, func(f Folder) bool { return f.Name == "proc" }) {
		t.Errorf("top: %+v, %v", top.Path, err)
	}
}
