package source

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	sftpTimeout = 20 * time.Second // to connect and sign in
	sftpWalkers = 8                // directories listed at the same time
	sftpAhead   = 16               // files opened ahead of the one being read
	sftpHead    = 256 << 10        // bytes of each that are read ahead
	sftpChunk   = 1 << 20          // bytes requested at once from a large file
)

var folderPlaces = []Place{
	{ID: "filesystem", Label: "On this server"},
	{ID: "sftp", Label: "On another machine"},
}

// placeFields are the fields of a source that reads a folder here or elsewhere.
// Sources made before there was a choice have no storage and are local.
func placeFields(rest ...Field) []Field {
	at := []string{"sftp"}
	return append([]Field{
		{Key: "storage", Label: "Where the folder is", Type: "select", Target: true,
			Options: []string{"filesystem", "sftp"}, Default: "filesystem"},
		{Key: "host", Places: at, Label: "Address of the machine", Type: "text", Target: true, Placeholder: "nas.lan or 192.168.1.20"},
		{Key: "port", Places: at, Label: "SSH port", Type: "text", Target: true, Placeholder: "22"},
		{Key: "host_key", Places: at, Label: "Host key of the machine", Type: "text", Target: true, Placeholder: "ssh-ed25519 AAAA…",
			Help: "Its type and the key, as in the file ssh_host_…_key.pub of the machine. Another key is refused."},
		{Key: "username", Places: at, Label: "User", Type: "text", Help: "One that may only read the backups is enough."},
		{Key: "password", Places: at, Label: "Password", Type: "password", Secret: true, Help: "Or an SSH key."},
		{Key: "ssh_key", Places: at, Label: "SSH private key", Type: "textarea", Secret: true, Help: "Without a passphrase."},
	}, rest...)
}

// sftpLogin is what it takes to read files on another machine.
type sftpLogin struct {
	host, port, user string
	hostKey          ssh.PublicKey
	auth             []ssh.AuthMethod
}

var (
	sshHost = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)$`)
	sshUser = regexp.MustCompile(`^[^\s\x00-\x1f\x7f:/-][^\s\x00-\x1f\x7f:/]*$`)
)

func sftpAddress(host, port string) (string, string, error) {
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if !sshHost.MatchString(host) {
		return "", "", errors.New("the address must be a host name or an IP address; the port has a field of its own")
	}
	if port == "" {
		port = "22"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", errors.New("the SSH port must be a number from 1 to 65535")
	}
	return host, port, nil
}

func remotePath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return "", fmt.Errorf("path %q must be absolute", p)
	}
	return path.Clean(p), nil
}

func newSFTPLogin(cfg, sec map[string]string) (*sftpLogin, error) {
	host, port, err := sftpAddress(cfg["host"], cfg["port"])
	if err != nil {
		return nil, err
	}
	l := &sftpLogin{host: host, port: port, user: cfg["username"]}
	if !sshUser.MatchString(l.user) {
		return nil, errors.New("a user name is required to sign in over SFTP")
	}
	kind, text, _ := strings.Cut(strings.TrimSpace(cfg["host_key"]), " ")
	text, _, _ = strings.Cut(strings.TrimSpace(text), " ")
	raw, err := base64.StdEncoding.DecodeString(text)
	if err == nil {
		l.hostKey, err = ssh.ParsePublicKey(raw)
	}
	if err != nil || l.hostKey.Type() != kind {
		return nil, errors.New("the host key of the machine is required: its type, a space and the key, as in its ssh_host_…_key.pub")
	}
	if key := strings.TrimSpace(sec["ssh_key"]); key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key + "\n"))
		var locked *ssh.PassphraseMissingError
		if errors.As(err, &locked) {
			return nil, errors.New("the SSH key is protected with a passphrase; create one without for Snaphound: ssh-keygen -t ed25519 -N '' -f snaphound")
		}
		if err != nil {
			return nil, errors.New("the SSH key cannot be read; paste the whole private key, with its first and last line")
		}
		l.auth = append(l.auth, ssh.PublicKeys(signer))
	}
	if pass := sec["password"]; pass != "" {
		l.auth = append(l.auth, ssh.Password(pass),
			// Some systems ask for the password in a dialogue instead.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					if echo[i] {
						return nil, errors.New("the machine asks for more than a password")
					}
					answers[i] = pass
				}
				return answers, nil
			}))
	}
	if len(l.auth) == 0 {
		return nil, errors.New("a password or an SSH key is required to sign in over SFTP")
	}
	return l, nil
}

// hostKeyAlgorithms lets the machine show no other kind of key than the
// confirmed one.
func hostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{k.Type()}
}

type wrongHostKey struct{ got, want ssh.PublicKey }

func (e *wrongHostKey) Error() string {
	return fmt.Sprintf("the machine shows another host key than the confirmed one: %s instead of %s. "+
		"After a reinstallation that is expected; otherwise another machine may be answering",
		ssh.FingerprintSHA256(e.got), ssh.FingerprintSHA256(e.want))
}

// sshConnect dials and signs in. The connection ends with ctx.
func sshConnect(ctx context.Context, host, port string, cfg *ssh.ClientConfig) (*ssh.Client, func() bool, error) {
	addr := net.JoinHostPort(strings.Trim(host, "[]"), port)
	conn, err := (&net.Dialer{Timeout: sftpTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(sftpTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), stop, nil
}

func (l *sftpLogin) dial(ctx context.Context) (*sftpConn, error) {
	client, stop, err := sshConnect(ctx, l.host, l.port, &ssh.ClientConfig{
		User: l.user, Auth: l.auth, HostKeyAlgorithms: hostKeyAlgorithms(l.hostKey),
		HostKeyCallback: func(_ string, _ net.Addr, got ssh.PublicKey) error {
			if string(got.Marshal()) != string(l.hostKey.Marshal()) {
				return &wrongHostKey{got: got, want: l.hostKey}
			}
			return nil
		},
	})
	var wrong *wrongHostKey
	var none *ssh.AlgorithmNegotiationError
	switch {
	case errors.As(err, &wrong):
		return nil, wrong
	case errors.As(err, &none) && strings.Contains(err.Error(), "host key"):
		return nil, fmt.Errorf("the machine no longer has a host key of the confirmed kind (%s): %w", l.hostKey.Type(), err)
	case err != nil && (strings.Contains(err.Error(), "unable to authenticate") ||
		// What a refusal of the password dialogue looks like.
		strings.Contains(err.Error(), "unexpected message type 51 (expected 60)")):
		return nil, fmt.Errorf("%s did not accept the login of %s; check the user, the password or the SSH key", l.host, l.user)
	case err != nil:
		return nil, fmt.Errorf("connect to %s: %w", l.host, err)
	}
	// A machine that never answers must not hold a scan forever.
	guard := time.AfterFunc(sftpTimeout, func() { client.Close() })
	files, err := sftp.NewClient(client)
	if !guard.Stop() && err == nil {
		err = errors.New("no answer in time")
	}
	if err != nil {
		stop()
		client.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("the login to %s works, but it offers no SFTP: %w", l.host, err)
	}
	c := &sftpConn{files: files, close: func() {
		stop()
		client.Close()
	}}
	c.users.Store(1)
	return c, nil
}

// sftpConn is one connection. It is closed with the last folder or file that
// was opened over it.
type sftpConn struct {
	files *sftp.Client
	users atomic.Int32
	close func()
}

func (c *sftpConn) release() {
	if c.users.Add(-1) == 0 {
		c.close()
	}
}

// folder opens dir and hands over the connection.
func (c *sftpConn) folder(dir string) (folder, error) {
	real, err := c.files.RealPath(dir)
	if err == nil {
		dir = real
		err = c.checkDir(dir)
	}
	if err != nil {
		c.release()
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	return &sftpFolder{conn: c, dir: dir}, nil
}

// The dot opens the folder, which makes ZFS mount a snapshot and show its real
// times.
func (c *sftpConn) checkDir(dir string) error {
	info, err := c.files.Stat(dir + "/.")
	if err == nil && !info.IsDir() {
		err = fmt.Errorf("not a folder: %w", fs.ErrInvalid)
	}
	return err
}

func (c *sftpConn) usage(dir string) (used, total int64) {
	st, err := c.files.StatVFS(dir)
	if err != nil || st.Blocks == 0 {
		return 0, 0 // an extension that not every server has
	}
	size := int64(st.Frsize)
	return int64(st.Blocks-st.Bavail) * size, int64(st.Blocks) * size
}

type sftpFolder struct {
	conn *sftpConn
	dir  string // without symbolic links
}

func (f *sftpFolder) at(name string) string {
	if name == "." {
		return f.dir + "/."
	}
	return path.Join(f.dir, path.Join("/", name))
}

func (f *sftpFolder) infos(name string) ([]fs.FileInfo, error) {
	list, err := f.conn.files.ReadDir(f.at(name))
	out := list[:0]
	for _, i := range list {
		if n := i.Name(); n != "." && n != ".." && n != "/" {
			out = append(out, i)
		}
	}
	return out, err
}

func (f *sftpFolder) ReadDir(name string) ([]fs.DirEntry, error) {
	list, err := f.infos(name)
	out := make([]fs.DirEntry, len(list))
	for i, info := range list {
		out[i] = fs.FileInfoToDirEntry(info)
	}
	return out, err
}

func (f *sftpFolder) Stat(name string) (fs.FileInfo, error) { return f.conn.files.Stat(f.at(name)) }

func (f *sftpFolder) Sub(name string) (folder, error) {
	p := path.Join(f.dir, path.Join("/", name))
	real, err := f.conn.files.RealPath(p)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	if !strings.HasPrefix(real, strings.TrimSuffix(f.dir, "/")+"/") {
		return nil, fmt.Errorf("open %s: it leads out of the backup: %w", p, fs.ErrInvalid)
	}
	if err := f.conn.checkDir(real); err != nil {
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	f.conn.users.Add(1)
	return &sftpFolder{conn: f.conn, dir: real}, nil
}

func (f *sftpFolder) Close() error {
	f.conn.release()
	return nil
}

func (f *sftpFolder) Open(name string) (fs.File, error) { return f.open(name) }

func (f *sftpFolder) open(name string) (*sftpFile, error) {
	h, err := f.conn.files.Open(f.at(name))
	if err != nil {
		return nil, err
	}
	f.conn.users.Add(1)
	return &sftpFile{conn: f.conn, f: h, next: 32 << 10}, nil
}

// walk lists the files below the folder. A directory that cannot be read
// becomes an entry without content, a lost connection ends the walk.
func (f *sftpFolder) walk(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	list := func(_ context.Context, d treeDir) ([]Entry, []treeDir, error) {
		infos, err := f.infos(d.ref)
		if err != nil {
			if d.ref == "." || sftpOutage(err) {
				return nil, nil, fmt.Errorf("read snapshot directory: %w", err)
			}
			return []Entry{{Path: d.path, Ref: d.ref}}, nil, nil
		}
		var files []Entry
		var dirs []treeDir
		for _, i := range infos {
			ref := path.Join(d.ref, i.Name())
			p := normPath(ref)
			switch {
			case i.IsDir() && !snap.skips(p):
				dirs = append(dirs, treeDir{ref: ref, path: p})
			case i.Mode().IsRegular():
				files = append(files, Entry{Path: p, Size: i.Size(), MTime: i.ModTime().UnixNano(), Ref: ref})
			}
		}
		return files, dirs, nil
	}
	return walkTree(ctx, treeDir{ref: ".", path: "/"}, sftpWalkers, list, fn)
}

// contents reads the files in order and opens the next ones meanwhile, or most
// of the time would go into waiting for answers.
func (f *sftpFolder) contents(ctx context.Context, want []Entry, fn ContentFunc) error {
	type opened struct {
		e    Entry
		file *sftpFile
		err  error
	}
	ctx, cancel := context.WithCancel(ctx)
	queue := make(chan chan opened, sftpAhead-1)
	go func() {
		defer close(queue)
		for _, e := range want {
			ch := make(chan opened, 1)
			select {
			case queue <- ch:
			case <-ctx.Done():
				return
			}
			go func() {
				file, err := f.openHead(e.Ref)
				ch <- opened{e, file, err}
			}()
		}
	}()
	defer func() {
		cancel()
		for ch := range queue {
			if o := <-ch; o.file != nil {
				o.file.Close()
			}
		}
	}()
	for ch := range queue {
		o := <-ch
		if err := ctx.Err(); err != nil {
			if o.file != nil {
				o.file.Close()
			}
			return err
		}
		if o.err != nil {
			if sftpOutage(o.err) {
				return o.err
			}
			continue
		}
		err := fn(o.e, o.file)
		o.file.Close()
		if err != nil {
			return err
		}
		if sftpOutage(o.file.err) {
			return o.file.err
		}
	}
	return ctx.Err()
}

// openHead opens a file and reads its beginning. One that fits is closed on
// the other machine right away.
func (f *sftpFolder) openHead(name string) (*sftpFile, error) {
	file, err := f.open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fs.ErrInvalid
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	file.fill(int(min(info.Size()+1, sftpHead)))
	file.next = sftpChunk
	if file.err != nil {
		file.Close()
	}
	return file, nil
}

// sftpFile reads in pieces that grow, so that a large file is requested many
// packets at a time and a small one costs a single request.
type sftpFile struct {
	conn   *sftpConn
	f      *sftp.File
	closed bool
	buf    []byte
	data   []byte // the part of buf that was not handed out yet
	next   int
	err    error
}

func (f *sftpFile) fill(n int) {
	if cap(f.buf) < n {
		f.buf = make([]byte, n)
	}
	k, err := f.f.Read(f.buf[:n])
	// A lost connection wraps io.EOF, which must not pass for the end.
	if err != nil && err != io.EOF { //nolint:errorlint // see above
		err = fmt.Errorf("read %s: %w", f.f.Name(), &sftpError{err: err, outage: sftpOutage(err)})
	}
	f.data, f.err = f.buf[:k], err
}

func (f *sftpFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(f.data) == 0 {
		if f.err != nil {
			return 0, f.err
		}
		if f.closed {
			return 0, fs.ErrClosed
		}
		f.fill(f.next)
		f.next = min(f.next*4, sftpChunk)
		if len(f.data) == 0 {
			return 0, f.err
		}
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

func (f *sftpFile) Stat() (fs.FileInfo, error) { return f.f.Stat() }

func (f *sftpFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	err := f.f.Close()
	f.conn.release()
	return err
}

type sftpError struct {
	err    error
	outage bool
}

func (e *sftpError) Error() string { return e.err.Error() }

// sftpOutage tells a lost connection from an answer about a single file.
func sftpOutage(err error) bool {
	var known *sftpError
	if errors.As(err, &known) {
		return known.outage
	}
	var status *sftp.StatusError
	if err == nil || err == io.EOF { //nolint:errorlint // a lost connection wraps io.EOF
		return false
	}
	return !errors.As(err, &status) && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrInvalid)
}

// HostKey is what a machine shows of itself before anybody signs in.
type HostKey struct {
	Key         string `json:"host_key"`
	Fingerprint string `json:"fingerprint"`
}

var errHostKeySeen = errors.New("host key seen")

// SFTPHostKey fetches the host key of a machine. It ends the connection before
// a login; whoever sets up the source has to confirm the fingerprint first.
func SFTPHostKey(ctx context.Context, host, port string) (HostKey, error) {
	host, port, err := sftpAddress(strings.TrimSpace(host), strings.TrimSpace(port))
	if err != nil {
		return HostKey{}, err
	}
	var out HostKey
	client, _, err := sshConnect(ctx, host, port, &ssh.ClientConfig{
		User: "snaphound",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			out = HostKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), Fingerprint: ssh.FingerprintSHA256(k)}
			return errHostKeySeen
		},
	})
	if client != nil {
		client.Close()
	}
	if out.Key == "" {
		return HostKey{}, fmt.Errorf("no SSH server answered at %s, port %s: %w", host, port, err)
	}
	return out, nil
}

// SFTPFolders lists the folders in dir on another machine and says which of
// them hold backups. Without a dir it starts at the top, or in the home
// directory where the top cannot be read.
func SFTPFolders(ctx context.Context, config, secret map[string]string, dir string) (Folders, error) {
	login, err := newSFTPLogin(config, secret)
	if err != nil {
		return Folders{}, err
	}
	start := dir
	if start == "" {
		start = "/"
	}
	if start, err = remotePath(start); err != nil {
		return Folders{}, err
	}
	c, err := login.dial(ctx)
	if err != nil {
		return Folders{}, err
	}
	defer c.release()
	l := sftpLister{ctx, c.files}
	list, ok := l.listDir(start)
	if !ok && dir == "" {
		if start, err = c.files.Getwd(); err == nil {
			list, ok = l.listDir(start)
		}
	}
	if !ok {
		return Folders{}, fmt.Errorf("the folder \"%s\" cannot be read", start)
	}
	if start == "/" {
		list.dirs = without(list.dirs, "proc", "sys", "dev", "run")
	}
	out := browse(l, start, list, sftpWalkers)
	if start != "/" {
		out.Parent = path.Dir(start)
	}
	return out, nil
}

// SFTPKey names a folder on another machine, or is "" for one that is not.
func SFTPKey(cfg map[string]string, dir string) string {
	if cfg["storage"] != "sftp" {
		return ""
	}
	host, port, err := sftpAddress(cfg["host"], cfg["port"])
	if err != nil {
		return ""
	}
	return "sftp://" + strings.ToLower(host) + ":" + port + path.Clean(dir)
}

type sftpLister struct {
	ctx   context.Context
	files *sftp.Client
}

func (l sftpLister) listDir(dir string) (listing, bool) {
	infos, err := l.files.ReadDirContext(l.ctx, dir)
	if err != nil {
		return listing{}, false
	}
	entries := make([]fs.DirEntry, len(infos))
	for i, info := range infos {
		entries[i] = fs.FileInfoToDirEntry(info)
	}
	return newListing(entries), true
}

func (l sftpLister) open(p string) (io.ReadCloser, error) { return l.files.Open(p) }
