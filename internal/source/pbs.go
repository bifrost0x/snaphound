package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/klauspost/compress/zstd"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func init() {
	register(Kind{
		ID:   "pbs",
		Name: "Proxmox Backup Server",
		Description: "Container, host and VM backups on a Proxmox Backup Server, read over its API with a " +
			"read-only token. No client software is needed.",
		Fields: []Field{
			{Key: "server", Label: "Server", Type: "text", Target: true, Required: true, Placeholder: "pbs.lan:8007",
				Help: "Host name or address, with the port if it is not 8007."},
			{Key: "datastore", Label: "Datastore", Type: "text", Required: true},
			{Key: "namespace", Label: "Namespace", Type: "text", More: true,
				Help: "Leave empty to read the root namespace and everything below it."},
			{Key: "token_id", Label: "API token ID", Type: "text", Required: true,
				Placeholder: "snaphound@pbs!read",
				Help:        "Give the token (and its user) the DatastoreReader role on the datastore."},
			{Key: "token_secret", Label: "API token secret", Type: "password", Secret: true, Required: true},
			{Key: "fingerprint", Label: "Certificate fingerprint", Type: "text", Target: true,
				Placeholder: "AA:BB:… (SHA-256)",
				Help: "Required for the self-signed certificate PBS ships with. Shown on the PBS dashboard. " +
					"Leave empty only if the certificate is signed by a public authority."},
			{Key: "vm_files", Label: "Virtual machines", Type: "select", More: true, Options: []string{vmFiles, vmBlocks}, Default: vmFiles,
				Help: "Files are checked like those of any other backup. The first scan reads all used space of each machine."},
			{Key: "key", Label: "Encryption key", Type: "textarea", More: true, Secret: true, Placeholder: "{\"kdf\": …}",
				Help: "Only for backups encrypted on the client: the content of the key file. Proxmox VE keeps it in " +
					"/etc/pve/priv/storage/<name>.enc, the client in ~/.config/proxmox-backup/encryption-key.json."},
			{Key: "key_password", Label: "Password of the key", Type: "password", More: true, Secret: true,
				Help: "Leave empty if the key file has none."},
		},
	}, openPBS)
}

const (
	vmFiles  = "Files and blocks"
	vmBlocks = "Blocks only"
)

type pbsSource struct {
	key     *pbsKey
	vmFiles bool // also read the files inside virtual machines
	helper  execx.Cmd
	readers int
	base    string
	store   string
	ns      string
	auth    string
	client  *http.Client
	server  string
}

var (
	pbsHost  = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$`)
	pbsID    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._\-]*$`)
	pbsNS    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._\-]*(/[A-Za-z0-9_][A-Za-z0-9._\-]*){0,6}$`)
	pbsToken = regexp.MustCompile(`^[^\s:!@]+@[A-Za-z0-9._\-]+![A-Za-z0-9._\-]+$`)
)

func openPBS(env Env, cfg, sec map[string]string) (Source, error) {
	server, err := pbsAddress(cfg["server"])
	if err != nil {
		return nil, err
	}
	if !pbsID.MatchString(cfg["datastore"]) {
		return nil, errors.New("datastore name contains unsupported characters")
	}
	if ns := cfg["namespace"]; ns != "" && !pbsNS.MatchString(ns) {
		return nil, errors.New("namespace must look like a/b/c")
	}
	if !pbsToken.MatchString(cfg["token_id"]) {
		return nil, errors.New("API token ID must look like user@realm!tokenname")
	}

	var key *pbsKey
	if sec["key"] != "" {
		var err error
		if key, err = parseKey(sec["key"], sec["key_password"]); err != nil {
			return nil, err
		}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if fp := cfg["fingerprint"]; fp != "" {
		want, err := hex.DecodeString(strings.NewReplacer(":", "", " ", "").Replace(fp))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)")
		}
		// The pinned fingerprint replaces chain validation: PBS installs a
		// self-signed certificate that no authority vouches for.
		// VerifyConnection also runs for resumed sessions.
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // see above
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return errors.New("server certificate does not match the configured fingerprint")
			}
			return nil
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		// The archive endpoints stream zstd themselves.
		DisableCompression: true,
	}
	return &pbsSource{
		key: key,
		// Sources from before this option keep reading blocks only until
		// somebody turns it on, because the first scan is a long one.
		vmFiles: cfg["vm_files"] == vmFiles,
		helper:  env.Helper,
		readers: min(max(env.Readers, 1), maxReaders),
		base:    "https://" + server + "/api2/json/admin/datastore/" + url.PathEscape(cfg["datastore"]),
		store:   cfg["datastore"],
		ns:      cfg["namespace"],
		auth:    "PBSAPIToken=" + cfg["token_id"] + ":" + url.QueryEscape(sec["token_secret"]),
		server:  server,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("unexpected redirect from the backup server")
			},
		},
	}, nil
}

// get performs an authenticated GET and returns the response body on 200.
func (s *pbsSource) get(ctx context.Context, endpoint string, q url.Values) (io.ReadCloser, error) {
	return s.fetch(ctx, s.base+"/"+endpoint, q)
}

func (s *pbsSource) fetch(ctx context.Context, u string, q url.Values) (io.ReadCloser, error) {
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", s.auth)
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL from the message
		}
		return nil, fmt.Errorf("backup server %s: %w", s.server, err)
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	text := strings.TrimSpace(string(msg))
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, errors.New("the backup server rejected the API token")
	case http.StatusForbidden:
		return nil, fmt.Errorf("the API token lacks permission: %s", text)
	}
	if strings.Contains(text, "is encrypted") {
		return nil, errNoKey
	}
	return nil, fmt.Errorf("backup server answered %d: %s", resp.StatusCode, text)
}

func (s *pbsSource) getJSON(ctx context.Context, endpoint string, q url.Values, into any) error {
	return s.getURL(ctx, s.base+"/"+endpoint, q, into)
}

func (s *pbsSource) getURL(ctx context.Context, u string, q url.Values, into any) error {
	body, err := s.fetch(ctx, u, q)
	if err != nil {
		return err
	}
	defer body.Close()
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 1<<30)).Decode(&env); err != nil {
		return fmt.Errorf("parse backup server response: %w", err)
	}
	return json.Unmarshal(env.Data, into)
}

func (s *pbsSource) Probe(ctx context.Context) error {
	var out []pbsSnapshot
	return s.getJSON(ctx, "snapshots", s.nsQuery(s.ns), &out)
}

func (s *pbsSource) nsQuery(ns string) url.Values {
	q := url.Values{}
	if ns != "" {
		q.Set("ns", ns)
	}
	return q
}

type pbsFile struct {
	Filename  string `json:"filename"`
	CryptMode string `json:"crypt-mode"`
	Size      int64  `json:"size"`
}

func (f pbsFile) sealed() bool {
	return f.CryptMode == "encrypt" && (strings.HasSuffix(f.Filename, ".didx") || strings.HasSuffix(f.Filename, ".fidx"))
}

type pbsSnapshot struct {
	Type    string    `json:"backup-type"`
	ID      string    `json:"backup-id"`
	Time    int64     `json:"backup-time"`
	Comment string    `json:"comment"`
	Size    int64     `json:"size"`
	Files   []pbsFile `json:"files"`
	Owner   string    `json:"owner"`
	// Fingerprint is that of the key, missing for a backup without one.
	Fingerprint string `json:"fingerprint"`
	// Verification is missing until a verify job has seen the snapshot.
	Verification *struct {
		State string `json:"state"`
	} `json:"verification"`
}

func (p pbsSnapshot) crypt() string {
	if p.Fingerprint != "" {
		return p.Fingerprint
	}
	for _, f := range p.Files {
		if f.CryptMode == "encrypt" {
			return "" // encrypted, with a key the server does not name
		}
	}
	return CryptNone
}

func (p pbsSnapshot) verify() string {
	switch {
	case p.Verification == nil:
		return VerifyNone
	case p.Verification.State == "ok":
		return VerifyOK
	case p.Verification.State == "failed":
		return VerifyFailed
	}
	return ""
}

func (s *pbsSource) namespaces(ctx context.Context) ([]string, error) {
	var list []struct {
		NS string `json:"ns"`
	}
	q := url.Values{}
	if s.ns != "" {
		q.Set("parent", s.ns)
	}
	if err := s.getJSON(ctx, "namespace", q, &list); err != nil {
		return nil, err
	}
	seen := map[string]bool{s.ns: true}
	out := []string{s.ns}
	for _, n := range list {
		if !seen[n.NS] && (n.NS == "" || pbsNS.MatchString(n.NS)) {
			seen[n.NS] = true
			out = append(out, n.NS)
		}
	}
	return out, nil
}

func (s *pbsSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	nss, err := s.namespaces(ctx)
	if err != nil {
		return nil, err
	}
	var snaps []Snapshot
	for _, ns := range nss {
		var list []pbsSnapshot
		if err := s.getJSON(ctx, "snapshots", s.nsQuery(ns), &list); err != nil {
			return nil, err
		}
		guests, err := s.guestNames(ctx, ns, list)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			if !pbsID.MatchString(p.ID) || (p.Type != "vm" && p.Type != "ct" && p.Type != "host") || p.Time <= 0 {
				continue
			}
			kind := ""
			for _, f := range p.Files {
				switch {
				case strings.HasSuffix(f.Filename, ".pxar.didx"), strings.HasSuffix(f.Filename, ".mpxar.didx"):
					kind = KindFiles
				case strings.HasSuffix(f.Filename, ".img.fidx") && kind == "":
					kind = KindImage
				}
			}
			if kind == "" {
				continue
			}
			group := p.Type + "/" + p.ID
			key, name := ns+"\x1f"+group, group
			// A host may back up files one day and only a disk image the
			// next. The two cannot be compared with each other.
			if kind == KindImage && p.Type != "vm" {
				key, name = key+"\x1fimages", group+" (disk images)"
			}
			if ns != "" {
				name = ns + ": " + name
			}
			if guest := guests[group]; guest != "" {
				name += NameSep + guest
			}
			t := time.Unix(p.Time, 0).UTC()
			snap := Snapshot{
				ID:           group + "/" + t.Format("2006-01-02T15:04:05Z"),
				Workload:     key,
				WorkloadName: name,
				Kind:         kind,
				Label:        firstLine(p.Comment),
				Time:         t,
				Size:         p.Size,
				Verify:       p.verify(),
				Owner:        p.Owner,
				Crypt:        p.crypt(),
			}
			snaps = append(snaps, snap)
			if s.vmFiles && p.Type == "vm" && kind == KindImage {
				// The files inside the disks go by the name of the machine.
				snap.Workload, snap.Kind = key+filesSuffix, KindFiles
				snaps = append(snaps, snap)
			}
		}
	}
	return snaps, nil
}

// NameSep stands between the ID of a machine and the name people know it
// by. What is in front of it is the name the machine has without one.
const NameSep = " · "

// guestNames tells what the machines of a namespace are called, by
// "type/id". Proxmox Backup Server only knows IDs such as vm/121. The name
// is in the notes: Proxmox VE writes the name of the guest into those of
// every backup, and the notes of a group, where somebody wrote some, say it
// on purpose and win.
func (s *pbsSource) guestNames(ctx context.Context, ns string, snaps []pbsSnapshot) (map[string]string, error) {
	var groups []struct {
		Type    string `json:"backup-type"`
		ID      string `json:"backup-id"`
		Comment string `json:"comment"`
	}
	if err := s.getJSON(ctx, "groups", s.nsQuery(ns), &groups); err != nil {
		return nil, err
	}
	names := map[string]string{}
	newest := map[string]int64{}
	for _, p := range snaps {
		group := p.Type + "/" + p.ID
		if p.Time > newest[group] {
			newest[group], names[group] = p.Time, guestName(p.Comment, p.ID)
		}
	}
	for _, g := range groups {
		if name := guestName(g.Comment, g.ID); name != "" {
			names[g.Type+"/"+g.ID] = name
		}
	}
	return names, nil
}

// guestName is the first line of a note as far as it can serve as a name.
func guestName(note, id string) string {
	name := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, firstLine(note))
	name = strings.TrimSpace(strings.ReplaceAll(name, strings.TrimSpace(NameSep), " "))
	if r := []rune(name); len(r) > 60 {
		name = strings.TrimSpace(string(r[:60]))
	}
	if name == id {
		return ""
	}
	return name
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}

// ref addresses a snapshot in API parameters.
func (s *pbsSource) ref(snap Snapshot) (url.Values, error) {
	ns, _, ok := strings.Cut(snap.Workload, "\x1f")
	parts := strings.Split(snap.ID, "/")
	if !ok || len(parts) != 3 {
		return nil, fmt.Errorf("invalid snapshot reference %q", snap.ID)
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", parts[2])
	if err != nil || !pbsID.MatchString(parts[1]) {
		return nil, fmt.Errorf("invalid snapshot reference %q", snap.ID)
	}
	q := s.nsQuery(ns)
	q.Set("backup-type", parts[0])
	q.Set("backup-id", parts[1])
	q.Set("backup-time", strconv.FormatInt(t.Unix(), 10))
	return q, nil
}

func cloneQuery(q url.Values) url.Values {
	c := url.Values{}
	for k, v := range q {
		c[k] = append([]string(nil), v...)
	}
	return c
}

func (s *pbsSource) files(ctx context.Context, q url.Values) ([]pbsFile, error) {
	var files []pbsFile
	if err := s.getJSON(ctx, "files", q, &files); err != nil {
		return nil, err
	}
	for _, f := range files {
		if s.key == nil && f.sealed() {
			return nil, errNoKey
		}
	}
	return files, nil
}

type pbsEntry struct {
	Filepath string `json:"filepath"`
	Text     string `json:"text"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
	MTime    int64  `json:"mtime"`
}

func b64(p string) string { return base64.StdEncoding.EncodeToString([]byte(p)) }

// A file reference is "<archive>|<base64 path>". For split archives the
// archive is the .mpxar.didx name and the path is archive-internal; for
// classic archives the archive is empty and the path includes it.
func pbsRef(archive, b64path string) string { return archive + "|" + b64path }

func (s *pbsSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	q, err := s.ref(snap)
	if err != nil {
		return err
	}
	files, err := s.files(ctx, q)
	if err != nil {
		return err
	}
	has := func(suffix string) bool {
		return slices.ContainsFunc(files, func(f pbsFile) bool { return strings.HasSuffix(f.Filename, suffix) })
	}
	if snap.Kind == KindImage {
		if !has(".img.fidx") {
			return &UnsupportedError{Reason: "the snapshot contains no disk image"}
		}
		return s.imageManifest(ctx, q, files, fn)
	}
	if strings.HasSuffix(snap.Workload, filesSuffix) || slices.ContainsFunc(files, pbsFile.sealed) {
		return s.insideManifest(ctx, q, snap, files, fn)
	}
	if !has("pxar.didx") {
		return &UnsupportedError{Reason: "the snapshot contains no file archive"}
	}
	for _, f := range files {
		split := strings.HasSuffix(f.Filename, ".mpxar.didx")
		if !split && !strings.HasSuffix(f.Filename, ".pxar.didx") {
			continue
		}
		archive := f.Filename
		prefix := "/" + strings.TrimSuffix(archive, ".didx")
		list := func(ctx context.Context, d treeDir) ([]Entry, []treeDir, error) {
			cq := cloneQuery(q)
			cq.Set("filepath", d.ref)
			if split {
				cq.Set("archive-name", archive)
			}
			var entries []pbsEntry
			if err := s.getJSON(ctx, "catalog", cq, &entries); err != nil {
				return nil, nil, err
			}
			var out []Entry
			var dirs []treeDir
			for _, e := range entries {
				if e.Text == "" || e.Text == "." || e.Text == ".." || strings.Contains(e.Text, "/") {
					continue
				}
				p := normPath(d.path + "/" + e.Text)
				switch e.Type {
				case "f":
					ref := pbsRef("", e.Filepath)
					if split {
						ref = pbsRef(archive, e.Filepath)
					}
					out = append(out, Entry{Path: p, Size: e.Size, MTime: e.MTime * int64(time.Second), Ref: ref})
				case "d":
					if !snap.skips(p) {
						dirs = append(dirs, treeDir{ref: e.Filepath, path: p})
					}
				}
			}
			return out, dirs, nil
		}
		if snap.skips(prefix) {
			continue
		}
		root := treeDir{ref: b64("/" + archive), path: prefix}
		if split {
			root.ref = b64("/")
		}
		if err := walkTree(ctx, root, 4, list, fn); err != nil {
			return err
		}
	}
	return nil
}

func (s *pbsSource) Contents(ctx context.Context, snap Snapshot, want []Entry, all bool, fn ContentFunc) error {
	if len(want) == 0 {
		return nil
	}
	q, err := s.ref(snap)
	if err != nil {
		return err
	}
	if snap.Kind == KindImage {
		return s.imageContents(ctx, q, want, fn)
	}
	if strings.Count(want[0].Ref, "|") != 1 || want[0].Ref == "|" {
		return s.insideContents(ctx, q, snap, want, fn)
	}
	if !preferStream(len(want), snap, all, 30*time.Millisecond) {
		failed := fileFailures{probe: s.Probe}
		for _, e := range want {
			archive, path64, ok := strings.Cut(e.Ref, "|")
			if !ok {
				continue
			}
			cq := cloneQuery(q)
			cq.Set("filepath", path64)
			if archive != "" {
				cq.Set("archive-name", archive)
			}
			body, err := s.get(ctx, "pxar-file-download", cq)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var ue *UnsupportedError
				if errors.As(err, &ue) {
					return err
				}
				if err := failed.add(ctx); err != nil {
					return err
				}
				continue
			}
			err = fn(e, body)
			body.Close()
			if err != nil {
				return err
			}
		}
		return failed.done(ctx)
	}

	// One compressed tar stream per archive.
	byArchive := map[string]map[string]Entry{}
	for _, e := range want {
		parts := strings.SplitN(strings.TrimPrefix(e.Path, "/"), "/", 2)
		if len(parts) != 2 {
			continue
		}
		if byArchive[parts[0]] == nil {
			byArchive[parts[0]] = map[string]Entry{}
		}
		byArchive[parts[0]]["/"+parts[1]] = e
	}
	names := make([]string, 0, len(byArchive))
	for n := range byArchive {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		archive := name + ".didx"
		cq := cloneQuery(q)
		cq.Set("tar", "1")
		if strings.HasSuffix(name, ".mpxar") {
			cq.Set("archive-name", archive)
			cq.Set("filepath", b64("/"))
		} else {
			cq.Set("filepath", b64("/"+archive))
		}
		body, err := s.get(ctx, "pxar-file-download", cq)
		if err != nil {
			return err
		}
		err = readArchiveTar(body, archive, byArchive[name], fn)
		body.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// readArchiveTar reads the zstd compressed tar the server produces for an
// archive root. The server may or may not prefix entries with the archive
// name. The first entry decides for the whole stream, so that a directory
// named like the archive cannot stand in for other files.
func readArchiveTar(r io.Reader, archive string, want map[string]Entry, fn ContentFunc) error {
	zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return fmt.Errorf("open archive stream: %w", err)
	}
	defer zr.Close()
	prefix, first := "", true
	canon := func(name string) string {
		p := tarPath(name)
		if first {
			first = false
			for _, a := range []string{"/" + archive, "/" + strings.TrimSuffix(archive, ".didx")} {
				if p == a || strings.HasPrefix(p, a+"/") {
					prefix = a
				}
			}
		}
		if prefix == "" {
			return p
		}
		rest, ok := strings.CutPrefix(p, prefix+"/")
		if !ok {
			return ""
		}
		return "/" + rest
	}
	return readTar(zr, canon, want, fn)
}

var (
	fidxMagic = []byte{47, 127, 65, 237, 145, 253, 15, 205}
)

const fidxHeader = 4096

type fidx struct {
	size      int64
	chunkSize int64
	digests   []byte
}

func (s *pbsSource) readFidx(ctx context.Context, q url.Values, name string) (*fidx, error) {
	cq := cloneQuery(q)
	cq.Set("file-name", name)
	body, err := s.get(ctx, "download", cq)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	// 1 GiB of index describes a 128 TiB image; anything larger is not an index.
	raw, err := io.ReadAll(io.LimitReader(body, 1<<30))
	if err != nil {
		return nil, fmt.Errorf("read index %s: %w", name, err)
	}
	return parseFidx(raw, name)
}

func parseFidx(raw []byte, name string) (*fidx, error) {
	if len(raw) < fidxHeader || !bytes.Equal(raw[:8], fidxMagic) {
		return nil, fmt.Errorf("%s is not a fixed chunk index", name)
	}
	ix := &fidx{
		size:      int64(binary.LittleEndian.Uint64(raw[64:72])),
		chunkSize: int64(binary.LittleEndian.Uint64(raw[72:80])),
		digests:   raw[fidxHeader:],
	}
	if ix.chunkSize <= 0 || ix.size < 0 || len(ix.digests)%32 != 0 ||
		int64(len(ix.digests)/32) != (ix.size+ix.chunkSize-1)/ix.chunkSize {
		return nil, fmt.Errorf("index %s is inconsistent", name)
	}
	return ix, nil
}

// imageManifest lists a disk image as its fixed-size blocks. The block
// digest is the content ID, so changed blocks are known without reading any
// image data.
func (s *pbsSource) imageManifest(ctx context.Context, q url.Values, files []pbsFile, fn func(Entry) error) error {
	for _, f := range files {
		if !strings.HasSuffix(f.Filename, ".img.fidx") {
			continue
		}
		ix, err := s.readFidx(ctx, q, f.Filename)
		if err != nil {
			return err
		}
		disk := strings.TrimSuffix(f.Filename, ".fidx")
		n := len(ix.digests) / 32
		for i := 0; i < n; i++ {
			size := ix.chunkSize
			if i == n-1 {
				size = ix.size - int64(i)*ix.chunkSize
			}
			e := Entry{
				Path:      fmt.Sprintf("/%s/%08d", disk, i),
				Size:      size,
				ContentID: hex.EncodeToString(ix.digests[i*32 : i*32+32]),
				Ref:       f.Filename + "|" + strconv.Itoa(i),
			}
			if err := fn(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// imageContents hands the wanted blocks to fn.
func (s *pbsSource) imageContents(ctx context.Context, q url.Values, want []Entry, fn ContentFunc) error {
	r, err := s.openReader(ctx, q)
	if err != nil {
		return err
	}
	defer r.Close()
	type block struct {
		entry Entry
		disk  *chunked
		index int
	}
	disks := map[string]*chunked{}
	blocks := make([]block, 0, len(want))
	for _, e := range want {
		name, idx, ok := strings.Cut(e.Ref, "|")
		i, err := strconv.Atoi(idx)
		if !ok || err != nil {
			continue
		}
		d := disks[name]
		if d == nil {
			if d, err = r.archive(ctx, name); err != nil {
				return err
			}
			disks[name] = d
		}
		if i < 0 || i >= len(d.digests)/32 {
			continue
		}
		blocks = append(blocks, block{e, d, i})
	}
	for k, b := range blocks {
		for _, next := range blocks[k:min(k+1+r.ahead, len(blocks))] {
			next.disk.expect(next.index)
		}
		data, err := b.disk.wait(b.disk.expect(b.index))
		if err != nil {
			return err
		}
		if err := fn(b.entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

func (s *pbsSource) RestoreHint(snap Snapshot, p string) string {
	repo := " --repository " + shellQuote("USER@REALM@"+s.server+":"+s.store)
	if ns, _, _ := strings.Cut(snap.Workload, "\x1f"); ns != "" {
		repo += " --ns " + shellQuote(ns)
	}
	if p == "" || snap.Kind == KindImage {
		return "proxmox-backup-client restore " + shellQuote(snap.ID) + " <archive> /path/to/restore" + repo
	}
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
	// The client cannot reach the files inside the disks of a machine.
	if len(parts) != 2 || strings.HasSuffix(snap.Workload, filesSuffix) {
		return ""
	}
	return "proxmox-backup-client restore " + shellQuote(snap.ID) + " " + shellQuote(parts[0]) +
		" /path/to/restore --pattern " + shellQuote(literalPattern.Replace("/"+parts[1])) + repo
}
