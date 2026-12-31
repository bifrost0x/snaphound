package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func init() {
	fields := []Field{
		{Key: "storage", Label: "Storage", Type: "select", Target: true, Required: true,
			Options: []string{"filesystem", "s3", "b2", "sftp"}, Default: "filesystem"},
		{Key: "path", Places: []string{"filesystem", "sftp"}, Label: "Path", Type: "text", Target: true, Placeholder: "/backups/kopia",
			Help: "Repository directory for filesystem and SFTP storage."},
		{Key: "bucket", Places: []string{"s3", "b2"}, Label: "Bucket", Type: "text", Target: true, Help: "For S3 and B2 storage."},
		{Key: "prefix", Places: []string{"s3", "b2"}, More: true, Label: "Prefix", Type: "text"},
		{Key: "endpoint", Places: []string{"s3"}, Label: "S3 endpoint", Type: "text", Target: true, Placeholder: "s3.example.com:9000",
			Help: "Start with http:// for a server without TLS."},
		{Key: "region", Places: []string{"s3"}, More: true, Label: "S3 region", Type: "text"},
		{Key: "access_key", Places: []string{"s3", "b2"}, Label: "Access key ID", Type: "text", Help: "S3 access key or B2 key ID."},
		{Key: "secret_key", Places: []string{"s3", "b2"}, Label: "Secret key", Type: "password", Secret: true,
			Help: "S3 secret access key or B2 application key."},
		{Key: "host", Places: []string{"sftp"}, Label: "SFTP host", Type: "text", Target: true},
		{Key: "port", Places: []string{"sftp"}, More: true, Label: "SFTP port", Type: "text", Target: true, Placeholder: "22"},
		{Key: "username", Places: []string{"sftp"}, Label: "SFTP user", Type: "text"},
		{Key: "password", Label: "Repository password", Type: "password", Secret: true, Required: true},
		caField,
	}
	register(Kind{
		ID:          "kopia",
		Name:        "Kopia",
		Description: "Kopia repositories on local disk, S3-compatible storage, B2 or SFTP.",
		Tools:       []string{"kopia"},
		Fields:      append(fields, sshFields...),
		PlaceField:  "storage",
		Places: []Place{
			{ID: "filesystem", Label: "Folder on this server"},
			{ID: "s3", Label: "S3"},
			{ID: "b2", Label: "Backblaze B2"},
			{ID: "sftp", Label: "SFTP"},
		},
	}, openKopia)
}

type kopiaSource struct {
	env     Env
	connect []string
	vars    map[string]string
	config  string // connection with a cache
	whole   string // connection without one, for reading a whole backup

	connMu    sync.Mutex
	connected bool

	mu    sync.Mutex
	roots map[string]string // snapshot manifest ID -> root directory object
}

var (
	kopiaObj  = regexp.MustCompile(`^[A-Za-z0-9]{8,128}$`)
	plainWord = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
)

func openKopia(env Env, cfg, sec map[string]string) (Source, error) {
	s := &kopiaSource{
		env:    env,
		config: filepath.Join(env.RunDir, "kopia", "repository.config"),
		whole:  filepath.Join(env.RunDir, "kopia", "whole.config"),
		vars: map[string]string{
			"KOPIA_PASSWORD":               sec["password"],
			"KOPIA_CHECK_FOR_UPDATES":      "false",
			"KOPIA_DISABLE_REPOSITORY_LOG": "true",
		},
		roots: map[string]string{},
	}
	need := func(keys ...string) error {
		for _, k := range keys {
			if cfg[k] == "" && sec[k] == "" {
				return fmt.Errorf("%s is required for %s storage", k, cfg["storage"])
			}
		}
		return nil
	}
	for _, k := range []string{"bucket", "prefix", "endpoint", "region", "access_key", "host", "port", "username"} {
		if v := cfg[k]; v != "" && !plainWord.MatchString(v) {
			return nil, fmt.Errorf("%s contains unsupported characters", k)
		}
	}
	if pemText := cfg["ca_cert"]; pemText != "" {
		p, err := caFile(env, pemText)
		if err != nil {
			return nil, err
		}
		s.vars["SSL_CERT_FILE"] = p
	}
	switch cfg["storage"] {
	case "filesystem":
		if err := need("path"); err != nil {
			return nil, err
		}
		p, err := localPath(env, cfg["path"])
		if err != nil {
			return nil, err
		}
		s.connect = []string{"filesystem", "--path=" + p}
	case "s3":
		if err := need("bucket", "access_key", "secret_key"); err != nil {
			return nil, err
		}
		s.connect = []string{"s3", "--bucket=" + cfg["bucket"]}
		if v := cfg["endpoint"]; v != "" {
			if plain, ok := strings.CutPrefix(v, "http://"); ok {
				v = plain
				s.connect = append(s.connect, "--disable-tls")
			}
			s.connect = append(s.connect, "--endpoint="+strings.TrimPrefix(v, "https://"))
		}
		if v := cfg["region"]; v != "" {
			s.connect = append(s.connect, "--region="+v)
		}
		if v := cfg["prefix"]; v != "" {
			s.connect = append(s.connect, "--prefix="+v)
		}
		s.vars["AWS_ACCESS_KEY_ID"] = cfg["access_key"]
		s.vars["AWS_SECRET_ACCESS_KEY"] = sec["secret_key"]
	case "b2":
		if err := need("bucket", "access_key", "secret_key"); err != nil {
			return nil, err
		}
		s.connect = []string{"b2", "--bucket=" + cfg["bucket"]}
		if v := cfg["prefix"]; v != "" {
			s.connect = append(s.connect, "--prefix="+v)
		}
		s.vars["B2_KEY_ID"] = cfg["access_key"]
		s.vars["B2_KEY"] = sec["secret_key"]
	case "sftp":
		if err := need("path", "host", "username", "ssh_key"); err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg["ssh_known_hosts"]) == "" {
			return nil, errors.New("SSH known hosts are required for SFTP repositories")
		}
		if !strings.HasPrefix(cfg["path"], "/") || strings.ContainsAny(cfg["path"], "\x00\n") {
			return nil, errors.New("SFTP path must be absolute")
		}
		// Kopia's own SSH knows fewer kinds of host key than the system's,
		// post-quantum keys among them, and refuses a list that holds one.
		// The ssh of the system connects instead, as it does for restic
		// and Borg.
		opts, err := sshFiles(env, sec["ssh_key"], cfg["ssh_known_hosts"])
		if err != nil {
			return nil, err
		}
		// Kopia splits the arguments at spaces.
		if strings.ContainsAny(env.RunDir, " \t") {
			return nil, fmt.Errorf("the run directory %q holds a space, which Kopia over SFTP cannot pass on", env.RunDir)
		}
		s.connect = []string{"sftp", "--path=" + cfg["path"], "--host=" + cfg["host"],
			"--username=" + cfg["username"],
			"--external", "--ssh-command=ssh", "--ssh-args=" + strings.Join(opts, " ")}
		if v := cfg["port"]; v != "" {
			s.connect = append(s.connect, "--port="+v)
		}
	default:
		return nil, fmt.Errorf("unsupported storage %q", cfg["storage"])
	}
	return s, nil
}

func (s *kopiaSource) cmd(args ...string) execx.Cmd { return s.with(s.config, args...) }

func (s *kopiaSource) with(config string, args ...string) execx.Cmd {
	full := append([]string{"--config-file=" + config, "--disable-file-logging",
		"--no-persist-credentials", "--timezone=utc"}, args...)
	return execx.Cmd{Name: "kopia", Args: full, Env: s.vars, WorkDir: s.env.WorkDir}
}

// ensure connects once per source instance; a failure is tried again the
// next time.
//
// Kopia writes everything it reads to its cache and waits for the disk after
// each piece, which takes far longer than reading a small file. The cache saves
// loading the index again for every folder that is listed, so only reading a
// whole backup goes without. That is a second connection.
func (s *kopiaSource) ensure(ctx context.Context) error {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.connected {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.config), 0o700); err != nil {
		return fmt.Errorf("prepare kopia directory: %w", err)
	}
	if err := s.connectAs(ctx, s.config, "--cache-directory="+filepath.Join(s.env.WorkDir, "kopia-cache")); err != nil {
		return err
	}
	if err := s.connectAs(ctx, s.whole, "--content-cache-size-mb=0"); err != nil {
		return err
	}
	s.connected = true
	return nil
}

// connectAs writes the config file of a connection. It is read-only and uses an
// identity of its own, so this client can never become the repository's
// maintenance owner.
func (s *kopiaSource) connectAs(ctx context.Context, config, cache string) error {
	args := append([]string{"repository", "connect"}, s.connect...)
	args = append(args, "--readonly", "--no-check-for-updates", cache,
		"--override-hostname=snaphound", "--override-username=snaphound")
	_, err := s.with(config, args...).Output(ctx, 1<<20)
	var xe *execx.Error
	if errors.As(err, &xe) && strings.Contains(xe.Stderr, "invalid repository password") {
		err = errors.New("wrong repository password")
	}
	return err
}

func (s *kopiaSource) Probe(ctx context.Context) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	_, err := s.cmd("repository", "status").Output(ctx, 1<<20)
	return err
}

type kopiaSnapshot struct {
	ID     string `json:"id"`
	Source struct {
		Host string `json:"host"`
		User string `json:"userName"`
		Path string `json:"path"`
	} `json:"source"`
	Description string    `json:"description"`
	StartTime   time.Time `json:"startTime"`
	Incomplete  string    `json:"incomplete"`
	Stats       struct {
		TotalSize int64 `json:"totalSize"`
	} `json:"stats"`
	RootEntry struct {
		Obj string `json:"obj"`
	} `json:"rootEntry"`
}

func (s *kopiaSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	out, err := s.cmd("snapshot", "list", "--all", "--json").Output(ctx, 256<<20)
	if err != nil {
		return nil, err
	}
	var raw []kopiaSnapshot
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("parse kopia snapshot list: %w", err)
	}
	snaps := make([]Snapshot, 0, len(raw))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range raw {
		if r.Incomplete != "" || !kopiaObj.MatchString(r.ID) || !kopiaObj.MatchString(r.RootEntry.Obj) {
			continue
		}
		s.roots[r.ID] = r.RootEntry.Obj
		name := r.Source.User + "@" + r.Source.Host + ":" + r.Source.Path
		snaps = append(snaps, Snapshot{
			ID: r.ID, Workload: name, WorkloadName: name, Kind: KindFiles,
			Label: r.Description, Time: r.StartTime.UTC(), Size: r.Stats.TotalSize,
		})
	}
	return snaps, nil
}

func (s *kopiaSource) root(ctx context.Context, snap Snapshot) (string, error) {
	s.mu.Lock()
	obj, ok := s.roots[snap.ID]
	s.mu.Unlock()
	if ok {
		return obj, nil
	}
	if _, err := s.Snapshots(ctx); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if obj, ok = s.roots[snap.ID]; ok {
		return obj, nil
	}
	return "", fmt.Errorf("snapshot %s is no longer in the repository", snap.ID)
}

type kopiaDir struct {
	Entries []struct {
		Name  string    `json:"name"`
		Type  string    `json:"type"`
		Size  int64     `json:"size"`
		MTime time.Time `json:"mtime"`
		Obj   string    `json:"obj"`
	} `json:"entries"`
}

func (s *kopiaSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	root, err := s.root(ctx, snap)
	if err != nil {
		return err
	}
	list := func(ctx context.Context, d treeDir) ([]Entry, []treeDir, error) {
		out, err := s.cmd("show", d.ref).Output(ctx, 1<<30)
		if err != nil {
			return nil, nil, err
		}
		var dir kopiaDir
		if err := json.Unmarshal(out, &dir); err != nil {
			return nil, nil, fmt.Errorf("parse kopia directory %s: %w", d.path, err)
		}
		var files []Entry
		var dirs []treeDir
		for _, e := range dir.Entries {
			if !kopiaObj.MatchString(e.Obj) || e.Name == "" || strings.Contains(e.Name, "/") {
				continue
			}
			p := normPath(d.path + "/" + e.Name)
			switch e.Type {
			case "f":
				files = append(files, Entry{Path: p, Size: e.Size, MTime: e.MTime.UnixNano(),
					ContentID: e.Obj, Ref: e.Obj})
			case "d":
				if !snap.skips(p) {
					dirs = append(dirs, treeDir{ref: e.Obj, path: p})
				}
			}
		}
		return files, dirs, nil
	}
	return walkTree(ctx, treeDir{ref: root, path: "/"}, 4, list, fn)
}

func (s *kopiaSource) Contents(ctx context.Context, snap Snapshot, want []Entry, all bool, fn ContentFunc) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	if len(want) == 0 {
		return nil
	}
	if preferStream(len(want), snap, all, 50*time.Millisecond) {
		if !kopiaObj.MatchString(snap.ID) {
			return fmt.Errorf("invalid snapshot id %q", snap.ID)
		}
		set := wantSet(want)
		return s.with(s.whole, "restore", snap.ID, "/dev/stdout", "--mode=tar", "--no-progress").
			Stream(ctx, func(r io.Reader) error { return readTar(r, tarPath, set, fn) })
	}
	want = slices.DeleteFunc(slices.Clone(want), func(e Entry) bool { return !kopiaObj.MatchString(e.Ref) })
	return fetchEach(ctx, 4, want, func(e Entry) execx.Cmd { return s.cmd("show", e.Ref) },
		func(*execx.Error) bool { return true }, s.Probe, fn)
}

func (s *kopiaSource) RestoreHint(snap Snapshot, p string) string {
	return "kopia restore " + shellQuote(snap.ID+p) + " /path/to/restore"
}
