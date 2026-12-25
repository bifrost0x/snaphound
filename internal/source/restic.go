package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func init() {
	fields := []Field{
		{Key: "repository", Label: "Repository", Type: "text", Target: true, Required: true,
			Placeholder: "/repos/nas  ·  rest:https://host:8000/nas  ·  s3:https://s3.example/bucket",
			Help:        "Local path, REST server, S3, B2, Azure, Google Cloud Storage or SFTP location, as you would pass to restic -r."},
		{Key: "password", Label: "Repository password", Type: "password", Secret: true, Required: true},
		{Key: "rest_username", Label: "REST server user", Type: "text", Places: []string{"rest"}},
		{Key: "rest_password", Label: "REST server password", Type: "password", Secret: true, Places: []string{"rest"}},
		{Key: "aws_access_key_id", Label: "S3 access key ID", Type: "text", Places: []string{"s3"}},
		{Key: "aws_secret_access_key", Label: "S3 secret access key", Type: "password", Secret: true, Places: []string{"s3"}},
		{Key: "b2_account_id", Label: "B2 key ID", Type: "text", Places: []string{"b2"}},
		{Key: "b2_account_key", Label: "B2 application key", Type: "password", Secret: true, Places: []string{"b2"}},
		caField,
	}
	register(Kind{
		ID:          "restic",
		Name:        "restic",
		Description: "restic repositories on local disk, REST server, S3-compatible storage, B2 or SFTP.",
		Tools:       []string{"restic"},
		Fields:      append(fields, sshFields...),
		PlaceField:  "repository",
		Places: []Place{
			{ID: "folder", Label: "Folder on this server", Placeholder: "/backups/nas"},
			{ID: "rest", Label: "REST server", Prefix: "rest:", Placeholder: "rest:http://nas.lan:8000/nas"},
			{ID: "s3", Label: "S3", Prefix: "s3:", Placeholder: "s3:https://s3.example.com/bucket"},
			{ID: "b2", Label: "Backblaze B2", Prefix: "b2:", Placeholder: "b2:bucket:path"},
			{ID: "sftp", Label: "SFTP", Prefix: "sftp:", Placeholder: "sftp:user@nas.lan:/backups/nas"},
		},
	}, openRestic)
}

type resticSource struct {
	env  Env
	repo string
	vars map[string]string
	opts []string
}

var resticRemote = regexp.MustCompile(`^(rest|s3|sftp|b2|azure|gs|swift):`)

func openRestic(env Env, cfg, sec map[string]string) (Source, error) {
	repo := cfg["repository"]
	s := &resticSource{env: env}
	switch {
	case strings.HasPrefix(repo, "local:"), filepath.IsAbs(repo):
		p, err := localPath(env, strings.TrimPrefix(repo, "local:"))
		if err != nil {
			return nil, err
		}
		repo = p
	case resticRemote.MatchString(repo):
		_, loc, _ := strings.Cut(repo, ":")
		if u, err := url.Parse(loc); err == nil && u.User != nil {
			if _, has := u.User.Password(); has {
				return nil, errors.New("enter the user and password in their own fields, not in the repository location")
			}
		}
	default:
		return nil, errors.New("repository must be an absolute path or start with rest:, s3:, sftp:, b2:, azure:, gs: or swift:")
	}
	s.repo = repo
	s.vars = map[string]string{
		"RESTIC_REPOSITORY":   repo,
		"RESTIC_PASSWORD":     sec["password"],
		"RESTIC_CACHE_DIR":    filepath.Join(env.WorkDir, "cache"),
		"RESTIC_PROGRESS_FPS": "0",
	}
	set := func(env, v string) {
		if v != "" {
			s.vars[env] = v
		}
	}
	set("RESTIC_REST_USERNAME", cfg["rest_username"])
	set("RESTIC_REST_PASSWORD", sec["rest_password"])
	set("AWS_ACCESS_KEY_ID", cfg["aws_access_key_id"])
	set("AWS_SECRET_ACCESS_KEY", sec["aws_secret_access_key"])
	set("B2_ACCOUNT_ID", cfg["b2_account_id"])
	set("B2_ACCOUNT_KEY", sec["b2_account_key"])

	if pemText := cfg["ca_cert"]; pemText != "" {
		p, err := caFile(env, pemText)
		if err != nil {
			return nil, err
		}
		s.vars["SSL_CERT_FILE"] = p
	}
	if strings.HasPrefix(repo, "sftp:") {
		if strings.TrimSpace(cfg["ssh_known_hosts"]) == "" {
			return nil, errors.New("SSH known hosts are required for SFTP repositories")
		}
		if !sftpHost.MatchString(repo) && !sftpURLHost.MatchString(repo) {
			return nil, errors.New("invalid SFTP host")
		}
		opts, err := sshFiles(env, sec["ssh_key"], cfg["ssh_known_hosts"])
		if err != nil {
			return nil, err
		}
		s.opts = []string{"-o", "sftp.args=" + strings.Join(opts, " ")}
	}
	return s, nil
}

// These match "[user@]host" at the start of an SFTP location, as
// sftp:user@host:/path and as sftp://user@host:port/path. ssh would take a
// host that starts with a dash for an option; the user may contain another @,
// as in user@domain@host.
var (
	sftpHost    = regexp.MustCompile(`^sftp:(?:[A-Za-z0-9_][^@:/%\s]*@){0,2}[A-Za-z0-9][^@:/%\s]*:`)
	sftpURLHost = regexp.MustCompile(`^sftp://(?:[A-Za-z0-9_][^@:/%\s]*@){0,2}[A-Za-z0-9\[][^@/%\s]*/`)
)

func (s *resticSource) cmd(args ...string) execx.Cmd {
	full := append([]string{"--no-lock", "--quiet"}, s.opts...)
	return execx.Cmd{Name: "restic", Args: append(full, args...), Env: s.vars, WorkDir: s.env.WorkDir}
}

func (s *resticSource) Probe(ctx context.Context) error {
	_, err := s.cmd("snapshots", "--json", "--latest", "1").Output(ctx, 16<<20)
	return resticErr(err)
}

func resticErr(err error) error {
	switch execx.ExitCode(err) {
	case 10:
		return errors.New("repository does not exist at this location")
	case 12:
		return errors.New("wrong repository password")
	}
	return err
}

type resticSnapshot struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Paths    []string  `json:"paths"`
	Tags     []string  `json:"tags"`
	Summary  *struct {
		TotalBytes int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

func (s *resticSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	out, err := s.cmd("snapshots", "--json").Output(ctx, 256<<20)
	if err != nil {
		return nil, resticErr(err)
	}
	var raw []resticSnapshot
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("parse restic snapshot list: %w", err)
	}
	snaps := make([]Snapshot, 0, len(raw))
	for _, r := range raw {
		if !hexID.MatchString(r.ID) {
			continue
		}
		paths := strings.Join(r.Paths, ", ")
		sn := Snapshot{
			ID:           r.ID,
			Workload:     r.Hostname + "\x1f" + strings.Join(r.Paths, "\x1f"),
			WorkloadName: r.Hostname + ":" + paths,
			Kind:         KindFiles,
			Label:        strings.Join(r.Tags, ", "),
			Time:         r.Time.UTC(),
		}
		if r.Summary != nil {
			sn.Size = r.Summary.TotalBytes
		}
		snaps = append(snaps, sn)
	}
	return snaps, nil
}

var hexID = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

type resticNode struct {
	MessageType string    `json:"message_type"`
	Type        string    `json:"type"`
	Path        string    `json:"path"`
	Size        int64     `json:"size"`
	MTime       time.Time `json:"mtime"`
	CTime       time.Time `json:"ctime"`
}

func (s *resticSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	if !hexID.MatchString(snap.ID) {
		return fmt.Errorf("invalid snapshot id %q", snap.ID)
	}
	err := s.cmd("ls", "--json", "--recursive", snap.ID).Stream(ctx, func(r io.Reader) error {
		dec := json.NewDecoder(r)
		for {
			var n resticNode
			if err := dec.Decode(&n); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return fmt.Errorf("parse restic listing: %w", err)
			}
			if n.MessageType != "node" || n.Type != "file" {
				continue
			}
			e := Entry{Path: normPath(n.Path), Size: n.Size, MTime: n.MTime.UnixNano(), Ref: n.Path}
			if !n.CTime.IsZero() {
				e.Token = strconv.FormatInt(n.CTime.UnixNano(), 36)
			}
			if err := fn(e); err != nil {
				return err
			}
		}
	})
	return resticErr(err)
}

func (s *resticSource) Contents(ctx context.Context, snap Snapshot, want []Entry, all bool, fn ContentFunc) error {
	if !hexID.MatchString(snap.ID) {
		return fmt.Errorf("invalid snapshot id %q", snap.ID)
	}
	if len(want) == 0 {
		return nil
	}
	if !preferStream(len(want), snap, all, 800*time.Millisecond) {
		failed := fileFailures{probe: s.Probe}
		for _, e := range want {
			err := s.cmd("dump", "--", snap.ID, e.Ref).Stream(ctx, func(r io.Reader) error {
				return fn(e, r)
			})
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var xe *execx.Error
				if errors.As(err, &xe) && xe.ExitCode == 1 {
					if err := failed.add(ctx); err != nil {
						return err
					}
					continue
				}
				return resticErr(err)
			}
		}
		return failed.done(ctx)
	}
	set := wantSet(want)
	err := s.cmd("dump", "--archive", "tar", "--", snap.ID, "/").Stream(ctx, func(r io.Reader) error {
		return readTar(r, tarPath, set, fn)
	})
	return resticErr(err)
}

func (s *resticSource) RestoreHint(snap Snapshot, p string) string {
	repo := s.repo
	if i := strings.Index(repo, ":"); i > 0 && strings.Contains(repo, "://") {
		if u, err := url.Parse(repo[i+1:]); err == nil && u.User != nil {
			u.User = nil
			repo = repo[:i+1] + u.String()
		}
	}
	id := snap.ID
	if len(id) > 8 {
		id = id[:8]
	}
	cmd := "restic -r " + shellQuote(repo) + " restore " + id + " --target /path/to/restore"
	if p != "" {
		cmd += " --include " + shellQuote(literalPattern.Replace(p))
	}
	return cmd
}
