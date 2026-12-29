package source

import (
	"bufio"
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
	"time"
	"unicode/utf8"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func init() {
	fields := []Field{
		{Key: "repository", Label: "Repository", Type: "text", Target: true, Required: true,
			Placeholder: "/repos/borg  ·  ssh://borg@nas:22/./backups/host",
			Help:        "Local path or ssh:// location of a Borg 1.x repository."},
		{Key: "passphrase", Label: "Passphrase", Type: "password", Secret: true,
			Help: "Leave empty for unencrypted repositories."},
		{Key: "keyfile", Label: "Key file", Type: "textarea", More: true, Secret: true,
			Help: "Contents of the exported key, only for repositories in keyfile mode."},
		{Key: "group_by", Label: "Group archives by", Type: "select", More: true,
			Options: []string{"series", "hostname", "repository"}, Default: "series",
			Help: "series strips the trailing date from archive names; repository treats all archives as one machine."},
		{Key: "remote_path", Label: "Remote borg executable", Type: "text", More: true, Places: []string{"ssh"}, Placeholder: "borg"},
	}
	register(Kind{
		ID:          "borg",
		Name:        "BorgBackup",
		Description: "Borg 1.x repositories on local disk or over SSH.",
		Tools:       []string{"borg"},
		Fields:      append(fields, sshFields...),
		PlaceField:  "repository",
		Places: []Place{
			{ID: "folder", Label: "Folder on this server", Placeholder: "/backups/borg"},
			{ID: "ssh", Label: "Another server over SSH", Prefix: "ssh://", Placeholder: "ssh://borg@nas.lan:22/./backups/host"},
		},
	}, openBorg)
}

type borgSource struct {
	env     Env
	repo    string
	vars    map[string]string
	groupBy string
}

var borgRemote = regexp.MustCompile(`^(ssh://[^\s]+|[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\s]+)$`)

func openBorg(env Env, cfg, sec map[string]string) (Source, error) {
	repo := cfg["repository"]
	remote := false
	switch {
	case filepath.IsAbs(repo):
		p, err := localPath(env, repo)
		if err != nil {
			return nil, err
		}
		repo = p
	case borgRemote.MatchString(repo):
		remote = true
		if strings.HasPrefix(strings.TrimPrefix(repo, "ssh://"), "-") {
			return nil, errors.New("invalid SSH host")
		}
	default:
		return nil, errors.New("repository must be an absolute path or an ssh:// location")
	}
	base := filepath.Join(env.WorkDir, "borg")
	s := &borgSource{env: env, repo: repo, groupBy: cfg["group_by"]}
	s.vars = map[string]string{
		"BORG_REPO":       repo,
		"BORG_PASSPHRASE": sec["passphrase"],
		"BORG_BASE_DIR":   base,
		// Reading an unencrypted repository is harmless; the prompt exists
		// to stop backups from being written to an impostor.
		"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "yes",
	}
	if kf := strings.TrimSpace(sec["keyfile"]); kf != "" {
		if err := os.MkdirAll(env.RunDir, 0o700); err != nil {
			return nil, fmt.Errorf("prepare run directory: %w", err)
		}
		p := filepath.Join(env.RunDir, "borg-keyfile")
		if err := os.WriteFile(p, []byte(kf+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write borg key file: %w", err)
		}
		s.vars["BORG_KEY_FILE"] = p
	}
	if remote {
		if strings.TrimSpace(cfg["ssh_known_hosts"]) == "" {
			return nil, errors.New("SSH known hosts are required for SSH repositories")
		}
		opts, err := sshFiles(env, sec["ssh_key"], cfg["ssh_known_hosts"])
		if err != nil {
			return nil, err
		}
		s.vars["BORG_RSH"] = "ssh " + strings.Join(opts, " ")
		if rp := cfg["remote_path"]; rp != "" {
			if !regexp.MustCompile(`^[A-Za-z0-9._/-]+$`).MatchString(rp) {
				return nil, errors.New("remote borg executable contains unsupported characters")
			}
			s.vars["BORG_REMOTE_PATH"] = rp
		}
	}
	return s, nil
}

// --bypass-lock keeps Borg from creating a lock in the repository, so
// read-only media work and nothing is ever written. A scan that races a
// running backup may fail and is retried.
func (s *borgSource) cmd(sub string, args ...string) execx.Cmd {
	full := append([]string{sub, "--bypass-lock"}, args...)
	return execx.Cmd{Name: "borg", Args: full, Env: s.vars, WorkDir: s.env.WorkDir}
}

func borgErr(err error) error {
	var xe *execx.Error
	if !errors.As(err, &xe) {
		return err
	}
	switch {
	case strings.Contains(xe.Stderr, "passphrase supplied") || strings.Contains(xe.Stderr, "PassphraseWrong"):
		return errors.New("wrong passphrase")
	case strings.Contains(xe.Stderr, "does not exist") || strings.Contains(xe.Stderr, "is not a valid repository"):
		return errors.New("no Borg repository at this location")
	}
	return err
}

func (s *borgSource) Probe(ctx context.Context) error {
	_, err := s.cmd("list", "--json", "--last", "1").Output(ctx, 16<<20)
	return borgErr(err)
}

type borgArchive struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Start    string `json:"start"`
	Hostname string `json:"hostname"`
}

const borgTime = "2006-01-02T15:04:05.000000"

var seriesSuffix = regexp.MustCompile(`[-_. ]*[0-9][0-9T:._\-]*$`)

func (s *borgSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	out, err := s.cmd("list", "--json", "--format", "{name}{hostname}{start}{id}").Output(ctx, 256<<20)
	if err != nil {
		return nil, borgErr(err)
	}
	var raw struct {
		Archives []borgArchive `json:"archives"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("parse borg archive list: %w", err)
	}
	snaps := make([]Snapshot, 0, len(raw.Archives))
	for _, a := range raw.Archives {
		if a.Name == "" || strings.HasSuffix(a.Name, ".checkpoint") {
			continue
		}
		t, err := time.Parse(borgTime, a.Start)
		if err != nil {
			if t, err = time.Parse("2006-01-02T15:04:05", a.Start); err != nil {
				return nil, fmt.Errorf("parse time of archive %q: %w", a.Name, err)
			}
		}
		var group string
		switch s.groupBy {
		case "repository":
			group = "all archives"
		case "hostname":
			group = a.Hostname
		default:
			group = seriesSuffix.ReplaceAllString(a.Name, "")
		}
		if group == "" {
			group = a.Name
		}
		if !hexID.MatchString(a.ID) {
			return nil, fmt.Errorf("archive %q has no valid ID", a.Name)
		}
		// A name can be given to another archive later, the ID cannot.
		snaps = append(snaps, Snapshot{
			ID: "~" + a.ID, Workload: group, WorkloadName: group, Kind: KindFiles,
			Label: a.Name, Time: t.UTC(),
		})
	}
	return snaps, nil
}

// borgPaths is how many files are named on the command line.
const borgPaths = 200

type borgItem struct {
	Type  string `json:"type"`
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	MTime string `json:"mtime"`
	CTime string `json:"ctime"`
	// Link is set on the second and further names of a hard-linked file.
	Link string `json:"linktarget"`
}

// borgTarPath maps a path in an exported archive to the one in Borg's JSON
// listing, which has a question mark for every undecodable byte.
func borgTarPath(p string) string {
	var b strings.Builder
	for i, r := range p {
		if r == utf8.RuneError && p[i] != 0xef {
			r = '?'
		}
		b.WriteRune(r)
	}
	return normPath(b.String())
}

// archive returns the argument that addresses the snapshot. Borg only takes
// names, so it has to look up which archive has the name now.
func (s *borgSource) archive(ctx context.Context, snap Snapshot) (string, error) {
	out, err := s.cmd("list", "--json", "--format", "{name}{id}").Output(ctx, 256<<20)
	if err != nil {
		return "", borgErr(err)
	}
	var raw struct {
		Archives []borgArchive `json:"archives"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return "", fmt.Errorf("parse borg archive list: %w", err)
	}
	for _, a := range raw.Archives {
		if "~"+a.ID == snap.ID && a.Name != "" && !strings.ContainsAny(a.Name, "\x00\n") {
			return "::" + a.Name, nil
		}
	}
	return "", fmt.Errorf("archive %q no longer exists", snap.Label)
}

func (s *borgSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	arch, err := s.archive(ctx, snap)
	if err != nil {
		return err
	}
	err = s.cmd("list", "--json-lines", "--format", "{type}{path}{size}{mtime}{ctime}{linktarget}", arch).
		Stream(ctx, func(r io.Reader) error {
			br := bufio.NewReaderSize(r, 1<<20)
			for {
				line, err := br.ReadBytes('\n')
				if len(line) > 1 {
					var it borgItem
					if jerr := json.Unmarshal(line, &it); jerr != nil {
						return fmt.Errorf("parse borg listing: %w", jerr)
					}
					if it.Type == "-" && it.Link == "" {
						var mt int64
						if t, perr := time.Parse(borgTime, it.MTime); perr == nil {
							mt = t.UnixNano()
						}
						if ferr := fn(Entry{Path: normPath(it.Path), Size: it.Size, MTime: mt, Token: it.CTime, Ref: it.Path}); ferr != nil {
							return ferr
						}
					}
				}
				if errors.Is(err, io.EOF) {
					return nil
				}
				if err != nil {
					return err
				}
			}
		})
	return borgErr(err)
}

func (s *borgSource) Contents(ctx context.Context, snap Snapshot, want []Entry, _ bool, fn ContentFunc) error {
	if len(want) == 0 {
		return nil
	}
	arch, err := s.archive(ctx, snap)
	if err != nil {
		return err
	}
	set := wantSet(want)
	args := []string{arch, "-"}
	if len(want) <= borgPaths && !slices.ContainsFunc(want, func(e Entry) bool { return strings.ContainsAny(e.Ref, "?\uFFFD") }) {
		// Borg then leaves out the content of all others. A question mark may
		// stand for a byte that it cannot show.
		for _, e := range want {
			args = append(args, "pp:"+e.Ref)
		}
	}
	err = s.cmd("export-tar", args...).Stream(ctx, func(r io.Reader) error {
		return readTar(r, borgTarPath, set, fn)
	})
	// Borg exits with 1 for warnings such as a socket it cannot export.
	if execx.ExitCode(err) == 1 {
		return nil
	}
	return borgErr(err)
}

func (s *borgSource) RestoreHint(snap Snapshot, p string) string {
	p = strings.TrimPrefix(p, "/")
	cmd := "borg extract "
	if strings.HasPrefix(p, "-") {
		cmd += "-- "
	}
	cmd += shellQuote(s.repo + "::" + snap.Label)
	if p != "" {
		cmd += " " + shellQuote(p)
	}
	return cmd
}
