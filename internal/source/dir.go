package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Kind{
		ID:   "dir",
		Name: "Snapshot directories",
		Description: "A directory that holds one subdirectory per snapshot: rsnapshot and rsync --link-dest " +
			"trees, ZFS .zfs/snapshot, Btrfs or Snapper snapshot folders, or any mounted backup.",
		PlaceField: "storage",
		Places:     folderPlaces,
		Fields: placeFields(
			Field{Key: "path", Label: "Folder with the backups", Type: "text", Required: true,
				Placeholder: "/repos/tank/.zfs/snapshot",
				Help:        "The folder that has one subfolder per backup."},
			Field{Key: "subdir", Label: "Subfolder inside each backup", Type: "text", More: true,
				Placeholder: "snapshot",
				Help:        "Snapper keeps the data in <number>/snapshot, for example."},
			Field{Key: "name", Label: "Machine name", Type: "text", More: true,
				Help: "Without one it is the name of the folder."},
		),
	}, openDir)
}

type dirSource struct {
	at     place
	subdir string
	name   string
}

func openDir(env Env, cfg, sec map[string]string) (Source, error) {
	at, err := openPlace(env, cfg, sec)
	if err != nil {
		return nil, err
	}
	sub := strings.Trim(path.Clean("/"+cfg["subdir"]), "/")
	name := cfg["name"]
	if name == "" {
		name = filepath.Base(at.dir)
		if at.login != nil {
			name = foundName(at.dir)
		}
	}
	return &dirSource{at: at, subdir: sub, name: name}, nil
}

// An empty root is most likely a missing mount.
var errNoSnapshotDirs = errors.New("the snapshot root contains no subdirectories")

// list opens the folder with the snapshots and reads it.
func (s *dirSource) list(ctx context.Context) (folder, []fs.DirEntry, error) {
	base, err := s.at.open(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("read snapshot root: %w", err)
	}
	entries, err := base.ReadDir(".")
	if err != nil {
		base.Close()
		return nil, nil, fmt.Errorf("read snapshot root: %w", err)
	}
	return base, entries, nil
}

func (s *dirSource) Probe(ctx context.Context) error {
	base, entries, err := s.list(ctx)
	if err != nil {
		return err
	}
	defer base.Close()
	for _, e := range entries {
		if e.IsDir() {
			return nil
		}
	}
	return errNoSnapshotDirs
}

var dirTimes = []struct {
	re     *regexp.Regexp
	layout string
}{
	{regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T_ ]\d{2}[:\-.]?\d{2}[:\-.]?\d{2}`), ""},
	{regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T_\-]\d{2}[:\-.]?\d{2}`), ""},
	{regexp.MustCompile(`\d{8}[T_\-]?\d{6}`), ""},
	{regexp.MustCompile(`\d{8}[T_\-]?\d{4}`), ""},
	{regexp.MustCompile(`\d{4}-\d{2}-\d{2}`), ""},
	{regexp.MustCompile(`\d{8}`), ""},
}

// timeFromName extracts a timestamp from a snapshot directory name such as
// "zfs-auto-snap_daily-2026-12-01-0300" or "daily.2026-12-01T03:00:00".
func timeFromName(name string) (time.Time, bool) {
	for _, c := range dirTimes {
		m := c.re.FindString(name)
		if m == "" {
			continue
		}
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, m)
		layout := "20060102150405"[:len(digits)]
		if t, err := time.ParseInLocation(layout, digits, time.Local); err == nil && t.Year() >= 1990 {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func (s *dirSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	base, entries, err := s.list(ctx)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	var snaps []Snapshot
	byID := map[string]string{}
	for _, e := range entries {
		// rsnapshot works in .sync and renames what it is about to remove.
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasPrefix(e.Name(), "_delete.") {
			continue
		}
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // rotated away just now; the next sync sees it
		}
		if err != nil {
			return nil, fmt.Errorf("read snapshot root: %w", err)
		}
		t, dated := timeFromName(e.Name())
		// ZFS shows the real times of a snapshot only once it is opened.
		// One that cannot be opened is listed too, and its scan reports why.
		// A name that is handed on needs the time, or the next snapshot under
		// it would pass for the same one and raise no alert.
		id := e.Name()
		if !dated {
			id = mtimeID(info) + unopened
		}
		dir, err := base.Sub(e.Name())
		if s.at.login != nil && sftpOutage(err) {
			return nil, err
		}
		if err == nil {
			if in, err := dir.Stat("."); err == nil {
				info = in
				id = s.dirID(dir, e.Name(), info)
			}
			dir.Close()
		}
		if other, dup := byID[id]; dup {
			return nil, fmt.Errorf("%s and %s have the same modification time and cannot be told apart; "+
				"put the date into the names or touch each directory after its backup", other, e.Name())
		}
		byID[id] = e.Name()
		if !dated {
			t = info.ModTime().UTC()
		}
		snaps = append(snaps, Snapshot{
			ID: id, Workload: "root", WorkloadName: s.name, Kind: KindFiles,
			Label: e.Name(), Time: t,
		})
	}
	if len(snaps) == 0 {
		return nil, errNoSnapshotDirs
	}
	// Without the connection the last ones got the wrong identity.
	if _, err := base.Stat("."); err != nil {
		return nil, fmt.Errorf("read snapshot root: %w", err)
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time.Before(snaps[j].Time) })
	return snaps, nil
}

var snapperName = regexp.MustCompile(`^[0-9]+$`)

// dirID identifies an opened snapshot directory by its modification time,
// which a rename keeps: what is daily.0 today is daily.1 tomorrow, and a
// directory 7 may hold a new backup every week. A name with a date stays with
// its snapshot and is part of the identity; the time still tells when the
// directory was written again. Snapper never uses a number twice, but
// rewrites the info.xml beside the snapshot, so there the number alone counts.
func (s *dirSource) dirID(dir folder, name string, info fs.FileInfo) string {
	if s.subdir != "" && snapperName.MatchString(name) {
		if _, err := dir.Stat("info.xml"); err == nil {
			return name
		}
	}
	id := mtimeID(info)
	if _, dated := timeFromName(name); dated {
		id += "/" + name
	}
	return id
}

// unopened ends the ID of a directory that could not be opened and whose name
// is handed on. Once it can be opened it counts as a new snapshot.
const unopened = "/"

func mtimeID(info fs.FileInfo) string { return "~" + strconv.FormatInt(info.ModTime().UnixNano(), 10) }

// open returns a folder confined to the snapshot directory. All access goes
// through it, so a symlink inside a snapshot cannot lead a read out of the
// snapshot. On this server a rotation meanwhile does not change what is read.
// Over SFTP every file is opened by its path, so still has to confirm at the
// end that the directory is the same.
func (s *dirSource) open(ctx context.Context, snap Snapshot) (root folder, still func() error, err error) {
	base, err := s.at.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer base.Close()
	root, err = s.openIn(base, snap)
	if err != nil {
		return nil, nil, err
	}
	return root, func() error {
		remote, ok := root.(*sftpFolder)
		if !ok {
			return nil
		}
		again, err := s.openIn(base, snap)
		if err != nil {
			return err
		}
		defer again.Close()
		if now, ok := again.(*sftpFolder); !ok || now.dir != remote.dir {
			return errors.New("the snapshot directory was renamed while it was read")
		}
		return nil
	}, nil
}

func (s *dirSource) openIn(base folder, snap Snapshot) (folder, error) {
	var err error
	name := snap.ID
	if strings.HasPrefix(name, "~") {
		if _, dated, ok := strings.Cut(name, "/"); ok && dated != "" {
			name = dated
		} else if name, err = s.find(base, snap.ID); err != nil {
			return nil, err
		}
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`+"\x00") {
		return nil, fmt.Errorf("invalid snapshot name %q", name)
	}
	root, err := base.Sub(name)
	if err != nil {
		return nil, err
	}
	if info, err := root.Stat("."); err != nil || s.dirID(root, name, info) != snap.ID {
		root.Close()
		return nil, fmt.Errorf("directory %q was replaced by another snapshot", name)
	}
	if s.subdir == "" {
		return root, nil
	}
	defer root.Close()
	return root.Sub(s.subdir)
}

// find returns the name a rotated snapshot has now.
func (s *dirSource) find(base folder, id string) (string, error) {
	entries, err := base.ReadDir(".")
	if err != nil {
		return "", fmt.Errorf("read snapshot root: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir, err := base.Sub(e.Name())
		if s.at.login != nil && sftpOutage(err) {
			return "", err
		}
		if err != nil {
			// The caller fails to open it as well and reports the reason.
			if info, ierr := e.Info(); ierr == nil && mtimeID(info)+unopened == id {
				return e.Name(), nil
			}
			continue
		}
		info, err := dir.Stat(".")
		match := err == nil && s.dirID(dir, e.Name(), info) == id
		dir.Close()
		if match {
			return e.Name(), nil
		}
	}
	return "", errors.New("the snapshot directory no longer exists")
}

func (s *dirSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	root, still, err := s.open(ctx, snap)
	if err != nil {
		return err
	}
	defer root.Close()
	local, ok := root.(localFolder)
	if !ok {
		if err := root.(*sftpFolder).walk(ctx, snap, fn); err != nil {
			return err
		}
		return still()
	}
	return fs.WalkDir(local.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if p == "." {
				return fmt.Errorf("read snapshot directory: %w", err)
			}
			// Listed as an entry that Contents cannot read, so that the
			// scan knows something is missing.
			if ferr := fn(Entry{Path: normPath(p), Ref: p}); ferr != nil {
				return ferr
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() && snap.skips(normPath(p)) {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fn(Entry{Path: normPath(p), Ref: p})
		}
		return fn(Entry{Path: normPath(p), Size: info.Size(), MTime: info.ModTime().UnixNano(),
			Token: changeToken(info), Ref: p})
	})
}

func (s *dirSource) Contents(ctx context.Context, snap Snapshot, want []Entry, _ bool, fn ContentFunc) error {
	root, still, err := s.open(ctx, snap)
	if err != nil {
		return err
	}
	defer root.Close()
	if remote, ok := root.(*sftpFolder); ok {
		if err := remote.contents(ctx, want, fn); err != nil {
			return err
		}
		return still()
	}
	for _, e := range want {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := root.Open(e.Ref)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			continue
		}
		err = fn(e, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *dirSource) RestoreHint(snap Snapshot, p string) string {
	src := s.at.dir + "/" + snap.Label
	if s.subdir != "" {
		src += "/" + s.subdir
	}
	if s.at.login != nil {
		if p == "" {
			p = "/"
		}
		return s.at.fetchHint(src+p, "/path/to/restore/")
	}
	if p == "" {
		return "rsync -a " + shellQuote(src+"/") + " /path/to/restore/"
	}
	return "cp -a " + shellQuote(src+p) + " /path/to/restore/"
}
