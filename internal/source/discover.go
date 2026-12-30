package source

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Found is a backup that Discover recognised below the allowed roots.
type Found struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	Name string `json:"name"`
	// Snapshots counts the snapshot directories; 0 for repositories, which
	// only their own program can open.
	Snapshots int `json:"snapshots,omitempty"`
	// Values fills the form of a new source.
	Values map[string]string `json:"values"`
}

const (
	discoverDepth   = 4
	discoverDirs    = 2000
	discoverEntries = 5000 // per directory
	discoverResults = 100
)

var (
	errDiscoverDone = errors.New("limit reached")
	rotatedName     = regexp.MustCompile(`^(hourly|daily|weekly|monthly|yearly|alpha|beta|gamma|delta)\.\d+$`)
)

type discovery struct {
	ctx   context.Context
	dirs  int
	seen  map[string]bool
	found []Found
	// cut means that a directory had more entries than were read.
	cut bool
}

// Discover looks for repositories and snapshot directories below the allowed
// roots. It reads directory listings and the first bytes of files named
// config, does not follow symbolic links and stops at fixed limits. partial
// reports that a limit was reached.
func Discover(ctx context.Context, roots []string) (found []Found, partial bool) {
	d := &discovery{ctx: ctx, seen: map[string]bool{}, found: []Found{}}
	for _, root := range roots {
		p, err := filepath.EvalSymlinks(filepath.Clean(root))
		if err != nil {
			continue
		}
		if err := d.walk(p, 0); err != nil {
			return d.found, true
		}
	}
	return d.found, d.cut
}

func (d *discovery) walk(dir string, depth int) error {
	if d.seen[dir] {
		return nil
	}
	d.seen[dir] = true
	if d.dirs++; d.dirs > discoverDirs || len(d.found) >= discoverResults || d.ctx.Err() != nil {
		return errDiscoverDone
	}
	here := localLister{}
	names, ok := here.listDir(dir)
	if !ok {
		return nil
	}
	d.cut = d.cut || names.cut
	if f, ok := recognise(here, dir, names); ok {
		d.found = append(d.found, f)
		return nil
	}
	// ZFS hides this directory from listings.
	zfs := filepath.Join(dir, ".zfs", "snapshot")
	if inner, ok := here.listDir(zfs); ok {
		d.cut = d.cut || inner.cut
		if f, ok := recognise(here, zfs, inner); ok {
			d.found = append(d.found, f)
			return nil
		}
	}
	if depth == discoverDepth {
		return nil
	}
	for _, n := range names.dirs {
		if err := d.walk(filepath.Join(dir, n), depth+1); err != nil {
			return err
		}
	}
	return nil
}

type listing struct {
	dirs  []string
	files map[string]bool
	cut   bool
}

func (l listing) hasDirs(names ...string) bool {
	for _, n := range names {
		if !contains(l.dirs, n) {
			return false
		}
	}
	return true
}

// lister reads directories on this server or on another machine.
type lister interface {
	listDir(dir string) (listing, bool)
	open(p string) (io.ReadCloser, error)
}

type localLister struct{}

func (localLister) open(p string) (io.ReadCloser, error) { return os.Open(p) }

func (localLister) listDir(dir string) (listing, bool) {
	f, err := os.Open(dir)
	if err != nil {
		return listing{}, false
	}
	defer f.Close()
	entries, err := f.ReadDir(discoverEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return listing{}, false
	}
	return newListing(entries), true
}

func newListing(entries []fs.DirEntry) listing {
	l := listing{files: map[string]bool{}}
	if len(entries) > discoverEntries {
		entries, l.cut = entries[:discoverEntries], true
	}
	for _, e := range entries {
		switch {
		case e.IsDir():
			l.dirs = append(l.dirs, e.Name())
		case e.Type().IsRegular():
			l.files[e.Name()] = true
		}
	}
	return l
}

func recognise(at lister, dir string, l listing) (Found, bool) {
	repo := func(kind string, values map[string]string) (Found, bool) {
		return Found{Kind: kind, Path: dir, Name: foundName(dir), Values: values}, true
	}
	switch {
	case l.files["kopia.repository.f"] || l.files["kopia.repository"]:
		return repo("kopia", map[string]string{"storage": "filesystem", "path": dir})
	case l.files["config"] && l.hasDirs("data", "index", "keys", "snapshots"):
		return repo("restic", map[string]string{"repository": dir})
	case l.files["config"] && l.hasDirs("data") && borgConfig(at, filepath.Join(dir, "config")):
		return repo("borg", map[string]string{"repository": dir})
	case l.hasDirs(".chunks"):
		// The datastore of a Proxmox Backup Server is read over its API.
		return repo("pbs", map[string]string{"datastore": filepath.Base(dir)})
	}

	dumps := 0
	for name := range l.files {
		if vzdumpName.MatchString(name) {
			dumps++
		}
	}
	if dumps > 0 {
		// Every storage of Proxmox VE calls this directory "dump".
		name := foundName(dir)
		if name == "dump" {
			name = foundName(filepath.Dir(dir))
		}
		return Found{Kind: "vzdump", Path: dir, Name: name, Snapshots: dumps, Values: map[string]string{"path": dir}}, true
	}

	dated, rotated, snapper := 0, 0, 0
	for _, n := range l.dirs {
		if _, ok := timeFromName(n); ok {
			dated++
		} else if rotatedName.MatchString(n) {
			rotated++
		} else if snapperName.MatchString(n) {
			if inner, ok := at.listDir(filepath.Join(dir, n)); ok && inner.files["info.xml"] && inner.hasDirs("snapshot") {
				snapper++
			}
		}
	}
	values := map[string]string{"path": dir, "name": foundName(dir)}
	n := dated + rotated
	if snapper > n {
		n, values["subdir"] = snapper, "snapshot"
	}
	// One dated folder may be anything, and a few among many are no series.
	if n < 2 || n*2 < len(l.dirs) {
		return Found{}, false
	}
	return Found{Kind: "dir", Path: dir, Name: foundName(dir), Snapshots: n, Values: values}, true
}

// foundName skips the directories that every ZFS or Snapper volume has.
func foundName(dir string) string {
	for {
		base := filepath.Base(dir)
		parent := filepath.Dir(dir)
		if parent == dir || (base != "snapshot" && base != ".zfs" && base != ".snapshots") {
			return strings.Trim(base, `/\`)
		}
		dir = parent
	}
}

func borgConfig(at lister, p string) bool {
	f, err := at.open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	line, _ := bufio.NewReader(io.LimitReader(f, 64)).ReadString('\n')
	return strings.TrimSpace(line) == "[repository]"
}

// Folder is one directory in the list of the folder chooser.
type Folder struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Found says what the directory holds, if that can be told from outside.
	Found *Found `json:"found,omitempty"`
}

// Folders is what the folder chooser shows of one directory.
type Folders struct {
	Path string `json:"path"`
	// Parent is empty where the allowed roots end.
	Parent  string   `json:"parent"`
	Found   *Found   `json:"found,omitempty"`
	Folders []Folder `json:"folders"`
	// Cut means that the directory has more entries than are listed.
	Cut bool `json:"cut"`
}

const browseFolders = 300

// Browse lists the directories in dir, which has to be below an allowed
// root, and says which of them hold backups. An empty dir stands for the
// roots themselves. Nothing but the names of directories leaves the server.
func Browse(roots []string, dir string) (Folders, error) {
	env := Env{AllowedRoots: roots}
	out := Folders{Folders: []Folder{}}
	if dir == "" {
		if len(roots) != 1 {
			for _, root := range roots {
				if p, err := localPath(env, root); err == nil {
					out.Folders = append(out.Folders, folderAt(localLister{}, p, p))
				}
			}
			return out, nil
		}
		dir = roots[0]
	}
	p, err := localPath(env, dir)
	if err != nil {
		return out, err
	}
	l, ok := localLister{}.listDir(p)
	if !ok {
		return out, fmt.Errorf("the folder \"%s\" cannot be read", dir)
	}
	out = browse(localLister{}, p, l, 1)
	if _, err := localPath(env, filepath.Dir(p)); err == nil && filepath.Dir(p) != p {
		out.Parent = filepath.Dir(p)
	} else if len(roots) > 1 {
		out.Parent = "roots"
	}
	return out, nil
}

// browse says what the directory p with the entries l holds, and what the
// ones in it do. workers of them are read at the same time.
func browse(at lister, p string, l listing, workers int) Folders {
	out := Folders{Path: p, Cut: l.cut, Found: holds(at, p, l)}
	// ZFS hides the folder with the snapshots of a dataset.
	hidden := filepath.Join(".zfs", "snapshot")
	if !contains(l.dirs, ".zfs") {
		if _, ok := at.listDir(filepath.Join(p, hidden)); ok {
			l.dirs = append(l.dirs, hidden)
		}
	}
	sort.Strings(l.dirs)
	if len(l.dirs) > browseFolders {
		l.dirs, out.Cut = l.dirs[:browseFolders], true
	}
	out.Folders = make([]Folder, len(l.dirs))
	var wg sync.WaitGroup
	slots := make(chan struct{}, workers)
	for i, name := range l.dirs {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			out.Folders[i] = folderAt(at, name, filepath.Join(p, name))
		})
	}
	wg.Wait()
	return out
}

func folderAt(at lister, name, p string) Folder {
	f := Folder{Name: name, Path: p}
	if l, ok := at.listDir(p); ok {
		f.Found = holds(at, p, l)
	}
	return f
}

// holds recognises the backups in a directory or in the snapshots ZFS keeps
// of it.
func holds(at lister, p string, l listing) *Found {
	if f, ok := recognise(at, p, l); ok {
		return &f
	}
	zfs := filepath.Join(p, ".zfs", "snapshot")
	if inner, ok := at.listDir(zfs); ok {
		if f, ok := recognise(at, zfs, inner); ok {
			return &f
		}
	}
	return nil
}

func without(list []string, names ...string) []string {
	return slices.DeleteFunc(list, func(s string) bool { return contains(names, s) })
}
