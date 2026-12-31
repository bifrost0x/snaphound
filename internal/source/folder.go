package source

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// folder is an open directory that nothing read through it can lead out of.
// Names are relative to it, "." is the folder itself.
type folder interface {
	ReadDir(name string) ([]fs.DirEntry, error)
	Stat(name string) (fs.FileInfo, error)
	Open(name string) (fs.File, error)
	// Sub opens a folder below this one. Both have to be closed.
	Sub(name string) (folder, error)
	Close() error
}

type localFolder struct{ *os.Root }

func (l localFolder) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(l.FS(), name) }
func (l localFolder) Open(name string) (fs.File, error)          { return l.Root.Open(name) }

func (l localFolder) Sub(name string) (folder, error) {
	r, err := l.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return localFolder{r}, nil
}

// place is the folder a source reads: on this server, or on the machine that
// login leads to.
type place struct {
	dir   string
	login *sftpLogin // nil on this server
}

func openPlace(env Env, cfg, sec map[string]string) (place, error) {
	if cfg["storage"] != "sftp" {
		p, err := localPath(env, cfg["path"])
		return place{dir: p}, err
	}
	dir, err := remotePath(cfg["path"])
	if err != nil {
		return place{}, err
	}
	login, err := newSFTPLogin(cfg, sec)
	return place{dir: dir, login: login}, err
}

func (p place) open(ctx context.Context) (folder, error) {
	if p.login == nil {
		r, err := os.OpenRoot(p.dir)
		if err != nil {
			return nil, err
		}
		return localFolder{r}, nil
	}
	c, err := p.login.dial(ctx)
	if err != nil {
		return nil, err
	}
	return c.folder(p.dir)
}

func (p place) usage(ctx context.Context) (used, total int64, err error) {
	if p.login == nil {
		used, total = DiskUsage(p.dir)
		return used, total, nil
	}
	c, err := p.login.dial(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer c.release()
	used, total = c.usage(p.dir)
	return used, total, nil
}

// fetchHint is the command that copies something from another machine.
func (p place) fetchHint(src, dst string) string {
	cmd := "rsync -as "
	if p.login.port != "22" {
		cmd += "-e 'ssh -p " + p.login.port + "' "
	}
	return cmd + shellQuote(p.login.user+"@"+p.login.host+":"+src) + " " + dst
}

// LocalDir returns the folder on this server that a source is stored in, or ""
// where it is elsewhere.
func LocalDir(cfg map[string]string) string {
	if cfg["storage"] != "" && cfg["storage"] != "filesystem" {
		return ""
	}
	for _, key := range []string{"path", "repository"} {
		if p := strings.TrimPrefix(cfg[key], "local:"); filepath.IsAbs(p) {
			return p
		}
	}
	return ""
}
