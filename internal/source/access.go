package source

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Whether credentials could delete backups.
const (
	DeleteNo      = "no"
	DeleteYes     = "yes"
	DeleteUnknown = "" // cannot be told without trying, so nobody tries
)

type deleteChecker interface {
	canDelete(ctx context.Context) (string, error)
}

// CanDelete tells whether Snaphound's own access to a source would allow it
// to delete backups. It only asks and never tries.
func CanDelete(ctx context.Context, a Source, cfg map[string]string) (string, error) {
	if c, ok := a.(deleteChecker); ok {
		return c.canDelete(ctx)
	}
	for _, key := range []string{"path", "repository"} {
		if p := strings.TrimPrefix(cfg[key], "local:"); filepath.IsAbs(p) {
			return localDelete(p), nil
		}
	}
	return DeleteUnknown, nil
}

// localDelete looks at a repository's directory and the ones right below,
// where all supported tools keep their data.
func localDelete(root string) string {
	dirs := []string{root}
	entries, err := os.ReadDir(root)
	if err != nil {
		return DeleteUnknown
	}
	for _, e := range entries {
		if e.IsDir() && len(dirs) < 100 {
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	for _, d := range dirs {
		ok, known := writable(d)
		if !known {
			return DeleteUnknown
		}
		if ok {
			return DeleteYes
		}
	}
	return DeleteNo
}

func (s *pbsSource) canDelete(ctx context.Context) (string, error) {
	path := "/datastore/" + s.store
	if s.ns != "" {
		path += "/" + s.ns
	}
	var perms map[string]map[string]any
	if err := s.getURL(ctx, "https://"+s.server+"/api2/json/access/permissions", url.Values{"path": {path}}, &perms); err != nil {
		return DeleteUnknown, err
	}
	if len(perms) == 0 {
		return DeleteUnknown, nil
	}
	for _, privs := range perms {
		for _, p := range []string{"Datastore.Modify", "Datastore.Prune"} {
			if _, ok := privs[p]; ok {
				return DeleteYes, nil
			}
		}
	}
	return DeleteNo, nil
}
