package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/store"
)

// spool holds content on disk for the signature engines, which can only
// scan files. Names are generated, never taken from the backup, files are
// private to the service user, and the directory is removed after use.
type spool struct {
	dir   string
	files map[string]string // sha256 -> file name
	bytes int64
	seq   int
}

func newSpool(parent string) (*spool, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("prepare spool directory: %w", err)
	}
	dir, err := os.MkdirTemp(parent, "scan-")
	if err != nil {
		return nil, fmt.Errorf("create spool directory: %w", err)
	}
	return &spool{dir: dir, files: map[string]string{}}, nil
}

func (s *spool) create() (*os.File, error) {
	s.seq++
	return os.OpenFile(filepath.Join(s.dir, fmt.Sprintf("f%08d", s.seq)),
		os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// add registers a written spool file under its digest. Content that is
// already spooled is dropped.
func (s *spool) add(path, sha string, size int64) {
	if _, dup := s.files[sha]; dup {
		os.Remove(path)
		return
	}
	s.files[sha] = filepath.Base(path)
	s.bytes += size
}

func (s *spool) reset() {
	for _, name := range s.files {
		os.Remove(filepath.Join(s.dir, name))
	}
	s.files = map[string]string{}
	s.bytes = 0
}

func (s *spool) close() { os.RemoveAll(s.dir) }

func topCategory(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// nameIndicators inspects the names of added and renamed files: ransom note
// names, extensions used by ransomware, and a mass rename that appends one
// common extension. paths are the files with one of those extensions.
func (sc *Scanner) nameIndicators(ctx context.Context, snapshotID int64, stats *Stats) (notes []store.NewFinding, paths []string, err error) {
	appended := map[string]int64{}
	byExt := map[string][]string{}
	err = sc.Store.EachStagedChange(ctx, snapshotID, func(c store.StagedChange) error {
		if analyze.IsRansomNote(c.Path) {
			stats.RansomNotes++
			if len(notes) < maxNotes {
				notes = append(notes, store.NewFinding{
					Kind: store.KindIndicator, Severity: "medium", Engine: "names", Rule: "ransom-note-name",
					Path: c.Path, Detail: map[string]string{},
				})
			}
		}
		if analyze.IsRansomExt(c.Path) {
			stats.RansomExts++
			paths = append(paths, c.Path)
		}
		if c.Change == "R" {
			if ext, ok := analyze.AppendedExt(c.Base, c.Path); ok {
				appended[ext]++
				if !analyze.IsRansomExt(c.Path) {
					byExt[ext] = append(byExt[ext], c.Path)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	for ext, n := range appended {
		if n > stats.AppendedCount || (n == stats.AppendedCount && ext < stats.AppendedExt) {
			stats.AppendedExt, stats.AppendedCount = ext, n
		}
	}
	return notes, append(paths, byExt[stats.AppendedExt]...), nil
}
