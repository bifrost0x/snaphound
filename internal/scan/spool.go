package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/engine"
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

func (s *spool) close() { os.RemoveAll(s.dir) }

// engineWorkers is the number of spools checked while the next one fills. With
// spoolBytes and the size limit of the engines it bounds the space in use.
const engineWorkers = 2

// checks runs the signature engines beside the reading of the backup.
type checks struct {
	sc     *Scanner
	set    *engine.Set
	cancel context.CancelCauseFunc // stops the reading when an engine fails
	slots  chan struct{}
	wg     sync.WaitGroup

	mu              sync.Mutex
	refused, failed []string // digests the engines did not check
	err             error
}

// start checks a full spool and removes it afterwards. It waits for a free
// worker, so that reading cannot run ahead of the engines.
func (c *checks) start(ctx context.Context, sp *spool) {
	c.slots <- struct{}{}
	c.wg.Go(func() {
		defer func() { <-c.slots }()
		defer sp.close()
		no, bad, err := c.sc.runEngines(ctx, c.set, sp)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.refused, c.failed = append(c.refused, no...), append(c.failed, bad...)
		if err != nil && c.err == nil {
			c.err = err
			c.cancel(err)
		}
	})
}

// wait returns when all spools are checked.
func (c *checks) wait() error {
	c.wg.Wait()
	return c.err
}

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
func (sc *Scanner) nameIndicators(ctx context.Context, snapshotID, workloadID int64, stats *Stats) (notes []store.NewFinding, paths []string, err error) {
	appended := map[string]int64{}
	byExt := map[string][]string{}
	err = sc.Store.EachStagedChange(ctx, snapshotID, workloadID, func(c store.StagedChange) error {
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
			// Compressing files, or renaming them without touching their
			// content, is ordinary work.
			if ext, ok := analyze.AppendedExt(c.Base, c.Path); ok && !c.Same && !analyze.Compressed(ext, c.Type) {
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
