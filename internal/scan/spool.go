package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sync/semaphore"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/store"
)

// spool holds content on disk for the signature engines, which can only
// scan files. Names are generated, never taken from the backup, files are
// private to the service user, and the directory is removed after use.
type spool struct {
	dir   string
	files map[string]string // sha256 -> file name
	paths map[string]string // sha256 -> path in the backup, for callers that need it
	bytes int64
	seq   int

	room *semaphore.Weighted
	mu   sync.Mutex       // guards held once the engines are at work
	held map[string]int64 // room taken by each file
}

func newSpool(parent string, room *semaphore.Weighted) (*spool, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("prepare spool directory: %w", err)
	}
	dir, err := os.MkdirTemp(parent, "scan-")
	if err != nil {
		return nil, fmt.Errorf("create spool directory: %w", err)
	}
	return &spool{dir: dir, files: map[string]string{}, paths: map[string]string{}, room: room, held: map[string]int64{}}, nil
}

// add registers a written spool file under its digest. Content that is
// already spooled is dropped.
func (s *spool) add(name, sha string, size int64) {
	if _, dup := s.files[sha]; dup {
		s.drop(name)
		return
	}
	s.files[sha] = name
	s.bytes += size
}

// drop removes one file and gives its room back.
func (s *spool) drop(name string) {
	os.Remove(filepath.Join(s.dir, name))
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.held[name]; ok {
		delete(s.held, name)
		s.room.Release(n)
	}
}

func (s *spool) close() {
	os.RemoveAll(s.dir)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.held {
		s.room.Release(n)
	}
	clear(s.held)
}

const (
	// defaultRoom is the room for files that wait for the engines when the
	// options name none.
	defaultRoom = 256 << 20
	// maxSpools bounds the batches of one scan that are under way. Small files
	// take no room to speak of, but every batch costs a goroutine and a query.
	maxSpools = 16
)

// waiting returns the room for files that wait for the engines and how much it
// is. All scans share it, because they share the file system it is on.
func (sc *Scanner) waiting() (*semaphore.Weighted, int64) {
	sc.roomOnce.Do(func() {
		sc.roomSize = sc.Options.SpoolRoom
		if sc.roomSize <= 0 {
			sc.roomSize = defaultRoom
		}
		sc.room = semaphore.NewWeighted(sc.roomSize)
	})
	return sc.room, sc.roomSize
}

// feeder hands files to the signature engines in batches while the reading of
// the backup goes on. Its methods belong to the goroutine that reads.
type feeder struct {
	sc *Scanner
	// check runs the engines over one batch. Several calls run at once.
	check  func(ctx context.Context, sp *spool) error
	ctx    context.Context         // ends when a batch fails
	cancel context.CancelCauseFunc // stops the reading then
	sp     *spool                  // the batch being filled, nil before its first file
	slots  chan struct{}
	wg     sync.WaitGroup

	mu  sync.Mutex
	err error
}

// feed returns a feeder and the context that the reading has to use. close must
// be called.
func (sc *Scanner) feed(ctx context.Context, check func(ctx context.Context, sp *spool) error) (*feeder, context.Context) {
	ctx, cancel := context.WithCancelCause(ctx)
	return &feeder{sc: sc, check: check, ctx: ctx, cancel: cancel, slots: make(chan struct{}, maxSpools)}, ctx
}

// create makes the file for content of the given size and waits until there is
// room for it.
func (f *feeder) create(size int64) (*os.File, error) {
	room, total := f.sc.waiting()
	// Even the smallest file takes a whole page of the file system.
	size = min((size+4095)&^4095, total)
	if !room.TryAcquire(size) {
		// What this batch holds comes back only if the engines get it. Scans
		// that keep theirs while they wait would wait for each other forever.
		f.flush()
		if err := room.Acquire(f.ctx, size); err != nil {
			return nil, err
		}
	}
	if f.sp == nil {
		sp, err := newSpool(f.sc.Options.SpoolDir, room)
		if err != nil {
			room.Release(size)
			return nil, err
		}
		f.sp = sp
	}
	f.sp.seq++
	name := fmt.Sprintf("f%08d", f.sp.seq)
	f.sp.held[name] = size
	file, err := os.OpenFile(filepath.Join(f.sp.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		f.sp.drop(name)
		return nil, err
	}
	return file, nil
}

// drop forgets a file from create.
func (f *feeder) drop(file *os.File) { f.sp.drop(filepath.Base(file.Name())) }

// add takes a complete file from create into the batch, and reports whether the
// batch is full. The caller then calls flush.
func (f *feeder) add(file *os.File, sha string, size int64) (full bool) {
	f.sp.add(filepath.Base(file.Name()), sha, size)
	return len(f.sp.files) >= spoolFiles || f.sp.bytes >= spoolBytes
}

// flush hands the batch to the engines and removes it afterwards. It waits
// while too many are under way.
func (f *feeder) flush() {
	if f.sp == nil || len(f.sp.files) == 0 {
		return
	}
	sp := f.sp
	f.sp = nil
	f.slots <- struct{}{}
	f.wg.Go(func() {
		defer func() { <-f.slots }()
		defer sp.close()
		if err := f.check(f.ctx, sp); err != nil {
			f.fail(err)
		}
	})
}

// fail ends the reading and all batches. The first error is the one that
// finish returns. Unlike the other methods it may be called from anywhere.
func (f *feeder) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = err
		f.cancel(err)
	}
}

// finish checks what is left and waits for all batches. read is the outcome of
// the reading; if the engines failed first, their error is returned instead of
// the reading it interrupted.
func (f *feeder) finish(read error) error {
	if read == nil {
		f.flush()
	}
	f.wg.Wait()
	if f.err != nil {
		return f.err
	}
	return read
}

// close waits for the engines and removes what is left.
func (f *feeder) close() {
	f.cancel(nil)
	f.wg.Wait()
	if f.sp != nil {
		f.sp.close()
	}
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
