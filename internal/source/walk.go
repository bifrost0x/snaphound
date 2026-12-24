package source

import (
	"context"
	"sync"
)

// treeDir is one directory still to be listed during a tree walk.
type treeDir struct {
	ref  string // adapter handle of the directory
	path string // canonical path of the directory
}

// walkTree lists a directory tree breadth-first with a bounded number of
// concurrent list calls. list returns the files and subdirectories of one
// directory. emit is called from a single goroutine at a time.
func walkTree(ctx context.Context, root treeDir, workers int,
	list func(context.Context, treeDir) ([]Entry, []treeDir, error),
	emit func(Entry) error) error {

	frontier := []treeDir{root}
	for len(frontier) > 0 {
		ctx, cancel := context.WithCancel(ctx)
		var (
			mu       sync.Mutex
			next     []treeDir
			firstErr error
			wg       sync.WaitGroup
		)
		jobs := make(chan treeDir)
		fail := func(err error) {
			mu.Lock()
			if firstErr == nil {
				firstErr = err
				cancel()
			}
			mu.Unlock()
		}
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for d := range jobs {
					if ctx.Err() != nil {
						continue
					}
					files, dirs, err := list(ctx, d)
					if err != nil {
						fail(err)
						continue
					}
					mu.Lock()
					if firstErr == nil {
						for _, f := range files {
							if err := emit(f); err != nil {
								firstErr = err
								cancel()
								break
							}
						}
						next = append(next, dirs...)
					}
					mu.Unlock()
				}
			}()
		}
		for _, d := range frontier {
			jobs <- d
		}
		close(jobs)
		wg.Wait()
		cancel()
		if firstErr != nil {
			return firstErr
		}
		frontier = next
	}
	return ctx.Err()
}
