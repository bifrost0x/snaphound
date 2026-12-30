package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// Scans that run at the same time share the room for files. None may keep the
// others waiting with files that the engines never get.
func TestScansShareTheRoomWithoutWaitingForEachOther(t *testing.T) {
	sc := &Scanner{Options: Options{SpoolDir: t.TempDir(), SpoolRoom: 10}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for scan := range 4 {
		wg.Go(func() {
			var mu sync.Mutex
			seen := 0
			fd, _ := sc.feed(ctx, func(_ context.Context, sp *spool) error {
				mu.Lock()
				defer mu.Unlock()
				seen += len(sp.files)
				return nil
			})
			defer fd.close()
			for i := range 200 {
				size := int64(i%7 + 1)
				if i == 100 {
					size = 50 // more than there is room for at all
				}
				f, err := fd.create(size)
				if err != nil {
					t.Errorf("scan %d, file %d: %v", scan, i, err)
					return
				}
				f.Close()
				if i%10 == 0 {
					fd.drop(f)
				} else if fd.add(f, fmt.Sprint(i), size) {
					fd.flush()
				}
			}
			if err := fd.finish(nil); err != nil || seen != 180 {
				t.Errorf("scan %d: the engines got %d files, %v", scan, seen, err)
			}
		})
	}
	wg.Wait()
	if room, all := sc.waiting(); !room.TryAcquire(all) {
		t.Error("room is still taken after the last scan")
	}
	if left, _ := os.ReadDir(sc.Options.SpoolDir); len(left) != 0 {
		t.Errorf("%d directories left behind", len(left))
	}
}

func TestAFailedBatchEndsTheReading(t *testing.T) {
	sc := &Scanner{Options: Options{SpoolDir: t.TempDir(), SpoolRoom: 10}}
	broken := errors.New("engine gone")
	fd, ctx := sc.feed(context.Background(), func(context.Context, *spool) error { return broken })
	defer fd.close()
	var err error
	for i := 0; err == nil && i < 1000; i++ {
		var f *os.File
		if f, err = fd.create(6); err == nil {
			f.Close()
			fd.add(f, fmt.Sprint(i), 6)
		}
	}
	if ctx.Err() == nil {
		t.Error("the reading goes on")
	}
	if err := fd.finish(err); !errors.Is(err, broken) {
		t.Errorf("got %v, want the reason", err)
	}
}
