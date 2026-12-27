package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// fakeSource serves snapshots from memory. A nil content is unreadable.
type fakeSource struct {
	kind  string
	snaps []map[string][]byte
	reads int
}

func (s *fakeSource) Probe(context.Context) error { return nil }

func (s *fakeSource) Snapshots(context.Context) ([]source.Snapshot, error) {
	var out []source.Snapshot
	for i := range s.snaps {
		out = append(out, source.Snapshot{ID: fmt.Sprintf("s%02d", i+1), Workload: "w", WorkloadName: "w",
			Kind: s.kind, Time: time.Date(2026, 11, i+1, 0, 0, 0, 0, time.UTC)})
	}
	return out, nil
}

func (s *fakeSource) files(snap source.Snapshot) map[string][]byte {
	var i int
	fmt.Sscanf(snap.ID, "s%d", &i)
	return s.snaps[i-1]
}

func (s *fakeSource) Manifest(_ context.Context, snap source.Snapshot, fn func(source.Entry) error) error {
	for p, data := range s.files(snap) {
		e := source.Entry{Path: p, Size: int64(len(data)), MTime: 1, Ref: p}
		if s.kind == source.KindImage {
			sum := sha256.Sum256(data)
			e.ContentID = hex.EncodeToString(sum[:])
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeSource) Contents(_ context.Context, snap source.Snapshot, want []source.Entry, _ bool, fn source.ContentFunc) error {
	files := s.files(snap)
	for _, e := range want {
		if files[e.Path] == nil {
			continue
		}
		s.reads++
		if err := fn(e, io.Reader(bytes.NewReader(files[e.Path]))); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeSource) RestoreHint(source.Snapshot, string) string { return "" }

func (s *fakeSource) next(change func(map[string][]byte)) {
	m := map[string][]byte{}
	if n := len(s.snaps); n > 0 {
		for k, v := range s.snaps[n-1] {
			m[k] = v
		}
	}
	change(m)
	s.snaps = append(s.snaps, m)
}

func block(i int) string { return fmt.Sprintf("/disk.img/%08d", i) }

func TestEncryptedDiskImageIsDetectedAndPropagates(t *testing.T) {
	f := newFixture(t)
	src := &fakeSource{kind: source.KindImage}
	f.src = src
	src.next(func(m map[string][]byte) {
		for i := 0; i < 200; i++ {
			m[block(i)] = text(8192, block(i))
		}
	})
	for d := 2; d <= 7; d++ {
		src.next(func(m map[string][]byte) {
			for i := 0; i < 3; i++ {
				m[block(d*3+i)] = text(8192, fmt.Sprint("day", d, i))
			}
		})
	}
	f.scanAll()
	if src.reads != 0 {
		t.Errorf("%d blocks were read although nothing unusual happened", src.reads)
	}
	src.next(func(m map[string][]byte) {
		for i := 0; i < 150; i++ {
			m[block(i)] = random(8192)
		}
	})
	src.next(func(m map[string][]byte) { m[block(199)] = text(8192, "after") })
	f.scanAll()

	got := f.verdicts()
	for id, want := range map[string]string{"s07": "scanned/clean", "s08": "scanned/suspicious", "s09": "scanned/suspicious"} {
		if got[id] != want {
			t.Errorf("%s: %s, want %s", id, got[id], want)
		}
	}
}

func TestLargeImageUpdateWithOrdinaryDataStaysClean(t *testing.T) {
	f := newFixture(t)
	src := &fakeSource{kind: source.KindImage}
	f.src = src
	for d := 0; d < 7; d++ {
		src.next(func(m map[string][]byte) {
			for i := 0; i < 200; i++ {
				if d == 0 || d == i%100 {
					m[block(i)] = text(8192, fmt.Sprint(d, i))
				}
			}
		})
	}
	src.next(func(m map[string][]byte) {
		for i := 0; i < 150; i++ {
			m[block(i)] = text(8192, fmt.Sprint("upgrade", i))
		}
	})
	f.scanAll()
	if got := f.verdicts()["s08"]; got != "scanned/clean" {
		t.Errorf("a system upgrade is %s", got)
	}
}

func TestUnreadableFileIsNeverCalledClean(t *testing.T) {
	f := newFixture(t)
	src := &fakeSource{kind: source.KindFiles}
	f.src = src
	src.next(func(m map[string][]byte) {
		m["/a.txt"] = text(5000, "a")
		m["/secret.txt"] = nil
	})
	src.next(func(m map[string][]byte) { m["/b.txt"] = text(5000, "b") })
	f.scanAll()
	got := f.verdicts()
	if got["s01"] != "scanned/unknown" || got["s02"] != "scanned/unknown" {
		t.Fatalf("verdicts with an unreadable file: %v", got)
	}

	// Once it becomes readable the next scan catches up, although neither
	// size nor modification time changed.
	src.snaps[0]["/secret.txt"], src.snaps[1]["/secret.txt"] = []byte{}, []byte{}
	src.next(func(map[string][]byte) {})
	f.scanAll()
	// The earlier snapshots were never read and do not become clean.
	f.expect("unknown", "unknown", "clean")
}

func TestSnapshotThatReturnsIsScanned(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	list := []store.DiscoveredSnapshot{{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: source.KindFiles, NativeID: "s1", TakenAt: at}}
	for _, found := range [][]store.DiscoveredSnapshot{list, nil, list} {
		if _, err := f.st.SyncSnapshots(ctx, f.srcID, 10, found); err != nil {
			t.Fatal(err)
		}
		var state string
		for _, v := range f.verdicts() {
			state = v
		}
		want := "pending/unknown"
		if found == nil {
			// A snapshot that left its source is not listed.
			want = ""
		}
		if state != want {
			t.Errorf("state %s, want %s", state, want)
		}
	}
}
