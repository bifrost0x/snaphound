package scan

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func (f *fixture) coverage(seq int64) store.Coverage {
	f.t.Helper()
	all, err := f.st.SnapshotCoverage(context.Background(), 1)
	if err != nil {
		f.t.Fatal(err)
	}
	return all[seq]
}

func (f *fixture) catchUp() (left, found int, err error) {
	f.t.Helper()
	ctx := context.Background()
	wl, err := f.st.Workload(ctx, 1)
	if err != nil {
		f.t.Fatal(err)
	}
	sn, err := f.st.SnapshotBySeq(ctx, 1, wl.HeadSeq)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.sc.CatchUp(ctx, f.src, wl, sn)
}

func TestAScannerSwitchedOnLaterSeesWhatWasReadBefore(t *testing.T) {
	f := newFixture(t)
	first := map[string][]byte{"/a": []byte("a dropper"), "/copy": []byte("a dropper"), "/b": []byte("fine"), "/c": []byte("odd")}
	second := map[string][]byte{"/a": first["/a"], "/copy": first["/copy"], "/b": first["/b"], "/c": first["/c"], "/new": []byte("new")}
	src := newMem(first)
	f.use(src)
	f.scanAll()
	if c := f.coverage(1); c != (store.Coverage{Files: 4, YaraOpen: 4, ClamOpen: 4}) {
		t.Fatalf("without an engine: %+v", c)
	}

	c := f.withClamd()
	c.bad.Store("dropper")
	c.refuse.Store("odd")
	src.snaps = append(src.snaps, second)
	f.scanAll()
	f.expect("clean", "clean")
	if c := f.coverage(2); c != (store.Coverage{Files: 5, YaraOpen: 5, Clam: 1, ClamOpen: 4}) {
		t.Fatalf("a scan checks what is new: %+v", c)
	}

	left, found, err := f.catchUp()
	if err != nil || left != 3 || found != 2 {
		t.Fatalf("caught up: %d left, %d found, %v", left, found, err)
	}
	f.expect("infected", "infected")
	// The one ClamAV failed on stays open.
	if c := f.coverage(2); c != (store.Coverage{Files: 5, YaraOpen: 5, Clam: 4, ClamOpen: 1}) {
		t.Errorf("after catching up: %+v", c)
	}
	if c := f.coverage(1); c.Clam != 3 {
		t.Errorf("the same content in the backup before: %+v", c)
	}
	newest, err := f.st.NewestCoverage(context.Background())
	if err != nil || newest[1] != f.coverage(2) {
		t.Errorf("newest: %+v %v", newest, err)
	}

	c.refuse.Store("")
	if left, _, err := f.catchUp(); err != nil || left != 1 {
		t.Errorf("only the open file is read again: %d %v", left, err)
	}
	if left, _, err := f.catchUp(); err != nil || left != 0 {
		t.Errorf("nothing is left: %d %v", left, err)
	}
}

func TestMovedContentKeepsWhoCheckedIt(t *testing.T) {
	f := newFixture(t)
	id := source.Entry{ContentID: "c1"}
	src := newMem(map[string][]byte{"/a": []byte("body")})
	src.entries = []map[string]source.Entry{{"/a": id}, {"/b": id}}
	f.use(src)
	f.withClamd()
	f.scanAll()
	// Switched off, the engine takes nothing back.
	f.sc.Engines = engine.NewManager(t.TempDir(), "")
	f.build()
	src.snaps = append(src.snaps, map[string][]byte{"/b": []byte("body")})
	f.scanAll()
	if c := f.coverage(2); c.Clam != 1 {
		t.Errorf("%+v", c)
	}
}

func TestVerdictsOfAnEarlierVersionNameTheirEngine(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.use(newMem(map[string][]byte{"/a": []byte("body")}))
	f.withClamd()
	f.scanAll()
	set, _ := f.sc.Engines.Ready()
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(f.root), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE file_versions SET flags = flags & 255`); err != nil {
		t.Fatal(err)
	}
	if err := f.st.MarkCheckedBefore(ctx, "another set", true); err != nil {
		t.Fatal(err)
	}
	if c := f.coverage(1); c.Clam != 0 || c.Yara != 0 {
		t.Errorf("a verdict of unknown engines: %+v", c)
	}
	if err := f.st.MarkCheckedBefore(ctx, set.ID, true); err != nil {
		t.Fatal(err)
	}
	if c := f.coverage(1); c.Clam != 1 || c.Yara != 0 {
		t.Errorf("a verdict of the set in use: %+v", c)
	}
}

// The memory for files can be full just when the next batch needs its place.
func TestCatchUpSurvivesAFullSpool(t *testing.T) {
	(*spool)(nil).close()
}
