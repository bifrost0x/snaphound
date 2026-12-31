package scan

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// These tests cover ways in which a snapshot could be called clean although
// nobody looked at its files.

// memSource serves files whose metadata is chosen by the test.
type memSource struct {
	fakeSource
	entries []map[string]source.Entry // overrides per snapshot
	short   map[string]bool           // paths whose content breaks off
	broken  map[string]bool           // paths whose content fails with an I/O error
	down    bool                      // no content at all
	mtime   map[string]int64          // "s02/path" -> modification time
	reads   map[string]int
}

func (s *memSource) index(snap source.Snapshot) int {
	var i int
	fmt.Sscanf(snap.ID, "s%d", &i)
	return i - 1
}

func (s *memSource) Manifest(_ context.Context, snap source.Snapshot, fn func(source.Entry) error) error {
	i := s.index(snap)
	for p, data := range s.snaps[i] {
		e := source.Entry{Path: p, Size: int64(len(data)), MTime: 1 + s.mtime[snap.ID+p], Ref: p}
		if i < len(s.entries) {
			if o, ok := s.entries[i][p]; ok {
				e.ContentID, e.Token = o.ContentID, o.Token
			}
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

func (s *memSource) Contents(ctx context.Context, snap source.Snapshot, want []source.Entry, all bool, fn source.ContentFunc) error {
	if s.down {
		return nil
	}
	return s.fakeSource.Contents(ctx, snap, want, all, func(e source.Entry, r io.Reader) error {
		s.reads[e.Path]++
		if s.short[e.Path] {
			r = io.LimitReader(r, 3)
		}
		if s.broken[e.Path] {
			r = iotest.ErrReader(errors.New("input/output error"))
		}
		return fn(e, r)
	})
}

func (f *fixture) use(src source.Source) { f.src = src }

func newMem(snaps ...map[string][]byte) *memSource {
	return &memSource{fakeSource: fakeSource{kind: source.KindFiles, snaps: snaps},
		short: map[string]bool{}, broken: map[string]bool{}, mtime: map[string]int64{}, reads: map[string]int{}}
}

// clamd is a scanner whose signatures and answers the test controls.
type clamd struct {
	version, bad, refuse atomic.Value
}

func (c *clamd) listen(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				cmd, _ := r.ReadString(0)
				if cmd == "zVERSION\x00" {
					_, _ = io.WriteString(conn, c.version.Load().(string)+"\x00")
				}
				if cmd != "zINSTREAM\x00" {
					return
				}
				var data strings.Builder
				for {
					var n uint32
					if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 {
						break
					}
					_, _ = io.CopyN(&data, r, int64(n))
				}
				reply := "stream: OK\x00"
				if b := c.bad.Load().(string); b != "" && strings.Contains(data.String(), b) {
					reply = "stream: Test.Sig FOUND\x00"
				}
				if b := c.refuse.Load().(string); b != "" && strings.Contains(data.String(), b) {
					reply = "stream: cannot scan ERROR\x00"
				}
				_, _ = io.WriteString(conn, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

func (f *fixture) withClamd() *clamd {
	c := &clamd{}
	c.version.Store("v1")
	c.bad.Store("")
	c.refuse.Store("")
	f.sc.Engines = engine.NewManager(filepath.Join(f.t.TempDir(), "run"), c.listen(f.t))
	f.build()
	return c
}

func (f *fixture) build() {
	f.t.Helper()
	if _, err := f.sc.Engines.Build(context.Background(), nil); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) expect(want ...string) {
	f.t.Helper()
	got := f.verdicts()
	for i, w := range want {
		if v := got[fmt.Sprintf("s%02d", i+1)]; v != "scanned/"+w {
			f.t.Errorf("snapshot %d: got %s, want %s", i+1, v, w)
		}
	}
}

func TestMovedContentIsCheckedAgainWithNewSignatures(t *testing.T) {
	f := newFixture(t)
	body := []byte("dropper body")
	id := source.Entry{ContentID: "c1"}
	src := newMem(map[string][]byte{"/a": body})
	src.entries = []map[string]source.Entry{{"/a": id}, {"/b": id}, {"/c": id}}
	f.use(src)
	c := f.withClamd()
	f.scanAll()
	f.expect("clean")

	c.version.Store("v2")
	c.bad.Store("dropper")
	f.build()
	src.snaps = append(src.snaps, map[string][]byte{"/b": body})
	f.scanAll()
	f.expect("clean", "infected")

	// Same signatures: the cached result is enough, and it still counts.
	src.snaps = append(src.snaps, map[string][]byte{"/c": body})
	f.scanAll()
	f.expect("clean", "infected", "infected")
	if src.reads["/c"] != 0 {
		t.Error("content with a current verdict was read again")
	}
}

func TestTruncatedReadIsNotClean(t *testing.T) {
	f := newFixture(t)
	src := newMem(map[string][]byte{"/a": text(5, "a"), "/b": text(5, "b")})
	src.short["/b"] = true
	f.use(src)
	f.scanAll()
	f.expect("unknown")
	src.short["/b"] = false
	src.snaps = append(src.snaps, src.snaps[0])
	f.scanAll()
	if v := f.verdicts()["s02"]; v != "scanned/clean" {
		t.Errorf("after a complete read: %s", v)
	}
}

func TestFileTheEngineCannotScanIsNotClean(t *testing.T) {
	f := newFixture(t)
	f.use(newMem(map[string][]byte{"/a": []byte("fine"), "/b": []byte("bomb")}))
	f.withClamd().refuse.Store("bomb")
	f.scanAll()
	f.expect("unknown")
}

func TestScanRefusesToRunWithoutAConfiguredEngine(t *testing.T) {
	f := newFixture(t)
	f.sc.Engines = engine.NewManager(t.TempDir(), "127.0.0.1:1")
	f.build()
	err := f.sc.Scan(context.Background(), newMem(map[string][]byte{"/a": nil}),
		store.Workload{Kind: source.KindFiles}, store.Snapshot{NativeID: "s01"})
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Errorf("got %v", err)
	}
}

func TestRewriteWithForgedTimesIsNoticed(t *testing.T) {
	f := newFixture(t)
	before, after := map[string][]byte{}, map[string][]byte{}
	tok1, tok2 := map[string]source.Entry{}, map[string]source.Entry{}
	for i := range 60 {
		p := fmt.Sprintf("/docs/%02d.txt", i)
		before[p] = text(400, "x")
		after[p] = random(len(before[p]))
		tok1[p], tok2[p] = source.Entry{Token: "1"}, source.Entry{Token: "2"}
	}
	// Snapshot 2 only touches the files, snapshot 3 encrypts them. Size and
	// modification time never change.
	src := newMem(before, before, after)
	src.entries = []map[string]source.Entry{tok1, tok2, tok1}
	f.use(src)
	f.scanAll()
	f.expect("clean", "clean", "suspicious")
}

func TestRenamedSmallFilesStaySuspicious(t *testing.T) {
	f := newFixture(t)
	before, after := map[string][]byte{}, map[string][]byte{}
	for i := range 60 {
		p := fmt.Sprintf("/n/%02d.txt", i)
		before[p], after[p+".locked"] = text(5, "x"), random(300)
	}
	next := map[string][]byte{"/n/other": []byte("x")}
	for p, b := range after {
		next[p] = b
	}
	f.use(newMem(before, after, next))
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious")
}

func TestPathsThatCollideAreNotClean(t *testing.T) {
	f := newFixture(t)
	f.use(&twice{newMem(map[string][]byte{"/a\ufffd": []byte("x")}, map[string][]byte{"/a\ufffd": []byte("x")})})
	f.scanAll()
	f.expect("unknown", "unknown")
}

// twice lists every file two times, like names that lost their raw bytes.
type twice struct{ *memSource }

func (s *twice) Manifest(ctx context.Context, snap source.Snapshot, fn func(source.Entry) error) error {
	return s.memSource.Manifest(ctx, snap, func(e source.Entry) error {
		if err := fn(e); err != nil {
			return err
		}
		return fn(e)
	})
}

func TestEveryInfectedFileIsRecorded(t *testing.T) {
	f := newFixture(t)
	files := map[string][]byte{}
	for i := range 2300 {
		files[fmt.Sprintf("/f%04d", i)] = []byte(fmt.Sprintf("dropper %d", i))
	}
	f.use(newMem(files))
	f.withClamd().bad.Store("dropper")
	f.scanAll()
	_, n, err := f.st.Findings(context.Background(), store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || n != len(files) {
		t.Errorf("%d findings for %d files, %v", n, len(files), err)
	}
}

func TestFutureSnapshotDoesNotStopTheHistory(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.use(newMem(map[string][]byte{"/a": []byte("a")}))
	f.scanAll()
	when := func(id string, at time.Time) store.DiscoveredSnapshot {
		return store.DiscoveredSnapshot{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: id, TakenAt: at}
	}
	first := when("s01", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	forged := when("s99", time.Now().AddDate(50, 0, 0))
	res, err := f.st.SyncSnapshots(ctx, f.srcID, 100, []store.DiscoveredSnapshot{first, forged})
	if err != nil || res.New != 0 || res.Unscanned != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	ids, _ := f.st.WorkloadIDs(ctx, nil)
	if w, err := f.st.WorkloadSummary(ctx, ids[0]); err != nil || w.Unscanned == nil {
		t.Errorf("the overview hides it: %+v %v", w, err)
	}
	genuine := when("s02", time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
	res, err = f.st.SyncSnapshots(ctx, f.srcID, 100, []store.DiscoveredSnapshot{first, forged, genuine})
	if err != nil || res.New != 1 {
		t.Errorf("genuine snapshot was not queued: %+v %v", res, err)
	}
}

func TestTriageDecidesWhatCounts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.use(newMem(map[string][]byte{"/a": []byte("dropper")}))
	f.withClamd().bad.Store("dropper")
	f.scanAll()
	list, _, _ := f.st.Findings(ctx, store.FindingFilter{}, store.Page{})
	for status, want := range map[string]string{store.StatusAcknowledged: "infected", store.StatusFalsePositive: "clean"} {
		if err := f.st.SetFindingStatus(ctx, list[0].ID, status, "t", false); err != nil {
			t.Fatal(err)
		}
		f.expect(want)
	}
}

func docs(n int, body func(i int) []byte, suffix string) map[string][]byte {
	out := map[string][]byte{}
	for i := range n {
		out[fmt.Sprintf("/d/%03d.txt%s", i, suffix)] = body(i)
	}
	return out
}

func TestRotatedDirectoriesAreNewSnapshots(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	stamp := func(name string, at time.Time) {
		if err := os.Chtimes(filepath.Join(f.root, name), at, at); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 60 {
		f.write("daily.0", fmt.Sprintf("%02d.txt", i), text(400, "x"))
	}
	stamp("daily.0", at)
	f.scanAll()
	if err := os.Rename(filepath.Join(f.root, "daily.0"), filepath.Join(f.root, "daily.1")); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		f.write("daily.0", fmt.Sprintf("%02d.txt", i), random(20000))
	}
	stamp("daily.0", at.Add(24*time.Hour))
	f.scanAll()
	ids, _ := f.st.WorkloadIDs(ctx, nil)
	list, err := f.st.Snapshots(ctx, ids[0], store.Page{})
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	if list[0].Name != "daily.0" || list[0].Verdict != "suspicious" || list[1].Name != "daily.1" || list[1].Verdict != "clean" {
		t.Errorf("%s is %s, %s is %s", list[0].Name, list[0].Verdict, list[1].Name, list[1].Verdict)
	}
	stamp("daily.1", at.Add(24*time.Hour))
	if _, err := f.src.Snapshots(ctx); err == nil {
		t.Error("directories that cannot be told apart were accepted")
	}
}

func TestEncryptionIsNoticedWhenItWasUnreadAtFirst(t *testing.T) {
	f := newFixture(t)
	src := newMem(docs(60, func(int) []byte { return text(400, "x") }, ""))
	f.use(src)
	f.scanAll()
	enc := docs(60, func(int) []byte { return random(20000) }, "")
	src.down = true
	src.snaps = append(src.snaps, enc)
	f.scanAll()
	src.down = false
	src.snaps = append(src.snaps, enc, enc)
	f.scanAll()
	f.expect("clean", "unknown", "suspicious", "suspicious")
}

func TestTouchingEncryptedFilesDoesNotClearThem(t *testing.T) {
	f := newFixture(t)
	enc := docs(60, func(int) []byte { return random(20000) }, "")
	moved := map[string][]byte{}
	for p, b := range enc {
		moved["/copy"+p] = b
	}
	plain := docs(60, func(int) []byte { return text(400, "x") }, "")
	src := newMem(plain, enc, enc, moved, docs(60, func(int) []byte { return random(20000) }, ""), plain)
	for p := range enc {
		src.mtime["s03"+p], src.mtime["s05"+p], src.mtime["s06"+p] = 1, 2, 3
	}
	f.use(src)
	f.scanAll()
	got := f.verdicts()
	for id, want := range map[string]string{"s01": "clean", "s02": "suspicious", "s03": "suspicious", "s04": "suspicious", "s06": "clean"} {
		if got[id] != "scanned/"+want {
			t.Errorf("%s: %s, want %s", id, got[id], want)
		}
	}
}

func TestRewritingEncryptedFilesDoesNotClearThem(t *testing.T) {
	f := newFixture(t)
	src := newMem(docs(60, func(int) []byte { return text(400, "x") }, ""),
		docs(60, func(int) []byte { return random(20000) }, ""), docs(60, func(int) []byte { return random(21000) }, ""))
	f.use(src)
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious")
}

func TestUndoingAMassRenameClearsIt(t *testing.T) {
	f := newFixture(t)
	body := func(i int) []byte { return text(5, fmt.Sprint(i)) }
	plain := docs(60, body, "")
	f.use(newMem(plain, docs(60, body, ".locked"), plain))
	f.scanAll()
	f.expect("clean", "suspicious", "clean")
}

func TestDamagedFileDoesNotStopTheScan(t *testing.T) {
	f := newFixture(t)
	src := newMem(map[string][]byte{"/a": []byte("dropper"), "/b": []byte("x")})
	src.broken["/b"] = true
	f.use(src)
	f.withClamd().bad.Store("dropper")
	f.scanAll()
	f.expect("infected")
}

func TestPartialEngineResultIsNotFinal(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	sha := "11f6ad8ec52a2984abaafd7c3b516503785c2072"
	if err := f.st.PutVerdicts(ctx, "r", map[string]string{sha: "[]", "x": "[1]"}, map[string]bool{"x": true}); err != nil {
		t.Fatal(err)
	}
	known, err := f.st.VerdictsKnown(ctx, "r", time.Time{}, []string{sha, "x"})
	if err != nil || !known[sha] || known["x"] {
		t.Errorf("%v %v", known, err)
	}
}

func TestVerdictsOfAScanAreStoredTogether(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stored := func() map[string]bool {
		t.Helper()
		known, err := f.st.VerdictsKnown(ctx, "r", time.Time{}, []string{"a", "b", "c", "d"})
		if err != nil {
			t.Fatal(err)
		}
		return known
	}
	v := &verdicts{store: f.st, ruleset: "r"}
	for _, step := range []struct {
		matches map[string]string
		partial map[string]bool
	}{
		{map[string]string{"a": "[]", "b": "[]", "c": "[]"}, map[string]bool{"b": true, "c": true}},
		{map[string]string{"c": "[]"}, map[string]bool{}}, // the second attempt went through
	} {
		if err := v.add(ctx, step.matches, step.partial); err != nil {
			t.Fatal(err)
		}
	}
	if !v.has("a") || v.has("b") || !v.has("c") || v.has("d") {
		t.Error("the pool does not tell complete results from others")
	}
	if len(stored()) != 0 {
		t.Error("stored before the pool was flushed")
	}
	if err := v.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if k := stored(); !k["a"] || k["b"] || !k["c"] {
		t.Errorf("stored: %v", k)
	}
	if err := v.flush(ctx); err != nil {
		t.Errorf("flush of an empty pool: %v", err)
	}
	// Results that wait for long are stored with the next ones.
	if err := v.add(ctx, map[string]string{"b": "[]"}, nil); err != nil {
		t.Fatal(err)
	}
	v.begun = v.begun.Add(-maxVerdictAge)
	if err := v.add(ctx, map[string]string{"d": "[]"}, nil); err != nil {
		t.Fatal(err)
	}
	if k := stored(); !k["b"] || !k["d"] {
		t.Errorf("stored after a while: %v", k)
	}
}

func TestScanOfADeletedSourceCannotTouchANewOne(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	found := []store.DiscoveredSnapshot{{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: "s01",
		TakenAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}}
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 10, found); err != nil {
		t.Fatal(err)
	}
	old, _, _ := f.st.ClaimNextScan(ctx, true)
	if err := f.st.DeleteSource(ctx, f.srcID); err != nil {
		t.Fatal(err)
	}
	id, err := f.st.CreateSource(ctx, store.Source{Name: "new", Kind: "dir", Config: map[string]string{}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SyncSnapshots(ctx, id, 10, found); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ApplyScan(ctx, old.ID, old.WorkloadID, store.ScanOutcome{}); err == nil {
		t.Error("the old scan was committed")
	}
	if sn, ok, _ := f.st.ClaimNextScan(ctx, true); !ok || sn.ID == old.ID {
		t.Errorf("new snapshot: %v, ID %d, old ID %d", ok, sn.ID, old.ID)
	}
}

func TestDirectoriesWrittenAgainAreNewSnapshots(t *testing.T) {
	for _, name := range []string{"1", "2026-11-01"} {
		f := newFixture(t)
		at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		for run, body := range []func() []byte{func() []byte { return text(400, "x") }, func() []byte { return random(20000) }} {
			for i := range 60 {
				f.write(name, fmt.Sprintf("%02d.txt", i), body())
			}
			when := at.Add(time.Duration(run) * time.Hour)
			if err := os.Chtimes(filepath.Join(f.root, name), when, when); err != nil {
				t.Fatal(err)
			}
			f.scanAll()
		}
		ids, _ := f.st.WorkloadIDs(context.Background(), nil)
		list, err := f.st.Snapshots(context.Background(), ids[0], store.Page{})
		// The directory as it was before is gone from the source and no longer listed.
		if err != nil || len(list) != 1 || list[0].Verdict != "suspicious" || list[0].Name != name {
			t.Errorf("%s: %+v %v", name, list, err)
		}
	}
}

func merge(sets ...map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for _, s := range sets {
		for p, b := range s {
			out[p] = b
		}
	}
	return out
}

func under(dir string, set map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range set {
		out[dir+p] = b
	}
	return out
}

func TestMovingEncryptedDocumentsDoesNotClearThem(t *testing.T) {
	f := newFixture(t)
	enc := docs(60, func(int) []byte { return random(20000) }, ".docx")
	rest := under("/rest", docs(1000, func(i int) []byte { return text(20, fmt.Sprint(i)) }, ""))
	more := under("/more", docs(250, func(i int) []byte { return text(20, fmt.Sprint("m", i)) }, ""))
	moved := under("/moved", enc)
	f.use(newMem(merge(rest, docs(60, func(int) []byte { return text(400, "x") }, ".docx")), merge(rest, enc),
		merge(rest, more, moved), merge(rest, more, moved), merge(rest, more)))
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious", "suspicious", "clean")
}

func TestAnUnreadSnapshotDoesNotEndAnIncident(t *testing.T) {
	f := newFixture(t)
	src := newMem(docs(60, func(int) []byte { return text(400, "x") }, ".xyz"),
		docs(60, func(int) []byte { return random(20000) }, ".xyz"))
	f.use(src)
	f.scanAll()
	again := docs(60, func(int) []byte { return random(21000) }, ".xyz")
	src.down = true
	src.snaps = append(src.snaps, again)
	f.scanAll()
	src.down = false
	src.snaps = append(src.snaps, again)
	f.scanAll()
	f.expect("clean", "suspicious", "unknown", "suspicious")
}

func TestALateSnapshotDoesNotBecomeTheNewestState(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	day := func(d int) store.DiscoveredSnapshot {
		return store.DiscoveredSnapshot{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files",
			NativeID: fmt.Sprintf("s%02d", d), TakenAt: time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC)}
	}
	sync := func(list ...store.DiscoveredSnapshot) {
		t.Helper()
		if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, list); err != nil {
			t.Fatal(err)
		}
	}
	claim := func() store.Snapshot {
		t.Helper()
		sn, ok, err := f.st.ClaimNextScan(ctx, true)
		if err != nil || !ok {
			t.Fatalf("nothing to scan: %v", err)
		}
		return sn
	}
	sync(day(3))
	newest := claim()
	sync(day(2), day(3)) // turns up while day 3 is being scanned
	if err := f.st.ApplyScan(ctx, newest.ID, newest.WorkloadID, store.ScanOutcome{}); err != nil {
		t.Fatal(err)
	}
	if sn, ok, err := f.st.ClaimNextScan(ctx, true); ok || err != nil {
		t.Fatalf("scanned %s after a newer one: %v", sn.NativeID, err)
	}
	w, err := f.st.WorkloadSummary(ctx, newest.WorkloadID)
	if err != nil || w.LatestID == nil || *w.LatestID != newest.ID || w.Unscanned == nil {
		t.Errorf("%+v %v", w, err)
	}
	if alerts, err := f.st.PendingAlerts(ctx); err != nil || len(alerts) != 2 {
		t.Errorf("the skipped snapshot raises no alert: %+v %v", alerts, err)
	}
}

func TestASnapshotThatIsGoneIsNotOfferedAsTheLastCleanOne(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.use(newMem(map[string][]byte{"/a": []byte("a")}, map[string][]byte{"/a": []byte("b")}))
	f.scanAll()
	ids, _ := f.st.WorkloadIDs(ctx, nil)
	kept := store.DiscoveredSnapshot{WorkloadKey: "root", WorkloadName: "w", WorkloadKind: "files", NativeID: "s01"}
	list, err := f.st.Snapshots(ctx, ids[0], store.Page{})
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	wl, err := f.st.Workload(ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	kept.WorkloadKey, kept.TakenAt = wl.Key, list[1].TakenAt
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, []store.DiscoveredSnapshot{kept}); err != nil {
		t.Fatal(err)
	}
	if w, err := f.st.WorkloadSummary(ctx, ids[0]); err != nil || w.LastCleanID == nil || *w.LastCleanID != list[1].ID {
		t.Errorf("last clean is not the one that still exists: %+v %v", w, err)
	}
}

func TestAHashListSavedDuringAScanIsApplied(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, []store.DiscoveredSnapshot{{WorkloadKey: "w", WorkloadName: "w",
		WorkloadKind: "files", NativeID: "s01", TakenAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}}); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := f.st.ClaimNextScan(ctx, true)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	bad := strings.Repeat("ab", 32)
	if err := f.st.StageManifest(ctx, sn.ID, []store.StagedFile{{Path: "/a", Size: 7}}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ClassifyStage(ctx, sn.ID, sn.WorkloadID, store.ReadLimits{MaxSize: 100, EngineMaxSize: 100}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.StageAnalysis(ctx, sn.ID, []store.Analysed{{Path: "/a", SHA256: bad, Type: "data", Flags: 1}}); err != nil {
		t.Fatal(err)
	}
	// The scan has already compared its files with the lists it knew.
	if _, err := f.st.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "late", Body: bad, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ApplyScan(ctx, sn.ID, sn.WorkloadID, store.ScanOutcome{}); err != nil {
		t.Fatal(err)
	}
	f.expect("infected")
}
