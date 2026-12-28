package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

type fixture struct {
	t     *testing.T
	st    *store.Store
	sc    *Scanner
	src   source.Source
	root  string
	srcID int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	root := filepath.Join(dir, "snaps")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := source.Open("dir", source.Env{
		WorkDir: filepath.Join(dir, "work"), RunDir: filepath.Join(dir, "run"), AllowedRoots: []string{dir},
	}, map[string]string{"path": root, "name": "nas"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateSource(ctx, store.Source{Name: "nas", Kind: "dir", Config: map[string]string{},
		IntervalSec: 3600, Backfill: 100, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	mgr := engine.NewManager(filepath.Join(dir, "run"), "")
	if _, err := mgr.Build(ctx, nil); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, st: st, src: src, root: root, srcID: id, sc: &Scanner{
		Store: st, Engines: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Options: Options{MaxFileSize: 1 << 30, EngineMaxSize: 64 << 20, Sensitive: true,
			SpoolDir: filepath.Join(dir, "run", "spool")},
	}}
}

// write creates a file inside a snapshot directory.
func (f *fixture) write(snap, name string, data []byte) {
	f.t.Helper()
	p := filepath.Join(f.root, snap, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
	// Without this, files of two days written within a second would count as
	// unchanged, and results would depend on the speed of the disk.
	if day, err := time.Parse(time.DateOnly, snap); err == nil {
		if err := os.Chtimes(p, day, day); err != nil {
			f.t.Fatal(err)
		}
	}
}

// clone copies the previous snapshot directory to a new one.
func (f *fixture) clone(from, to string) {
	f.t.Helper()
	src := filepath.Join(f.root, from)
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		dst := filepath.Join(f.root, to, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
		return os.Chtimes(dst, info.ModTime(), info.ModTime())
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// scanAll syncs the inventory and scans everything pending, oldest first.
func (f *fixture) scanAll() {
	f.t.Helper()
	ctx := context.Background()
	snaps, err := f.src.Snapshots(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	var found []store.DiscoveredSnapshot
	for _, s := range snaps {
		found = append(found, store.DiscoveredSnapshot{WorkloadKey: s.Workload, WorkloadName: s.WorkloadName,
			WorkloadKind: s.Kind, NativeID: s.ID, Label: s.Label, TakenAt: s.Time})
	}
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, found); err != nil {
		f.t.Fatal(err)
	}
	for {
		sn, ok, err := f.st.ClaimNextScan(ctx, true)
		if err != nil {
			f.t.Fatal(err)
		}
		if !ok {
			return
		}
		wl, err := f.st.Workload(ctx, sn.WorkloadID)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := f.sc.Scan(ctx, f.src, wl, sn); err != nil {
			f.t.Fatalf("scan %s: %v", sn.NativeID, err)
		}
	}
}

func (f *fixture) verdicts() map[string]string {
	f.t.Helper()
	ctx := context.Background()
	ids, err := f.st.WorkloadIDs(ctx, nil)
	if err != nil || len(ids) != 1 {
		f.t.Fatalf("workloads: %v %v", ids, err)
	}
	snaps, err := f.st.Snapshots(ctx, ids[0], store.Page{})
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range snaps {
		out[s.Name] = s.State + "/" + s.Verdict
	}
	return out
}

func text(n int, seed string) []byte {
	return []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. "+seed+"\n", n))
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func day(i int) string { return fmt.Sprintf("daily-2026-11-%02d", i) }

// seedOffice builds a first snapshot with documents that have recognisable
// structure.
func (f *fixture) seedOffice(snap string, n int) {
	for i := 0; i < n; i++ {
		f.write(snap, fmt.Sprintf("docs/report-%03d.txt", i), text(400, fmt.Sprint(i)))
		pdf := append([]byte("%PDF-1.7\n"), text(300, fmt.Sprint("pdf", i))...)
		f.write(snap, fmt.Sprintf("docs/scan-%03d.pdf", i), pdf)
	}
	f.write(snap, "notes/todo.md", text(20, "todo"))
}

func TestRansomwareIsDetectedAndPropagates(t *testing.T) {
	f := newFixture(t)
	f.seedOffice(day(1), 60)
	// A week of ordinary change: a few edits a day.
	for d := 2; d <= 8; d++ {
		f.clone(day(d-1), day(d))
		for i := 0; i < 3; i++ {
			f.write(day(d), fmt.Sprintf("docs/report-%03d.txt", (d*7+i)%60), text(400, fmt.Sprint("edit", d, i)))
		}
		f.write(day(d), fmt.Sprintf("notes/day-%d.md", d), text(10, "note"))
	}
	// Day 9: everything is encrypted in place and renamed.
	f.clone(day(8), day(9))
	entries, _ := os.ReadDir(filepath.Join(f.root, day(9), "docs"))
	for _, e := range entries {
		p := filepath.Join(f.root, day(9), "docs", e.Name())
		os.Remove(p)
		if err := os.WriteFile(p+".akira", random(20000), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.write(day(9), "docs/akira_readme.txt", text(5, "pay"))
	// Day 10: the encrypted state is simply backed up again.
	f.clone(day(9), day(10))
	f.write(day(10), "notes/day-10.md", text(10, "note"))

	f.scanAll()
	got := f.verdicts()
	for d := 1; d <= 8; d++ {
		if got[day(d)] != "scanned/clean" {
			t.Errorf("%s: got %s, want scanned/clean", day(d), got[day(d)])
		}
	}
	if got[day(9)] != "scanned/suspicious" {
		t.Errorf("%s: got %s, want scanned/suspicious", day(9), got[day(9)])
	}
	if got[day(10)] != "scanned/suspicious" {
		t.Errorf("%s: got %s, want suspicious inherited from the day before", day(10), got[day(10)])
	}

	ctx := context.Background()
	list, _, err := f.st.Findings(ctx, store.FindingFilter{Kind: store.KindAnomaly}, store.Page{})
	if err != nil || len(list) != 1 {
		t.Fatalf("anomaly findings: %d %v", len(list), err)
	}
	if !strings.Contains(string(list[0].Detail), `"appended_ext":"akira"`) {
		t.Errorf("anomaly detail lacks the appended extension: %s", list[0].Detail)
	}

	// Dismissing the anomaly clears both snapshots.
	if err := f.st.SetFindingStatus(ctx, list[0].ID, store.StatusFalsePositive, "tester", false); err != nil {
		t.Fatal(err)
	}
	got = f.verdicts()
	if got[day(9)] != "scanned/clean" || got[day(10)] != "scanned/clean" {
		t.Errorf("after dismissal: %s %s", got[day(9)], got[day(10)])
	}
}

func TestOrdinaryChurnStaysClean(t *testing.T) {
	f := newFixture(t)
	f.seedOffice(day(1), 40)
	for d := 2; d <= 7; d++ {
		f.clone(day(d-1), day(d))
		f.write(day(d), fmt.Sprintf("docs/report-%03d.txt", d), text(400, fmt.Sprint("edit", d)))
	}
	// A big but harmless day: many new photos and archives, a directory
	// reorganised. High entropy that matches its file type is not a signal.
	f.clone(day(7), day(8))
	jpeg := append([]byte{0xff, 0xd8, 0xff, 0xe0}, random(30000)...)
	zip := append([]byte("PK\x03\x04"), random(30000)...)
	for i := 0; i < 80; i++ {
		f.write(day(8), fmt.Sprintf("photos/img-%03d.jpg", i), jpeg[:20000+i])
		f.write(day(8), fmt.Sprintf("archive/old-%03d.zip", i), zip[:20000+i])
	}
	for i := 0; i < 20; i++ {
		os.Remove(filepath.Join(f.root, day(8), "docs", fmt.Sprintf("report-%03d.txt", i)))
	}
	f.scanAll()
	for name, v := range f.verdicts() {
		if v != "scanned/clean" {
			t.Errorf("%s: got %s, want scanned/clean", name, v)
		}
	}
}

func TestHashListReachesBackIntoHistory(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	payload := []byte("MZ this stands in for a dropper binary " + strings.Repeat("x", 500))
	f.seedOffice(day(1), 5)
	f.clone(day(1), day(2))
	f.write(day(2), "tmp/update.exe", payload)
	f.clone(day(2), day(3))
	f.clone(day(3), day(4))
	os.Remove(filepath.Join(f.root, day(4), "tmp", "update.exe"))
	f.scanAll()
	for name, v := range f.verdicts() {
		if v != "scanned/clean" {
			t.Fatalf("%s: got %s before the hash was known", name, v)
		}
	}

	sum := sha256.Sum256(payload)
	id, err := f.st.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "incident-42", Enabled: true,
		Body: "# dropper\n" + hex.EncodeToString(sum[:]) + "  update.exe dropper\n"})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := f.st.IOCMatches(ctx, id, 100)
	if err != nil || len(matches) != 1 {
		t.Fatalf("ioc matches: %d %v", len(matches), err)
	}
	if n, err := f.st.AddFindings(ctx, matches); err != nil || n != 1 {
		t.Fatalf("add findings: %d %v", n, err)
	}
	want := map[string]string{
		day(1): "scanned/clean", day(2): "scanned/infected", day(3): "scanned/infected", day(4): "scanned/clean",
	}
	got := f.verdicts()
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: got %s, want %s", name, got[name], w)
		}
	}

	// A later snapshot that brings the file back is flagged at scan time.
	f.clone(day(4), day(5))
	f.write(day(5), "home/again.exe", payload)
	f.scanAll()
	if v := f.verdicts()[day(5)]; v != "scanned/infected" {
		t.Errorf("%s: got %s, want scanned/infected", day(5), v)
	}
}

func TestInterruptedScanLeavesNoTrace(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.seedOffice(day(1), 5)
	f.scanAll()
	f.clone(day(1), day(2))
	f.write(day(2), "docs/new.txt", text(10, "new"))

	snaps, _ := f.src.Snapshots(ctx)
	var found []store.DiscoveredSnapshot
	for _, s := range snaps {
		found = append(found, store.DiscoveredSnapshot{WorkloadKey: s.Workload, WorkloadName: s.WorkloadName,
			WorkloadKind: s.Kind, NativeID: s.ID, TakenAt: s.Time})
	}
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, found); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := f.st.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Nanosecond)
	defer cancel()
	wl, _ := f.st.Workload(ctx, sn.WorkloadID)
	if err := f.sc.Scan(cctx, f.src, wl, sn); err == nil {
		t.Fatal("scan with an expired context succeeded")
	}
	if _, err := f.st.FailScan(ctx, sn.ID, "interrupted", 3, 0); err != nil {
		t.Fatal(err)
	}
	wl2, _ := f.st.Workload(ctx, sn.WorkloadID)
	if wl2.HeadSeq != wl.HeadSeq {
		t.Fatalf("head moved from %d to %d on a failed scan", wl.HeadSeq, wl2.HeadSeq)
	}
	f.scanAll()
	if v := f.verdicts()[day(2)]; v != "scanned/clean" {
		t.Errorf("retry: got %s", v)
	}
}
