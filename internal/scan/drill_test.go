package scan

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func (f *fixture) workload() store.WorkloadSummary {
	f.t.Helper()
	list, err := f.st.WorkloadSummaries(context.Background(), 0)
	if err != nil || len(list) != 1 {
		f.t.Fatalf("%+v %v", list, err)
	}
	return list[0]
}

// history writes days snapshots of n documents, a few of which change daily.
func (f *fixture) history(days, n int) {
	for d := 1; d <= days; d++ {
		for i := range n {
			rev := 0
			if i%50 == 0 {
				rev = d
			}
			f.write(fmt.Sprintf("2026-11-%02d", d), fmt.Sprintf("docs/%03d.txt", i),
				[]byte(strings.Repeat(fmt.Sprintf("document %d revision %d\n", i, rev), 300)))
		}
	}
}

// What a drill promises must hold for real files in a real scan.
func TestDrillPredictsRealScans(t *testing.T) {
	const total = 200
	for _, days := range []int{1, 8} {
		f := newFixture(t)
		f.history(days, total)
		f.scanAll()
		before := f.workload()
		res, err := f.sc.Drill(context.Background(), before.Workload)
		if err != nil {
			t.Fatal(err)
		}
		if res.Files != total || len(res.Cases) != 3 || !res.Cases[0].Detected || !res.Cases[1].Detected {
			t.Fatalf("%d days: %+v", days, res)
		}
		if res.Smallest < 5 || res.Smallest > 60 {
			t.Fatalf("%d days: noticed from %d files", days, res.Smallest)
		}
		after := f.workload()
		if after.Verdict != "clean" || after.HeadSeq != before.HeadSeq || after.OpenFindings != 0 {
			t.Errorf("the drill left traces: %+v", after)
		}
		if n, _, err := f.st.StageCount(context.Background(), -before.ID); err != nil || n != 0 {
			t.Errorf("%d staged files left over: %v", n, err)
		}
		encrypt := func(day string, n int) {
			for i := range total {
				name := filepath.Join(f.root, fmt.Sprintf("2026-11-%02d", days), "docs", fmt.Sprintf("%03d.txt", i))
				data, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if i < n {
					_, _ = rand.Read(data)
				}
				f.write(day, fmt.Sprintf("docs/%03d.txt", i), data)
				if info, err := os.Stat(name); err == nil && i >= n {
					_ = os.Chtimes(filepath.Join(f.root, day, "docs", fmt.Sprintf("%03d.txt", i)), info.ModTime(), info.ModTime())
				}
			}
		}
		encrypt("2026-11-20", res.Smallest)
		f.scanAll()
		if w := f.workload(); w.Verdict != "suspicious" {
			t.Errorf("%d days: %d encrypted files were promised to be noticed: %+v", days, res.Smallest, w)
		}
	}
}

func TestDrillAdmitsWhatWouldGoUnnoticed(t *testing.T) {
	f := newFixture(t)
	f.write("2026-11-01", "a.txt", []byte(strings.Repeat("a few words\n", 900)))
	f.write("2026-11-01", "b.txt", []byte(strings.Repeat("some more\n", 900)))
	f.scanAll()
	res, err := f.sc.Drill(context.Background(), f.workload().Workload)
	if err != nil || res.Smallest != 0 || len(res.Cases) != 2 || res.Cases[0].Detected {
		t.Errorf("%+v %v", res, err)
	}
}

func TestDrillOnADiskImage(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 10, []store.DiscoveredSnapshot{{WorkloadKey: "vm", WorkloadName: "vm",
		WorkloadKind: source.KindImage, NativeID: "s1"}}); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := f.st.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	blocks := make([]store.StagedFile, 500)
	for i := range blocks {
		blocks[i] = store.StagedFile{Path: fmt.Sprintf("%08d", i), Size: 4 << 20, ContentID: fmt.Sprintf("c%d", i)}
	}
	if err := f.st.StageManifest(ctx, sn.ID, blocks); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ClassifyStage(ctx, sn.ID, sn.WorkloadID, store.ReadLimits{MaxSize: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ApplyScan(ctx, sn.ID, sn.WorkloadID, store.ScanOutcome{Stats: Stats{Kind: source.KindImage, First: true}}); err != nil {
		t.Fatal(err)
	}
	res, err := f.sc.Drill(ctx, f.workload().Workload)
	if err != nil || len(res.Cases) != 2 || !res.Cases[0].Detected || res.Smallest < 140 || res.Smallest > 200 {
		raw, _ := json.Marshal(res)
		t.Errorf("%s %v", raw, err)
	}
}

func TestIncidentTellsWhatARestoreLoses(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.history(3, 100)
	f.scanAll()
	if in, err := f.st.Incident(ctx, f.workload(), 10); err != nil || in != nil {
		t.Fatalf("incident on a clean workload: %+v %v", in, err)
	}
	// The same bytes in every run: among random ones there is now and then a
	// file that starts like a known format and does not count as encrypted.
	noise := mrand.NewChaCha8([32]byte{1})
	for i := range 100 {
		data := make([]byte, 8192)
		_, _ = noise.Read(data)
		f.write("2026-11-04", fmt.Sprintf("docs/%03d.txt", i), data)
	}
	f.write("2026-11-04", "docs/HOW_TO_DECRYPT.txt", []byte("pay"))
	f.write("2026-11-04", "docs/new.txt", []byte("written on the day of the attack"))
	f.scanAll()
	w := f.workload()
	in, err := f.st.Incident(ctx, w, 10)
	if err != nil || in == nil {
		t.Fatal(in, err)
	}
	if in.Affected != 101 || in.Newer != 1 || len(in.NewerPaths) != 1 || !strings.HasSuffix(in.NewerPaths[0], "new.txt") ||
		in.FirstID != *w.LatestID || in.CleanID == nil {
		t.Errorf("%+v", in)
	}
}

func TestDrillIsDroppedWhenAScanFinishes(t *testing.T) {
	f := newFixture(t)
	f.history(1, 60)
	f.scanAll()
	old := f.workload().Workload
	f.history(2, 60)
	f.scanAll()
	if res, err := f.sc.Drill(context.Background(), old); !errors.Is(err, ErrDrillStale) {
		t.Errorf("%+v %v", res, err)
	}
}

func TestIncidentIgnoresDismissedAlarmsAndPrunedSnapshots(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.history(3, 100)
	f.scanAll()
	attack := func(day string, n int) {
		for i := range 100 {
			data := []byte(strings.Repeat("restored "+day+"\n", 900))
			if i < n {
				data = make([]byte, 8192)
				_, _ = rand.Read(data)
			}
			f.write(day, fmt.Sprintf("docs/%03d.txt", i), data)
		}
		f.scanAll()
	}
	attack("2026-11-04", 100)
	first := *f.workload().LatestID
	// The files are encrypted on purpose: the alarm is dismissed.
	list, _, err := f.st.Findings(ctx, store.FindingFilter{WorkloadID: f.workload().ID}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	dismiss := func(status string) {
		for _, x := range list {
			if err := f.st.SetFindingStatus(ctx, x.ID, status, "test", false); err != nil {
				t.Fatal(err)
			}
		}
	}
	dismiss("false_positive")
	w := f.workload()
	if w.Verdict != "clean" {
		t.Fatalf("%+v", w)
	}
	// Then one of them turns out to be malware as well.
	if n, err := f.st.AddFindings(ctx, []store.VersionFinding{{FileVersionID: 350, Kind: store.KindMalware,
		Severity: "critical", Engine: "yara", Rule: "test", Detail: map[string]any{}}}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if in, err := f.st.Incident(ctx, f.workload(), 10); err != nil || in == nil || in.Affected != 1 || in.Newer != 99 {
		t.Errorf("dismissed files count as affected: %+v %v", in, err)
	}
	if list, _, err = f.st.Findings(ctx, store.FindingFilter{WorkloadID: w.ID}, store.Page{Limit: 50}); err != nil {
		t.Fatal(err)
	}
	dismiss("false_positive")
	dismiss("open")

	attack("2026-11-05", 0)
	if w := f.workload(); w.Verdict != "clean" {
		t.Fatalf("restored files: %+v", w)
	}
	attack("2026-11-06", 100)
	for _, d := range []string{"01", "02", "03", "05"} {
		if err := os.RemoveAll(filepath.Join(f.root, "2026-11-"+d)); err != nil {
			t.Fatal(err)
		}
	}
	f.scanAll()
	in, err := f.st.Incident(ctx, f.workload(), 10)
	if err != nil || in == nil || in.FirstID == first || in.CleanID != nil {
		t.Errorf("the second attack is mixed up with the first: %+v %v", in, err)
	}
}
