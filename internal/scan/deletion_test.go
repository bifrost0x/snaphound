package scan

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestADeletionIsNotTheNewCleanState(t *testing.T) {
	all := docs(100, func(i int) []byte { return text(2000+i, "report") }, ".txt")
	few := docs(60, func(i int) []byte { return text(2000+i, "report") }, ".txt")
	for _, tc := range []struct {
		name  string
		snaps []map[string][]byte
		want  []string
	}{
		{"a missing mount that comes back", []map[string][]byte{all, {}, {}, all}, []string{"clean", "suspicious", "suspicious", "clean"}},
		{"two fifths are gone and stay away", []map[string][]byte{all, few, few}, []string{"clean", "suspicious", "suspicious"}},
		{"ordinary tidying up", []map[string][]byte{all, docs(75, func(i int) []byte { return text(2000+i, "report") }, ".txt")}, []string{"clean", "clean"}},
		{"moved to another directory", []map[string][]byte{all, under("archive", all)}, []string{"clean", "clean"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.use(newMem(tc.snaps...))
			f.scanAll()
			f.expect(tc.want...)
		})
	}
}

// Somebody who deleted the files on purpose says so once.
func TestAnIntendedDeletionCanBeDismissed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	all := docs(100, func(i int) []byte { return text(2000+i, "report") }, ".txt")
	f.use(newMem(all, map[string][]byte{"kept.txt": text(2000, "kept")}, map[string][]byte{"kept.txt": text(2000, "kept")}))
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious")

	list, err := f.st.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if !list[0].Deletion {
		t.Error("the verdict is not marked as a deletion")
	}
	in, err := f.st.Incident(ctx, list[0], 5)
	if err != nil || in == nil {
		t.Fatalf("incident: %v %v", in, err)
	}
	if in.Missing != 100 || len(in.MissingPaths) != 5 {
		t.Errorf("missing: %d %v", in.Missing, in.MissingPaths)
	}

	found, _, err := f.st.Findings(ctx, store.FindingFilter{Kind: store.KindAnomaly}, store.Page{})
	if err != nil || len(found) != 1 || found[0].Rule != store.RuleDeletion {
		t.Fatalf("findings: %+v %v", found, err)
	}
	if err := f.st.SetFindingStatus(ctx, found[0].ID, store.StatusFalsePositive, "me", false); err != nil {
		t.Fatal(err)
	}
	f.expect("clean", "clean", "clean")
}

// After a restore the matter is settled, even if the files are tidied up later.
func TestARestoredDeletionDoesNotComeBack(t *testing.T) {
	keep := func(n int) map[string][]byte {
		return docs(n, func(i int) []byte { return text(2000+i, "report") }, ".txt")
	}
	f := newFixture(t)
	f.use(newMem(keep(100), keep(40), keep(100), keep(80), keep(60)))
	f.scanAll()
	f.expect("clean", "suspicious", "clean", "clean", "clean")
}

// Files that are still listed but hold nothing are as lost as deleted ones.
func TestEmptiedFilesStaySuspiciousUntilRestored(t *testing.T) {
	good := docs(100, func(i int) []byte { return text(7000+i, "report") }, ".txt")
	with := func(blank []byte, from, n int) map[string][]byte {
		out := docs(100, func(i int) []byte {
			if i >= from && i < from+n {
				return blank
			}
			return text(7000+i, "report")
		}, ".txt")
		// An ordinary empty file that comes and goes has nothing to do with it.
		out["d/new.lock"] = []byte{}
		return out
	}
	zeros, none := make([]byte, 9000), []byte{}
	f := newFixture(t)
	f.use(newMem(good, with(zeros, 0, 100), with(zeros, 0, 100), with(none, 0, 100), good, with(none, 0, 10), good))
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious", "suspicious", "clean", "clean", "clean")
	snaps, err := f.st.Snapshots(context.Background(), 1, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	var reasons string
	for _, s := range snaps {
		reasons += string(s.Stats)
	}
	if !strings.Contains(reasons, "100 files are still there but empty or filled with zeros") {
		t.Errorf("the reason does not name the cause: %s", reasons)
	}
}

// Each stretch of trouble on the trail is named after its own cause.
func TestNightsTellDeletionFromEncryption(t *testing.T) {
	f := newFixture(t)
	all := docs(100, func(i int) []byte { return text(6000+i, "report") }, ".txt")
	locked := docs(100, func(i int) []byte { return random(6000 + i) }, ".txt")
	f.use(newMem(all, locked, locked, all, map[string][]byte{}, map[string][]byte{}))
	f.scanAll()
	f.expect("clean", "suspicious", "suspicious", "clean", "suspicious", "suspicious")

	nights, err := f.st.Nights(context.Background(), 0, 10, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var got []bool
	for _, list := range nights {
		for _, n := range list {
			got = append(got, n.Deletion)
		}
	}
	if want := []bool{false, false, false, false, true, true}; !slices.Equal(got, want) {
		t.Errorf("deletion: %v, want %v", got, want)
	}
}
