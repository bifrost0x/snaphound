package scan

import (
	"context"
	"testing"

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
