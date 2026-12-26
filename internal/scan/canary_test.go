package scan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/store"
)

// One changed canary file is an alarm, where the same change to any other
// file would be an ordinary day.
func TestACanaryFileThatChangesOrGoesIsAnAlarm(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	rest := docs(100, func(i int) []byte { return text(2000+i, "report") }, "")
	with := func(bait []byte) map[string][]byte {
		return merge(rest, map[string][]byte{"/share/0000-keep.docx": bait})
	}
	whole, other := text(3000, "bait"), text(3000, "other")
	src := newMem(with(whole))
	f.use(src)
	f.scanAll()
	ids, err := f.st.WorkloadIDs(ctx, nil)
	if err != nil || len(ids) != 1 {
		t.Fatalf("%v %v", ids, err)
	}
	if err := f.st.SetCanaries(ctx, ids[0], []string{"/share/0000-keep.docx", "/never/there.txt"}); err != nil {
		t.Fatal(err)
	}
	list, err := f.st.Canaries(ctx, ids[0])
	if err != nil || len(list) != 2 || list[0].Present || !list[1].Present {
		t.Fatalf("canaries: %+v %v", list, err)
	}

	changedRest := merge(with(whole), map[string][]byte{"/d/001.txt": text(2100, "edited")})
	src.snaps = append(src.snaps, changedRest, with(other), with(other), with(whole), rest)
	f.scanAll()
	f.expect("clean", "clean", "suspicious", "suspicious", "clean", "suspicious")
	if sums, err := f.st.WorkloadSummaries(ctx, 0); err != nil || len(sums) != 1 || !sums[0].Canary || sums[0].Deletion {
		t.Errorf("the cause of the verdict: %+v %v", sums, err)
	}

	found, _, err := f.st.Findings(ctx, store.FindingFilter{Kind: store.KindAnomaly}, store.Page{})
	if err != nil || len(found) != 2 {
		t.Fatalf("findings: %+v %v", found, err)
	}
	slices.SortFunc(found, func(a, b store.Finding) int { return a.SnapshotTime.Compare(b.SnapshotTime) })
	for i, want := range []string{`"changed":["/share/0000-keep.docx"]`, `"gone":["/share/0000-keep.docx"]`} {
		if found[i].Rule != store.RuleCanary || found[i].Severity != "critical" || !strings.Contains(string(found[i].Detail), want) {
			t.Errorf("finding %d: %s %s %s", i, found[i].Rule, found[i].Severity, found[i].Detail)
		}
	}
	if err := f.st.SetCanaries(ctx, 999, nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown machine: %v", err)
	}
}
