package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestExpiry(t *testing.T) {
	const d = int64(day)
	for _, tc := range []struct {
		name      string
		age       int64
		lifetimes []int64
		want      int64 // days after it was taken, 0 for unknown
	}{
		{"nothing was removed yet", 2 * d, nil, 0},
		{"one week is kept", 2 * d, []int64{7 * d, 7 * d}, 7},
		{"a weekly one has outlived the daily ones", 10 * d, []int64{7 * d, 28 * d}, 28},
		{"older than everything removed", 40 * d, []int64{7 * d, 28 * d}, 0},
	} {
		at, ok := expiry(1000, 1000+tc.age, tc.lifetimes)
		if ok != (tc.want > 0) || ok && at != 1000+tc.want*d {
			t.Errorf("%s: %d %v", tc.name, at, ok)
		}
	}
}

// How long a snapshot was kept is not known if the source could not be read
// when it went.
func TestRemovalsAreDatedByTheLastGoodSync(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "a", Kind: "dir", Config: map[string]string{}, IntervalSec: 3600, Backfill: 100, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	list := func(ages ...int) (out []DiscoveredSnapshot) {
		for _, a := range ages {
			at := now.AddDate(0, 0, -a)
			out = append(out, DiscoveredSnapshot{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: at.Format(time.DateOnly), TakenAt: at})
		}
		return out
	}
	for _, step := range []struct {
		ages []int
		err  string
	}{{[]int{7, 6, 5}, ""}, {[]int{6, 5}, "unreachable"}, {[]int{5}, ""}} {
		if _, err := st.SyncSnapshots(ctx, src, 100, list(step.ages...)); err != nil {
			t.Fatal(err)
		}
		if err := st.SetSourceSync(ctx, src, step.err); err != nil {
			t.Fatal(err)
		}
	}
	own, _, err := st.lifetimes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(own) != 1 {
		t.Fatalf("lifetimes: %v", own)
	}
	for _, ages := range own {
		if len(ages) != 1 || ages[0]/day != 7 {
			t.Errorf("lifetimes: %v", ages)
		}
	}
}
