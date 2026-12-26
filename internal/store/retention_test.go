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

func TestBacklog(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	hour, dayAgo := time.Now().Add(-time.Hour), time.Now().Add(-24*time.Hour)
	expect := func(step string, want Backlog) {
		t.Helper()
		got, err := st.Backlog(ctx, hour, dayAgo)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %+v, want %+v", step, got, want)
		}
	}
	expect("nothing is there", Backlog{})

	old := time.Now().Add(-48 * time.Hour).Unix()
	exec(`INSERT INTO channels (id, name, kind, config, enabled, min_severity, created_at) VALUES (1, 'a', 'webhook', '', 1, 'high', 0)`)
	exec(`INSERT INTO notifications (id, channel_id, event, next_at, created_at) VALUES (1, 1, '{}', 0, ?)`, now())
	expect("a new alert", Backlog{})
	exec(`UPDATE notifications SET created_at = ?`, old)
	expect("an old alert", Backlog{Undelivered: true})
	exec(`UPDATE channels SET enabled = 0`)
	expect("its channel is off", Backlog{})
	exec(`UPDATE channels SET enabled = 1`)
	if err := st.DropNotification(ctx, 1); err != nil {
		t.Fatal(err)
	}
	expect("it was delivered", Backlog{})
	result := func(errText string) {
		t.Helper()
		if err := st.SetChannelResult(ctx, 1, errText); err != nil {
			t.Fatal(err)
		}
	}
	result("")
	exec(`UPDATE channels SET last_ok_at = ?`, old)
	result("refused")
	expect("the first refusal after quiet weeks", Backlog{})
	// An alert that was given up on is gone, but nobody got it.
	exec(`UPDATE channels SET failing_since = ?`, old)
	result("refused again")
	expect("it was given up on", Backlog{Undelivered: true})
	exec(`UPDATE channels SET enabled = 0`)
	expect("the broken channel is off", Backlog{})
	exec(`UPDATE channels SET enabled = 1`)
	result("")
	expect("it works again", Backlog{})
	result("refused")
	expect("it broke anew", Backlog{})
	exec(`UPDATE channels SET failing_since = ?`, old)
	if err := st.ForgetChannelResult(ctx, 1); err != nil {
		t.Fatal(err)
	}
	expect("it was changed", Backlog{})

	src, err := st.CreateSource(ctx, Source{Name: "a", Kind: "dir", Config: map[string]string{}, IntervalSec: 3600, Backfill: 100, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SyncSnapshots(ctx, src, 100, []DiscoveredSnapshot{
		{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: "1", TakenAt: time.Now().Add(-72 * time.Hour)},
		{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: "2", TakenAt: time.Now().Add(-71 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	expect("just found", Backlog{})
	exec(`UPDATE snapshots SET discovered_at = ?`, old)
	expect("nobody scans", Backlog{Unscanned: true})
	exec(`UPDATE snapshots SET state = 'scanning' WHERE native_id = '1'`)
	expect("a long scan runs", Backlog{})
	exec(`UPDATE snapshots SET state = 'scanned', scanned_at = ? WHERE native_id = '1'`, now())
	expect("the queue moves", Backlog{})
}

func TestABackupThatGrewAfterItsScanFailedIsReadAgain(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "pve", Kind: "vzdump", Config: map[string]string{}, Backfill: 10, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	found := []DiscoveredSnapshot{{WorkloadKey: "ct/1", WorkloadName: "ct/1", WorkloadKind: "files", NativeID: "a.tar", TakenAt: time.Now().Add(-time.Hour), Size: 100}}
	sync := func() {
		t.Helper()
		if _, err := st.SyncSnapshots(ctx, src, 10, found); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (state string, size int64) {
		t.Helper()
		if err := st.r.QueryRowContext(ctx, `SELECT state, size FROM snapshots`).Scan(&state, &size); err != nil {
			t.Fatal(err)
		}
		return state, size
	}
	sync()
	if _, err := st.w.ExecContext(ctx, `UPDATE snapshots SET state = 'failed', error = 'read archive: unexpected EOF', attempts = 5, retry_at = ?`, now()+3600); err != nil {
		t.Fatal(err)
	}
	sync()
	if got, _ := state(); got != StateFailed {
		t.Errorf("the same file was read again: %s", got)
	}
	found[0].Size = 300
	sync()
	if got, size := state(); got != StatePending || size != 300 {
		t.Errorf("after the copy ended: %s, %d bytes", got, size)
	}
}
