package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRhythm(t *testing.T) {
	const hour = int64(3600)
	from := func(gaps ...int64) []int64 {
		out := []int64{100 * day}
		for _, g := range gaps {
			out = append(out, out[len(out)-1]-g)
		}
		return out
	}
	for name, c := range map[string]struct {
		times      []int64
		every      int64
		quiet, bad int64 // waits that must not and must be reported
	}{
		"daily":          {from(day, day, day, day, day, day, day), day, 2 * day, 3 * day},
		"hourly":         {from(slices.Repeat([]int64{hour}, 200)...), hour, 6 * hour, 7 * hour},
		"weekly":         {from(7*day, 7*day, 7*day, 7*day, 7*day, 7*day, 7*day), 7 * day, 14 * day, 15 * day},
		"working days":   {from(day, day, day, 3*day, day, day, day), day, 3 * day, 4 * day},
		"first weekend":  {from(day, day, day, day), day, 3 * day, 4 * day},
		"one outage":     {from(day, day, 20*day, day, day, day, day), day, 2 * day, 3 * day},
		"thinned out":    {from(day, day, day, day, day, day, day, 7*day, 7*day, 30*day), day, 2 * day, 3 * day},
		"two runs a day": {from(slices.Repeat([]int64{12 * hour}, 20)...), 12 * hour, day, 2 * day},
		"grandfather":    {from(append(slices.Repeat([]int64{hour}, 170), day, day, day, 7*day, 7*day)...), hour, 6 * hour, 7 * hour},
	} {
		every, limit := rhythm(c.times)
		if every != c.every || limit < c.quiet || limit >= c.bad {
			t.Errorf("%s: every %d h, limit %d h", name, every/hour, limit/hour)
		}
	}
	// A burst of manual runs is no schedule.
	if every, _ := rhythm(from(60, 60, 60, 600, 60, 60, 60, 60)); every != 0 {
		t.Errorf("burst: every %d s", every)
	}
}

// Channels from the first version keep their settings, IDs and waiting alerts.
func TestMigrationKeepsChannels(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	first, err := migrations.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{string(first),
		`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`,
		`INSERT INTO schema_migrations VALUES ('migrations/0001_init.sql', 1)`,
		`INSERT INTO channels (id, name, kind, config, min_severity, created_at) VALUES (4, 'ops', 'ntfy', x'0102', 'high', 5), (9, 'gone', 'smtp', x'', 'high', 5)`,
		`DELETE FROM channels WHERE id = 9`,
		`INSERT INTO notifications (id, channel_id, event, attempts, next_at, created_at) VALUES (3, 4, '{}', 2, 7, 6)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	list, err := st.Channels(ctx)
	if err != nil || len(list) != 1 || list[0].ID != 4 || string(list[0].Config) != "\x01\x02" || list[0].LastOKAt != nil || list[0].Report != "" {
		t.Fatalf("%+v %v", list, err)
	}
	if due, err := st.DueNotifications(ctx, 4); err != nil || len(due) != 1 || due[0].Attempts != 2 {
		t.Errorf("waiting alert: %+v %v", due, err)
	}
	if id, err := st.CreateChannel(ctx, Channel{Name: "new", Kind: "gotify"}); err != nil || id != 10 {
		t.Errorf("ID %d was used before: %v", id, err)
	}
	if err := st.DeleteChannel(ctx, 4); err != nil {
		t.Fatal(err)
	}
	if due, _ := st.DueNotifications(ctx, 4); len(due) != 0 {
		t.Error("alerts of a deleted channel remain")
	}
}

func TestOverdueNeedsASuccessfulSync(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := st.CreateSource(ctx, Source{Name: "nas", Kind: "dir", Config: map[string]string{}, Backfill: 10, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var found []DiscoveredSnapshot
	for d := range 8 {
		found = append(found, DiscoveredSnapshot{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files",
			NativeID: string(rune('a' + d)), TakenAt: time.Now().AddDate(0, 0, -5-d)})
	}
	if _, err := st.SyncSnapshots(ctx, id, 10, found); err != nil {
		t.Fatal(err)
	}
	overdue := func() bool {
		t.Helper()
		fresh, err := st.Freshness(ctx)
		if err != nil || len(fresh) != 1 {
			t.Fatalf("%+v %v", fresh, err)
		}
		for _, f := range fresh {
			return f.Overdue
		}
		return false
	}
	if overdue() {
		t.Error("overdue without a sync")
	}
	_ = st.SetSourceSync(ctx, id, "")
	if !overdue() {
		t.Error("five days without a daily backup went unnoticed")
	}
	_ = st.SetSourceSync(ctx, id, "unreachable")
	if overdue() {
		t.Error("a source that cannot be read says nothing about its backups")
	}
	_ = st.SetSourceSync(ctx, id, "")
	ids, _ := st.WorkloadIDs(ctx, nil)
	if err := st.SetWatch(ctx, ids[0], false); err != nil || overdue() {
		t.Errorf("still watched: %v", err)
	}
}

// Schedules that pause at night and at weekends must stay quiet for weeks and
// still notice when the job is gone.
func TestPausesInTheScheduleAreNoOutage(t *testing.T) {
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) // a Monday
	for name, hours := range map[string][]int{
		"daily": {2}, "twice": {8, 18}, "three": {6, 12, 18}, "four": {6, 10, 14, 18},
		"office hours": {8, 9, 10, 11, 12, 13, 14, 15, 16, 17},
	} {
		var times []int64 // newest first
		for d := range 42 {
			at := start.AddDate(0, 0, d)
			if at.Weekday() == time.Saturday || at.Weekday() == time.Sunday {
				continue
			}
			for _, h := range hours {
				next := at.Unix() + int64(h)*3600
				if _, limit := rhythm(times); limit > 0 && next-times[0] > limit {
					t.Errorf("%s: false alarm before %s, limit %d h", name, time.Unix(next, 0).UTC(), limit/3600)
				}
				times = append([]int64{next}, times...)
			}
		}
		if _, limit := rhythm(times); limit == 0 || limit > 4*day {
			t.Errorf("%s: an outage is noticed after %d h", name, limit/3600)
		}
	}
}
