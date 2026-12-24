package store

import (
	"context"
	"database/sql"
	"maps"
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

// Sources from before files in virtual machines could be read must not start
// to read whole disks after an update.
func TestMigrationKeepsComparingBlocks(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"migrations/0001_init.sql", "migrations/0002_alerts.sql"} {
		body, err := migrations.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations VALUES (?, 1)`, name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO sources (id, name, kind, config, created_at) VALUES
		(1, 'pbs', 'pbs', '{"server":"pbs.lan","datastore":"d"}', 1), (2, 'nas', 'dir', '{"path":"/backups"}', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pbs, err := st.Source(ctx, 1)
	if err != nil || pbs.Config["vm_files"] != "Blocks only" || pbs.Config["server"] != "pbs.lan" {
		t.Errorf("%+v %v", pbs, err)
	}
	nas, err := st.Source(ctx, 2)
	if err != nil || len(nas.Config) != 1 {
		t.Errorf("%+v %v", nas, err)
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

func TestNights(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO sources (id, name, kind, created_at) VALUES (1, 'nas', 'dir', 0)`)
	exec(`INSERT INTO workloads (id, source_id, key, name, kind) VALUES (1, 1, 'a', 'a', 'files'), (2, 1, 'b', 'b', 'files')`)
	today := now() / day * day
	add := func(id, wl, at int64, state, verdict, stats string) {
		t.Helper()
		exec(`INSERT INTO snapshots (id, workload_id, native_id, taken_at, state, verdict, stats, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
			id, wl, id, at, state, verdict, stats)
	}
	// Workload 1 has three backups on one day, the worst in the middle.
	add(1, 1, today-90*day, StateScanned, VerdictClean, `{}`)
	add(2, 1, today-9*day+3600, StateScanned, VerdictClean, `{"files":7,"churn":0.5}`)
	add(3, 1, today-9*day+7200, StateScanned, VerdictInfected, `{"files":8}`)
	add(4, 1, today-9*day+23*3600, StateScanned, VerdictSuspicious, `{}`)
	add(5, 1, today-2*day, StatePending, VerdictUnknown, `{}`)
	add(6, 2, today-3*day, StateScanned, VerdictClean, `{}`)

	ids := func(workload int64, days int, zone *time.Location) map[int64][]int64 {
		t.Helper()
		nights, err := s.Nights(ctx, workload, days, zone)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64][]int64{}
		for wl, list := range nights {
			for _, n := range list {
				out[wl] = append(out[wl], n.ID)
			}
		}
		return out
	}
	// Days without a backup do not count, however long ago the last one was.
	for name, c := range map[string]struct {
		workload int64
		days     int
		zone     *time.Location
		want     map[int64][]int64
	}{
		"all":                           {0, 10, time.UTC, map[int64][]int64{1: {1, 3, 5}, 2: {6}}},
		"last two days":                 {0, 2, time.UTC, map[int64][]int64{1: {3, 5}, 2: {6}}},
		"one workload":                  {2, 10, time.UTC, map[int64][]int64{2: {6}}},
		"two hours east splits the day": {1, 10, time.FixedZone("", 7200), map[int64][]int64{1: {1, 3, 4, 5}}},
	} {
		if got := ids(c.workload, c.days, c.zone); !maps.EqualFunc(got, c.want, slices.Equal) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	nights, err := s.Nights(ctx, 1, 10, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	n := nights[1][1]
	if n.Count != 3 || n.Files == nil || *n.Files != 8 || n.Churn != nil || n.TakenAt.Unix() != today-9*day+7200 {
		t.Errorf("worst of the day: %+v", n)
	}
}

func TestNightsKeepTheirDayAcrossAClockChange(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO sources (id, name, kind, created_at) VALUES (1, 'nas', 'dir', 0);
		INSERT INTO workloads (id, source_id, key, name, kind) VALUES (1, 1, 'a', 'a', 'files')`); err != nil {
		t.Fatal(err)
	}
	// Two backups on each day, half an hour after it began and before it ended,
	// once in summer and once in winter. One of the two is off by an hour with
	// the offset of today.
	id := 0
	for _, month := range []time.Month{time.January, time.July} {
		for d := 10; d < 13; d++ {
			for _, at := range []time.Time{time.Date(2025, month, d, 0, 30, 0, 0, zone), time.Date(2025, month, d, 23, 30, 0, 0, zone)} {
				id++
				if _, err := s.w.ExecContext(ctx, `INSERT INTO snapshots (id, workload_id, native_id, taken_at, state, verdict, stats, discovered_at)
					VALUES (?, 1, ?, ?, 'scanned', 'clean', '{}', 0)`, id, id, at.Unix()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for days, want := range map[int]int{10: 6, 5: 5, 2: 2} {
		nights, err := s.Nights(ctx, 1, days, zone)
		if err != nil {
			t.Fatal(err)
		}
		if len(nights[1]) != want {
			t.Errorf("last %d days: got %d, want %d", days, len(nights[1]), want)
		}
		for _, n := range nights[1] {
			if n.Count != 2 {
				t.Errorf("%s has %d backups, want 2", n.TakenAt.In(zone), n.Count)
			}
		}
	}
}
