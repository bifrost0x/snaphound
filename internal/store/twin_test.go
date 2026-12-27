package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestTheTwoHalvesOfAVirtualMachineKnowEachOther(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "a", Kind: "pbs", Config: map[string]string{}, IntervalSec: 3600, Backfill: 100, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	if _, err := st.SyncSnapshots(ctx, src, 100, []DiscoveredSnapshot{
		{WorkloadKey: "\x1fvm/100", WorkloadName: "vm/100", WorkloadKind: "image", NativeID: "1", TakenAt: at},
		{WorkloadKey: "\x1fvm/100\x1ffiles", WorkloadName: "vm/100", WorkloadKind: "files", NativeID: "1", TakenAt: at},
		{WorkloadKey: "\x1fct/101", WorkloadName: "ct/101", WorkloadKind: "files", NativeID: "2", TakenAt: at},
	}); err != nil {
		t.Fatal(err)
	}
	list, err := st.WorkloadSummaries(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, w := range list {
		ids[w.Name+" "+w.Kind] = w.ID
	}
	for _, w := range list {
		var want int64
		switch w.Name + " " + w.Kind {
		case "vm/100 image":
			want = ids["vm/100 files"]
		case "vm/100 files":
			want = ids["vm/100 image"]
		}
		if (want == 0) != (w.TwinID == nil) || (want != 0 && *w.TwinID != want) {
			t.Errorf("%s: twin %v, want %d", w.Name, w.TwinID, want)
		}
	}

	// The findings of a machine are those of both halves, from whichever
	// half it is asked for.
	for _, w := range list {
		if _, err := st.w.ExecContext(ctx,
			`INSERT INTO findings (workload_id, snapshot_id, kind, severity, engine, rule, path, detail, created_at)
			 VALUES (?, (SELECT id FROM snapshots WHERE workload_id = ?), 'anomaly', 'high', 'entropy', 'r', '', '{}', 0)`, w.ID, w.ID); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string][2]int{"vm/100 image": {1, 2}, "vm/100 files": {1, 2}, "ct/101 files": {1, 1}} {
		_, alone, err := st.Findings(ctx, FindingFilter{WorkloadID: ids[name]}, Page{})
		if err != nil {
			t.Fatal(err)
		}
		_, both, err := st.Findings(ctx, FindingFilter{WorkloadID: ids[name], Halves: true}, Page{})
		if err != nil {
			t.Fatal(err)
		}
		if alone != want[0] || both != want[1] {
			t.Errorf("%s: %d findings alone and %d of the machine, want %v", name, alone, both, want)
		}
	}
}

func TestStoredSensitiveFindingsFollowAChangedRule(t *testing.T) {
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
	if _, err := st.SyncSnapshots(ctx, src, 100, []DiscoveredSnapshot{
		{WorkloadKey: "w", WorkloadName: "w", WorkloadKind: "files", NativeID: "1", TakenAt: time.Now().Add(-time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	for path, detail := range map[string]string{
		"gone":    `{"payment_card":3,"excerpt":"x"}`,
		"less":    `{"payment_card":3,"github_token":1,"excerpt":"x"}`,
		"kept":    `{"iban":2,"excerpt":"y"}`,
		"malware": `{}`,
	} {
		kind, rule := KindSensitive, "payment_card"
		if path == "malware" {
			kind = KindMalware
		}
		if _, err := st.w.ExecContext(ctx,
			`INSERT INTO findings (workload_id, snapshot_id, kind, severity, engine, rule, path, detail, created_at)
			 VALUES (1, 1, ?, 'info', 'patterns', ?, ?, ?, 0)`, kind, rule, path, detail); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := st.ReviseSensitive(ctx, func(_ string, counts map[string]int, _ string) map[string]int {
		delete(counts, "payment_card")
		return counts
	})
	if err != nil || removed != 1 {
		t.Fatal(removed, err)
	}
	rows, err := st.r.QueryContext(ctx, `SELECT path, rule, detail FROM findings ORDER BY path`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var path, rule, detail string
		if err := rows.Scan(&path, &rule, &detail); err != nil {
			t.Fatal(err)
		}
		got = append(got, path+" "+rule+" "+detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{`kept payment_card {"iban":2,"excerpt":"y"}`, `less github_token {"github_token":1}`, `malware payment_card {}`}
	if len(got) != len(want) {
		t.Fatalf("left: %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d: %s, want %s", i, got[i], want[i])
		}
	}
}

func TestAMachineLeavesWithItsLastBackup(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "a", Kind: "pbs", Config: map[string]string{}, IntervalSec: 3600, Backfill: 100, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-time.Hour)
	stays := DiscoveredSnapshot{WorkloadKey: "a", WorkloadName: "stays", WorkloadKind: "files", NativeID: "1", TakenAt: at}
	leaves := DiscoveredSnapshot{WorkloadKey: "b", WorkloadName: "leaves", WorkloadKind: "files", NativeID: "2", TakenAt: at}
	look := func(want int, found ...DiscoveredSnapshot) {
		t.Helper()
		if _, err := st.SyncSnapshots(ctx, src, 100, found); err != nil {
			t.Fatal(err)
		}
		list, err := st.Machines(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		o, err := st.Overview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		files, err := st.SearchFiles(ctx, "report", 0, Page{})
		if err != nil {
			t.Fatal(err)
		}
		hits, err := st.HuntIndexMatches(ctx, HuntSpec{Paths: []string{"report"}}, 10)
		if err != nil {
			t.Fatal(err)
		}
		verdicts := 0
		for _, n := range o.Verdicts {
			verdicts += n
		}
		if len(list) != want || o.Workloads != want || verdicts != want || o.FilesIndexed != int64(want) || len(files) != want || len(hits) != want {
			t.Errorf("%d machines, %d counted, %d with a verdict, %d files, %d found, %d hunted; want %d of each",
				len(list), o.Workloads, verdicts, o.FilesIndexed, len(files), len(hits), want)
		}
	}
	if _, err := st.SyncSnapshots(ctx, src, 100, []DiscoveredSnapshot{stays, leaves}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO file_versions (workload_id, path, size, mtime, first_seq) SELECT id, '/report.txt', 1, 0, 1 FROM workloads`); err != nil {
		t.Fatal(err)
	}
	look(2, stays, leaves)
	look(1, stays)
	look(2, stays, leaves) // and it is back with its backup
}
