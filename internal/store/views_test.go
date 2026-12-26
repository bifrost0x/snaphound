package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestAFailedSourceIsTriedAgainSoon(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for name, errText := range map[string]string{"healthy": "", "failed": "unreachable"} {
		id, err := st.CreateSource(ctx, Source{Name: name, Kind: "dir", Config: map[string]string{}, IntervalSec: 86400, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetSourceSync(ctx, id, errText); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := st.DueSources(ctx); err != nil || len(list) != 0 {
		t.Errorf("due at once: %+v %v", list, err)
	}
	if _, err := st.w.ExecContext(ctx, `UPDATE sources SET last_sync_at = last_sync_at - 360`); err != nil {
		t.Fatal(err)
	}
	if list, err := st.DueSources(ctx); err != nil || len(list) != 1 || list[0].Name != "failed" {
		t.Errorf("due after six minutes: %+v %v", list, err)
	}
}

func TestMatchesOfWeakRulesAreNotCountedAsOpenFindings(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "nas", Kind: "dir", Config: map[string]string{}, IntervalSec: 86400, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO workloads (id, source_id, key, name, kind) VALUES (1, ?, 'nas', 'nas', 'files')`, src); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO snapshots (id, workload_id, native_id, taken_at, discovered_at) VALUES (1, 1, 'a', 1, 1)`,
		`INSERT INTO findings (workload_id, snapshot_id, kind, severity, engine, rule, path, created_at) VALUES
		   (1, 1, 'indicator', 'medium', 'yara', 'HKTL_socat', '/usr/bin/socat', 1),
		   (1, 1, 'indicator', 'medium', 'names', 'ransom-note-name', '/README.txt', 1),
		   (1, 1, 'malware', 'high', 'yara', 'Some_Family', '/tmp/x', 1)`,
	} {
		if _, err := st.w.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	o, err := st.Overview(ctx)
	if err != nil || o.OpenFindings["medium"] != 1 || o.OpenFindings["high"] != 1 {
		t.Errorf("open findings: %+v %v", o.OpenFindings, err)
	}
	list, err := st.WorkloadSummaries(ctx, 0)
	if err != nil || len(list) != 1 || list[0].OpenFindings != 2 {
		t.Errorf("open findings of the machine: %+v %v", list, err)
	}
	for weak, want := range map[string]int{"": 3, "none": 2, "only": 1} {
		got, total, err := st.Findings(ctx, FindingFilter{Weak: weak}, Page{})
		if err != nil || total != want || len(got) != want {
			t.Errorf("weak %q: %d findings, want %d: %v", weak, total, want, err)
		}
	}
}

func TestAFindingFollowsTheRankOfItsRule(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src, err := st.CreateSource(ctx, Source{Name: "nas", Kind: "dir", Config: map[string]string{}, IntervalSec: 86400, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO workloads (id, source_id, key, name, kind, head_seq) VALUES (1, ?, 'nas', 'nas', 'files', 1)`, src); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO snapshots (id, workload_id, native_id, taken_at, discovered_at, seq, state, verdict) VALUES (1, 1, 'a', 1, 1, 1, 'scanned', 'clean')`,
		`INSERT INTO file_versions (id, workload_id, path, size, mtime, sha256, first_seq, flags) VALUES (1, 1, '/tmp/x', 3, 1, 'aa', 1, 1)`,
		`INSERT INTO findings (id, workload_id, snapshot_id, file_version_id, kind, severity, engine, rule, path, sha256, created_at)
		 VALUES (1, 1, 1, 1, 'indicator', 'medium', 'yara', 'SUSP_Thing', '/tmp/x', 'aa', 1)`,
	} {
		if _, err := st.w.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (kind, verdict, alert string) {
		t.Helper()
		if err := st.r.QueryRowContext(ctx, `SELECT f.kind, s.verdict, s.alert FROM findings f JOIN snapshots s ON s.id = f.snapshot_id`).
			Scan(&kind, &verdict, &alert); err != nil {
			t.Fatal(err)
		}
		return
	}
	// The feed now calls the rule malware.
	if err := st.RecheckDone(ctx, "set-2", map[int64]int{1: RecheckStrong}); err != nil {
		t.Fatal(err)
	}
	if kind, verdict, alert := state(); kind != KindMalware || verdict != VerdictInfected || alert != "verdict" {
		t.Errorf("a hint that became malware: %s %s %q", kind, verdict, alert)
	}
	// And later a hint again.
	if err := st.RecheckDone(ctx, "set-3", map[int64]int{1: RecheckWeak}); err != nil {
		t.Fatal(err)
	}
	if kind, verdict, _ := state(); kind != KindIndicator || verdict != VerdictClean {
		t.Errorf("malware that became a hint: %s %s", kind, verdict)
	}
}
