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
