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
