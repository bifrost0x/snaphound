package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsFull(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "it's.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if IsFull(st.SetSetting(ctx, "a", "b")) {
		t.Error("there is room")
	}
	if _, err := st.w.ExecContext(ctx, `PRAGMA max_page_count = 1`); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "a", strings.Repeat("x", 1<<20)); !IsFull(err) {
		t.Errorf("a full disk is not recognised: %v", err)
	}
}
