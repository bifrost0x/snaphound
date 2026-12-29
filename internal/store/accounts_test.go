package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// Whoever is signed in can use the interface while the result of a scan is
// written.
func TestASessionDoesNotWaitForAScan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.tx(ctx, func(*sql.Tx) error { return st.TouchSession(ctx, []byte("hash")) }); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchSession(ctx, []byte("hash")); err != nil {
		t.Fatal(err)
	}
}
