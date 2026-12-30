// Package store persists Snaphound's state in a single SQLite database.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique constraint rejects a write.
var ErrConflict = errors.New("already exists")

// Store wraps the database. Writes go through a single connection because
// SQLite allows one writer; reads use a separate pool and never block on it.
type Store struct {
	w *sql.DB
	r *sql.DB

	coverage newestCoverage
}

// Open opens (and creates or upgrades) the database at path.
func Open(ctx context.Context, path string) (*Store, error) {
	dsn := func(extra string) string {
		q := []string{
			"_pragma=busy_timeout(10000)",
			"_pragma=foreign_keys(1)",
			"_pragma=journal_mode(WAL)",
			"_pragma=synchronous(NORMAL)",
			// Classifying millions of files needs hundreds of megabytes for
			// intermediate results. They hold no more than the database does,
			// and /tmp in the container is small.
			"_pragma=temp_store(FILE)",
			"_pragma=" + url.QueryEscape("temp_store_directory('"+strings.ReplaceAll(filepath.Dir(path), "'", "''")+"')"),
		}
		if extra != "" {
			q = append(q, extra)
		}
		return "file:" + url.PathEscape(path) + "?" + strings.Join(q, "&")
	}
	if path == ":memory:" {
		// A shared in-memory database for tests.
		dsn = func(string) string {
			return "file:snaphound-" + fmt.Sprint(time.Now().UnixNano()) +
				"?mode=memory&cache=shared&_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)"
		}
		d := dsn("")
		w, err := sql.Open("sqlite", d)
		if err != nil {
			return nil, err
		}
		w.SetMaxOpenConns(1)
		s := &Store{w: w, r: w}
		if err := s.migrate(ctx); err != nil {
			w.Close()
			return nil, err
		}
		return s, nil
	}

	// The indexes of millions of files are written all over. With the 2 MB that
	// are the default, SQLite reads and writes the same pages again and again.
	w, err := sql.Open("sqlite", dsn("_txlock=immediate&_pragma=cache_size(-32000)"))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	w.SetMaxOpenConns(1)
	if err := w.PingContext(ctx); err != nil {
		w.Close()
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	r, err := sql.Open("sqlite", dsn("_pragma=query_only(1)"))
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	r.SetMaxOpenConns(8)

	s := &Store{w: w, r: r}
	if err := s.migrate(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error {
	var err error
	if s.r != s.w {
		err = s.r.Close()
	}
	return errors.Join(err, s.w.Close())
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.w.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("prepare migrations: %w", err)
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		var n int
		if err := s.w.QueryRowContext(ctx,
			`SELECT count(*) FROM schema_migrations WHERE name = ?`, name).Scan(&n); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if n > 0 {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		err = s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO schema_migrations (name, applied_at) VALUES (?, ?)`, name, now())
			return err
		})
		if err != nil {
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
	}
	return s.packRules(ctx)
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func now() int64 { return time.Now().Unix() }

func unix(t int64) time.Time {
	if t == 0 {
		return time.Time{}
	}
	return time.Unix(t, 0).UTC()
}

func nullUnix(t sql.NullInt64) *time.Time {
	if !t.Valid {
		return nil
	}
	v := unix(t.Int64)
	return &v
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// IsFull reports whether a write failed because the disk has no room left.
func IsFull(err error) bool {
	return err != nil && strings.Contains(err.Error(), "database or disk is full")
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case isUnique(err):
		return ErrConflict
	}
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// escapeLike escapes s for use inside a LIKE pattern with ESCAPE '\'.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Page bounds a list query.
type Page struct {
	Limit  int
	Offset int
}

func (p Page) norm(def, max int) (int, int) {
	l, o := p.Limit, p.Offset
	if l <= 0 {
		l = def
	}
	if l > max {
		l = max
	}
	if o < 0 {
		o = 0
	}
	return l, o
}
