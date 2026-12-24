package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A backup of Snaphound's own database must not match the rules in it.
func TestRulesAreNotStoredInPlainText(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db.sqlite")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const own, feed = `rule a { strings: $a = "PLANTED-ONE" condition: $a }`, `rule b { strings: $a = "PLANTED-TWO" condition: $a }`
	id, err := s.SaveRule(ctx, Rule{Kind: RuleYara, Name: "own", Body: own, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFeed(ctx, "forge", "Forge", feed, ""); err != nil {
		t.Fatal(err)
	}
	// Written by an earlier version.
	if _, err := s.w.ExecContext(ctx, `INSERT INTO rules (kind, name, body, enabled, note, created_at, updated_at)
		VALUES ('yara', 'old', 'rule c { condition: false }', 1, '', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Rule(ctx, id); err != nil || r.Body != own {
		t.Errorf("own rule: %q %v", r.Body, err)
	}
	mine, feeds, err := s.EnabledYara(ctx)
	if err != nil || len(mine) != 2 || mine[0] != own || mine[1] != "rule c { condition: false }" || len(feeds) != 1 || feeds[0] != feed {
		t.Errorf("enabled rules: %q %q %v", mine, feeds, err)
	}
	long := "rule d { strings: $a = \"PLANTED-OLD\" condition: $a } // " + strings.Repeat("PLANTED-OLD ", 5000)
	if _, err := s.w.ExecContext(ctx, `UPDATE rules SET body = ? WHERE name = 'old'`, long); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	if mine, _, err := s.EnabledYara(ctx); err != nil || len(mine) != 2 || mine[1] != long {
		t.Errorf("after the upgrade: %d rules, %v", len(mine), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(path + "*")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "PLANTED") {
			t.Errorf("%s holds a rule in plain text", filepath.Base(f))
		}
	}
}
