package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func yaraSet(t *testing.T, rules ...string) (*Manager, *Set) {
	t.Helper()
	if !execx.Available(yaraTool) {
		t.Skip("YARA-X is not installed")
	}
	m := NewManager(t.TempDir(), "")
	set, err := m.Build(context.Background(), rules)
	if err != nil {
		t.Fatal(err)
	}
	return m, set
}

func files(t *testing.T, bodies map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range bodies {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const evilRule = `rule evil { strings: $a = "EVILMARK" condition: $a }`

// Many batches at once must neither mix up their answers nor lose one.
func TestScansShareLoadedPrograms(t *testing.T) {
	m, set := yaraSet(t, evilRule)
	var wg sync.WaitGroup
	for range 12 {
		bodies := map[string]string{}
		for i := range 300 {
			bodies[fmt.Sprint("f", i)] = map[bool]string{true: "EVILMARK", false: "clean"}[i%7 == 0]
		}
		dir := files(t, bodies)
		wg.Go(func() {
			r, err := set.ScanDir(context.Background(), dir)
			if err != nil || len(r.Failed) > 0 || len(r.Matches) != 43 {
				t.Errorf("%d matches, %d failed, %v", len(r.Matches), len(r.Failed), err)
			}
		})
	}
	wg.Wait()
	if n := len(m.pool.idle); n == 0 || n > cap(m.pool.slots) {
		t.Errorf("%d programs wait, at most %d may", n, cap(m.pool.slots))
	}
}

func TestAProgramThatDiesIsReplaced(t *testing.T) {
	m, set := yaraSet(t, evilRule)
	for _, w := range m.pool.idle {
		w.session.Kill()
	}
	r, err := set.ScanDir(context.Background(), files(t, map[string]string{"a": "EVILMARK", "b": "clean"}))
	if err != nil || len(r.Matches["a"]) != 1 || len(r.Failed) > 0 {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestAFileThatCannotBeReadIsNotClean(t *testing.T) {
	_, set := yaraSet(t, evilRule)
	dir := files(t, map[string]string{"gone": "x", "ok": "EVILMARK", "odd\nname": "EVILMARK"})
	if err := os.Chmod(filepath.Join(dir, "gone"), 0); err != nil {
		t.Fatal(err)
	}
	r, err := set.ScanDir(context.Background(), dir)
	if err != nil || r.Failed["gone"] != (os.Getuid() != 0) || !r.Failed["odd\nname"] || r.Failed["ok"] || len(r.Matches["ok"]) != 1 {
		t.Errorf("%+v, %v", r, err)
	}
}

// A global rule and one with the name of the helper must not hide that a file
// was checked.
func TestRulesOfTheUserCannotHideTheAnswer(t *testing.T) {
	_, set := yaraSet(t, "global rule never { condition: false }\nrule seen { condition: true }\n"+evilRule)
	r, err := set.ScanDir(context.Background(), files(t, map[string]string{"a": "EVILMARK"}))
	if err != nil || len(r.Failed) > 0 || len(r.Matches) > 0 {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestACancelledScanEnds(t *testing.T) {
	_, set := yaraSet(t, evilRule)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := set.ScanDir(ctx, files(t, map[string]string{"a": "x"})); !errors.Is(err, context.Canceled) {
		t.Errorf("ended with %v", err)
	}
}

func TestARuleThatIsNotAcceptedIsNamed(t *testing.T) {
	m, _ := yaraSet(t, evilRule)
	_, err := m.Build(context.Background(), []string{evilRule, "rule Old_One { condition: foo }"})
	var bad *RuleError
	if !errors.As(err, &bad) {
		t.Fatalf("built with %v", err)
	}
	if p := m.Status().Problem; !strings.Contains(p, "Old_One: unknown identifier") || strings.Contains(p, "/") {
		t.Errorf("problem: %s", p)
	}
	if _, err := m.Ready(); !errors.Is(err, ErrNotReady) {
		t.Error("scans go on without the rule")
	}
	if err := m.Validate(context.Background(), []string{"rule a {"}); err == nil || strings.Contains(err.Error(), "/") {
		t.Errorf("syntax error: %v", err)
	}
}
