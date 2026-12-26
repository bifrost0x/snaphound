package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestLimitMemory(t *testing.T) {
	before := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(before)
	t.Setenv("GOMEMLIMIT", "")
	file := filepath.Join(t.TempDir(), "memory.max")
	for _, c := range []struct {
		content string
		want    int64
	}{{"max\n", math.MaxInt64}, {"1000\n", 700}} {
		if err := os.WriteFile(file, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		limitMemory(file)
		if got := debug.SetMemoryLimit(-1); got != c.want {
			t.Errorf("%q: %d, want %d", c.content, got, c.want)
		}
	}
	// Without the first file the second one counts.
	debug.SetMemoryLimit(math.MaxInt64)
	limitMemory(filepath.Join(t.TempDir(), "absent"), file)
	if got := debug.SetMemoryLimit(-1); got != 700 {
		t.Errorf("second file: %d, want 700", got)
	}
}
