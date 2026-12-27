package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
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

func TestOwnDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := ownDir(dir); err != nil {
		t.Fatalf("new directory: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("probe left %d files behind", len(left))
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err := ownDir(dir)
	if err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "user ") {
		t.Fatalf("read-only directory: %v", err)
	}
}

func TestLocalAddr(t *testing.T) {
	for listen, want := range map[string]string{
		":8484": "127.0.0.1:8484", "0.0.0.0:80": "127.0.0.1:80", "[::]:80": "127.0.0.1:80", "192.0.2.5:8484": "192.0.2.5:8484",
	} {
		if got, err := localAddr(listen); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", listen, got, err, want)
		}
	}
}
