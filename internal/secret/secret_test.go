package secret

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealIsBoundToKeyAndContext(t *testing.T) {
	b := NewForTest()
	sealed, err := b.Seal([]byte("repository password"), "source:1")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("password")) {
		t.Fatal("plaintext is visible in the sealed value")
	}
	if got, err := b.Open(sealed, "source:1"); err != nil || string(got) != "repository password" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := b.Open(sealed, "source:2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("value opened under a different record: %v", err)
	}
	if _, err := NewForTest().Open(sealed, "source:1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("value opened with a different key: %v", err)
	}
	for _, i := range []int{0, 1, len(sealed) - 1} {
		mod := bytes.Clone(sealed)
		mod[i] ^= 1
		if _, err := b.Open(mod, "source:1"); err == nil {
			t.Errorf("tampering with byte %d went unnoticed", i)
		}
	}
	for _, short := range [][]byte{nil, {1}, sealed[:20]} {
		if _, err := b.Open(short, "source:1"); err == nil {
			t.Errorf("truncated value of %d bytes opened", len(short))
		}
	}
}

func TestLoadCreatesAndReusesTheKeyFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sub", "master.key")
	a, err := Load("", file)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := a.Seal([]byte("x"), "c")
	b, err := Load("", file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealed, "c"); err != nil {
		t.Fatalf("key was not reused: %v", err)
	}
	// A damaged key must stop the service instead of being replaced, which
	// would orphan every stored credential.
	if err := os.WriteFile(file, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("", file); err == nil {
		t.Fatal("damaged key file accepted")
	}
	if _, err := Load("dG9vIHNob3J0", file); err == nil {
		t.Fatal("short key from the environment accepted")
	}
}
