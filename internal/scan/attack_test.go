package scan

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/store"
)

// quietWeek is a history without an incident, up to day 6.
func quietWeek(t *testing.T) *fixture {
	f := newFixture(t)
	f.seedOffice(day(1), 60)
	for d := 2; d <= 6; d++ {
		f.clone(day(d-1), day(d))
		f.write(day(d), fmt.Sprintf("notes/day-%d.md", d), text(10, "note"))
	}
	return f
}

// change replaces every file under docs and gives it the name that fn returns.
func (f *fixture) change(snap string, limit int, fn func(name string, data []byte) (string, []byte)) {
	f.t.Helper()
	dir := filepath.Join(f.root, snap, "docs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, e := range entries[:min(limit, len(entries))] {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			f.t.Fatal(err)
		}
		name, data := fn(e.Name(), data)
		if name == "" {
			continue
		}
		if name != e.Name() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				f.t.Fatal(err)
			}
		}
		f.write(snap, "docs/"+name, data)
	}
}

func TestAttackVariants(t *testing.T) {
	n := 0
	for _, tc := range []struct {
		name string
		want string
		fn   func(string, []byte) (string, []byte)
	}{
		{"random names", "suspicious", func(_ string, d []byte) (string, []byte) {
			n++
			return fmt.Sprintf("%08x", n*7919), random(len(d))
		}},
		{"overwritten with zeros", "suspicious", func(s string, d []byte) (string, []byte) { return s, make([]byte, len(d)) }},
		{"encoded after encryption", "suspicious", func(s string, d []byte) (string, []byte) {
			return s, []byte(base64.StdEncoding.EncodeToString(random(len(d))))
		}},
		{"compressed", "clean", func(s string, d []byte) (string, []byte) {
			var b bytes.Buffer
			w := gzip.NewWriter(&b)
			_, _ = w.Write(d)
			_ = w.Close()
			return s + ".gz", b.Bytes()
		}},
		{"renamed only", "clean", func(s string, d []byte) (string, []byte) { return s + ".old", d }},
		{"unknown ending with new content", "suspicious", func(s string, d []byte) (string, []byte) {
			return s + ".gz", random(len(d))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := quietWeek(t)
			f.clone(day(6), day(7))
			f.change(day(7), 1000, tc.fn)
			f.scanAll()
			if got := f.verdicts()[day(7)]; got != "scanned/"+tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// Files that come and go in different places have nothing to do with each
// other, as during a system upgrade.
func TestUnrelatedFilesAreNotReplaced(t *testing.T) {
	f := quietWeek(t)
	f.clone(day(6), day(7))
	if err := os.RemoveAll(filepath.Join(f.root, day(7), "docs")); err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		f.write(day(7), fmt.Sprintf("repo/objects/%02x/%030x", i%8, i), random(5000))
	}
	f.scanAll()
	if got := f.verdicts()[day(7)]; got != "scanned/clean" {
		t.Errorf("got %s, want scanned/clean", got)
	}
}

// Eight files a night stay below the limits of a single day.
func TestSlowEncryptionAddsUp(t *testing.T) {
	f := quietWeek(t)
	for d := 7; d <= 10; d++ {
		f.clone(day(d-1), day(d))
		i := 0
		f.change(day(d), 1000, func(s string, b []byte) (string, []byte) {
			i++
			if i <= (d-7)*8 || i > (d-6)*8 {
				return "", nil
			}
			return s, random(len(b))
		})
	}
	f.scanAll()
	got := f.verdicts()
	if got[day(7)] != "scanned/clean" || got[day(10)] != "scanned/suspicious" {
		t.Errorf("first night %s, fourth night %s", got[day(7)], got[day(10)])
	}
}

func TestWeakRulesDoNotInfect(t *testing.T) {
	set := &engine.Set{}
	hits := []store.ContentHit{{Path: "/a", Matches: `[{"engine":"yara","rule":"r"},{"engine":"clamav","rule":"c"}]`}}
	got := hitFindings(hits, set)
	if len(got) != 2 || got[0].Kind != store.KindMalware || got[1].Severity != "critical" {
		t.Errorf("without a feed: %+v", got)
	}
}
