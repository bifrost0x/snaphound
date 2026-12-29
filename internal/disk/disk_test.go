package disk

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

const page = 4096

// sparse keeps an image in memory without its empty pages.
type sparse struct {
	pages map[int64][]byte
	size  int64
}

func (s *sparse) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off >= s.size {
			return n, io.EOF
		}
		part := p[n:min(len(p), n+int(min(page-off%page, s.size-off)))]
		if b := s.pages[off/page]; b != nil {
			copy(part, b[off%page:])
		} else {
			clear(part)
		}
		n, off = n+len(part), off+int64(len(part))
	}
	return n, nil
}

func loadImage(tb testing.TB, name string) *sparse {
	tb.Helper()
	f, err := os.Open("testdata/" + name + ".img.zst")
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		tb.Fatal(err)
	}
	defer zr.Close()
	s := &sparse{pages: map[int64][]byte{}}
	empty := make([]byte, page)
	for {
		b := make([]byte, page)
		n, err := io.ReadFull(zr, b)
		if n > 0 && !bytes.Equal(b, empty) {
			s.pages[s.size/page] = b
		}
		s.size += int64(n)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return s
		}
		if err != nil {
			tb.Fatal(err)
		}
	}
}

func wantSums(t *testing.T, name string) map[string]string {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".sums")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	for sc := bufio.NewScanner(f); sc.Scan(); {
		sum, path, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			t.Fatalf("bad line %q", sc.Text())
		}
		out[path] = sum
	}
	return out
}

func readAll(t *testing.T, vols []Volume) (sums map[string]string, problems map[string]string) {
	t.Helper()
	sums, problems = map[string]string{}, map[string]string{}
	for _, v := range vols {
		if v.Problem != "" {
			problems[v.Name] = v.Problem
			continue
		}
		var files []File
		if err := v.fs.walk(func(f File) error { files = append(files, f); return nil }); err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		for _, f := range files {
			r, err := v.fs.open(f.Ref)
			if err != nil {
				t.Errorf("%s%s: %v", v.Name, f.Path, err)
				continue
			}
			h := sha256.New()
			n, err := io.Copy(h, r)
			if err != nil || n != f.Size {
				t.Errorf("%s%s: read %d of %d bytes: %v", v.Name, f.Path, n, f.Size, err)
			}
			if f.MTime < 1.7e18 || f.MTime > 4e18 {
				t.Errorf("%s%s: unlikely time %d", v.Name, f.Path, f.MTime)
			}
			sums["/"+v.Name+f.Path] = hex.EncodeToString(h.Sum(nil))
		}
	}
	return sums, problems
}

func TestFilesOnRealImages(t *testing.T) {
	linux, mixed := loadImage(t, "linux"), loadImage(t, "mixed")
	vols, err := Volumes([]Image{{Name: "scsi0", Size: linux.size, R: linux}, {Name: "scsi1", Size: mixed.size, R: mixed}})
	if err != nil {
		t.Fatal(err)
	}
	got, problems := readAll(t, vols)
	if len(problems) != 1 || problems["scsi1/p5"] != "encrypted with LUKS" {
		t.Errorf("problems: %v", problems)
	}
	want := wantSums(t, "linux")
	for k, v := range wantSums(t, "mixed") {
		want[k] = v
	}
	var bad []string
	for p, sum := range want {
		if got[p] != sum {
			bad = append(bad, p+" "+got[p])
		}
	}
	for p := range got {
		if want[p] == "" {
			bad = append(bad, "unexpected "+p)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("%d of %d files differ, for example:\n%s", len(bad), len(want), strings.Join(bad[:min(len(bad), 20)], "\n"))
	}
	t.Logf("%d files on %d volumes", len(got), len(vols))

	// One file is found without a look into the other directories.
	for one := range want {
		dirs := map[string]bool{}
		for d := path.Dir(one); !dirs[d]; d = path.Dir(d) {
			dirs[d] = true
		}
		found := false
		for _, v := range vols {
			only := scope{v.Name, dirs}
			if fs, ok := v.fs.(interface{ limit(scope) }); ok && v.Problem == "" && !only.skips("/") {
				fs.limit(only)
				if err := v.fs.walk(func(f File) error {
					p := "/" + v.Name + f.Path
					found = found || p == one
					if !dirs[path.Dir(p)] && utf8.ValidString(p) {
						t.Errorf("%s was listed on the way to %s", p, one)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if !found {
					t.Errorf("%s was not found", one)
				}
			}
		}
	}
}
