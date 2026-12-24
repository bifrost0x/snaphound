package disk

import (
	"io"
	"math/rand/v2"
	"testing"
)

// flipped is an image with some bytes changed.
type flipped struct {
	*sparse
	at map[int64]byte
}

func (f *flipped) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.sparse.ReadAt(p, off)
	if len(f.at) < n {
		for at, b := range f.at {
			if at >= off && at < off+int64(n) {
				p[at-off] ^= b
			}
		}
		return n, err
	}
	for i := range p[:n] {
		p[i] ^= f.at[off+int64(i)]
	}
	return n, err
}

// Damaged and forged images must end in an error or in unreadable files, not
// in a crash or an endless loop. The test timeout catches the latter.
func TestDamagedImages(t *testing.T) {
	rounds := 150
	if testing.Short() {
		rounds = 20
	}
	for _, name := range []string{"linux", "mixed"} {
		img := loadImage(t, name)
		var pages []int64
		for no := range img.pages {
			pages = append(pages, no)
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(rounds) {
				rnd := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // reproducible damage
				f := &flipped{sparse: img, at: map[int64]byte{}}
				for range 1 + rnd.IntN(400) {
					no := pages[rnd.IntN(len(pages))]
					f.at[no*page+int64(rnd.IntN(page))] = byte(1 + rnd.IntN(255))
				}
				parseAll(t, seed, f, img.size)
			}
		})
	}
}

func parseAll(t *testing.T, seed uint64, r io.ReaderAt, size int64) {
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("seed %d: panic: %v", seed, p)
		}
	}()
	vols, err := Volumes([]Image{{Name: "d", Size: size, R: r}})
	if err != nil {
		return
	}
	for _, v := range vols {
		if v.fs == nil {
			continue
		}
		n := 0
		_ = v.fs.walk(func(f File) error {
			if n++; n%20 == 0 {
				if r, err := v.fs.open(f.Ref); err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(r, 2<<20))
				}
			}
			return nil
		})
	}
}

func FuzzVolumes(f *testing.F) {
	f.Add([]byte("seed"))
	f.Fuzz(func(t *testing.T, b []byte) {
		img := &sparse{pages: map[int64][]byte{}, size: 4 << 20}
		for i := 0; i < len(b); i += page {
			p := make([]byte, page)
			copy(p, b[i:])
			img.pages[int64(i/page)] = p
		}
		parseAll(t, 0, img, img.size)
	})
}

func FuzzArchive(f *testing.F) {
	f.Add([]byte("seed"))
	f.Fuzz(func(t *testing.T, b []byte) {
		v := newVolume(bytesAt(b), 0, int64(len(b)))
		a := &pxar{meta: v, payload: v}
		_ = a.walk(func(x File) error { _, _ = a.open(x.Ref); return nil })
		_ = lznt1(b, 65536)
		_, _ = parseLVM(string(b))
	})
}

type bytesAt []byte

func (b bytesAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
