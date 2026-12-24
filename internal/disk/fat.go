package disk

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type fat struct {
	v           *volume
	cluster     int64
	data        int64 // offset of cluster 2
	table       []byte
	bits        int
	root        uint32
	rootDir     []byte // FAT12 and FAT16
	maxClusters uint32
}

func openFAT(v *volume) (filesystem, error) {
	b, err := v.bytes(0, sector)
	if err != nil {
		return nil, err
	}
	bps, spc := int64(le.Uint16(b[11:])), int64(b[13])
	reserved, copies, rootEntries := int64(le.Uint16(b[14:])), int64(b[16]), int64(le.Uint16(b[17:]))
	total, size := int64(le.Uint16(b[19:])), int64(le.Uint16(b[22:]))
	if total == 0 {
		total = int64(le.Uint32(b[32:]))
	}
	fs := &fat{v: v, cluster: bps * spc}
	if size == 0 {
		size = int64(le.Uint32(b[36:]))
	}
	if bps < 512 || bps > 4096 || spc == 0 || reserved == 0 || copies == 0 || size*bps > maxRead {
		return nil, errCorrupt
	}
	rootAt := (reserved + copies*size) * bps
	fs.data = rootAt + (rootEntries*32+bps-1)/bps*bps
	clusters := (total*bps - fs.data) / fs.cluster
	switch {
	case clusters <= 0:
		return nil, errCorrupt
	case clusters < 4085:
		fs.bits = 12
	case clusters < 65525:
		fs.bits = 16
	default:
		fs.bits, fs.root = 32, le.Uint32(b[44:])&0x0fffffff
	}
	fs.maxClusters = uint32(clusters) + 2
	if fs.table, err = v.bytes(reserved*bps, size*bps); err != nil {
		return nil, err
	}
	if fs.bits != 32 {
		if fs.rootDir, err = v.bytes(rootAt, rootEntries*32); err != nil {
			return nil, err
		}
	}
	return fs, nil
}

func (fs *fat) next(c uint32) uint32 {
	switch i := int(c); fs.bits {
	case 12:
		if i += i / 2; i+2 <= len(fs.table) {
			n := uint32(le.Uint16(fs.table[i:]))
			if c&1 == 1 {
				return n >> 4
			}
			return n & 0xfff
		}
	case 16:
		if 2*i+2 <= len(fs.table) {
			return uint32(le.Uint16(fs.table[2*i:]))
		}
	default:
		if 4*i+4 <= len(fs.table) {
			return le.Uint32(fs.table[4*i:]) & 0x0fffffff
		}
	}
	return 0
}

// chain returns the runs of a file. size is -1 for directories, whose length
// is only known from their chain.
func (fs *fat) chain(c uint32, size int64) (*runReader, error) {
	limit := int64(maxDirBytes)
	if size >= 0 {
		limit = size
	}
	r := &runReader{v: newVolume(fs.v, fs.data, fs.v.size-fs.data), bs: fs.cluster, size: size}
	n := int64(0)
	for n*fs.cluster < limit && c >= 2 && c < fs.maxClusters {
		if k := len(r.runs); k > 0 && r.runs[k-1].phys+r.runs[k-1].count == int64(c)-2 {
			r.runs[k-1].count++
		} else {
			r.runs = append(r.runs, run{logical: n, phys: int64(c) - 2, count: 1})
		}
		n++
		if n > int64(fs.maxClusters) {
			return nil, errCorrupt // a loop
		}
		c = fs.next(c)
	}
	if size < 0 {
		r.size = n * fs.cluster
	} else if n*fs.cluster < size {
		return nil, errCorrupt
	}
	return r, checkRuns(r.v, r.bs, r.runs)
}

func (fs *fat) open(ref string) (io.Reader, error) {
	a, b, ok := strings.Cut(ref, ".")
	c, err := strconv.ParseUint(a, 10, 32)
	size, err2 := strconv.ParseInt(b, 10, 64)
	if !ok || err != nil || err2 != nil || size < 0 {
		return nil, errCorrupt
	}
	return fs.chain(uint32(c), size)
}

func dosTime(date, clock uint16) int64 {
	return time.Date(1980+int(date>>9), time.Month(date>>5&15), int(date&31),
		int(clock>>11), int(clock>>5&63), int(clock&31)*2, 0, time.UTC).UnixNano()
}

func (fs *fat) walk(fn func(File) error) error {
	seen := map[uint32]bool{}
	var dir func(raw []byte, path string, depth int) error
	dir = func(raw []byte, path string, depth int) error {
		long := ""
		for ; len(raw) >= 32 && raw[0] != 0; raw = raw[32:] {
			e, attr := raw[:32], raw[11]
			if e[0] == 0xE5 {
				long = ""
				continue
			}
			if attr == 0x0f {
				part := utf16String(append(append(append([]byte{}, e[1:11]...), e[14:26]...), e[28:32]...))
				part, _, _ = strings.Cut(part, "\x00")
				if e[0]&0x40 != 0 {
					long = ""
				}
				if long = part + long; len(long) > 1024 {
					return errCorrupt
				}
				continue
			}
			name := long
			long = ""
			if attr&8 != 0 {
				continue // volume label
			}
			if name == "" {
				name = strings.TrimRight(string(e[:8]), " ")
				if ext := strings.TrimRight(string(e[8:11]), " "); ext != "" {
					name += "." + ext
				}
			}
			if !validName(name) {
				continue
			}
			c := uint32(le.Uint16(e[20:]))<<16 | uint32(le.Uint16(e[26:]))
			if fs.bits != 32 {
				c &= 0xffff
			}
			full := join(path, name)
			if attr&16 == 0 {
				size := int64(le.Uint32(e[28:]))
				if err := fn(File{Path: full, Size: size, MTime: dosTime(le.Uint16(e[24:]), le.Uint16(e[22:])),
					Ref: fmt.Sprintf("%d.%d", c, size), Pos: fs.data + (int64(c)-2)*fs.cluster}); err != nil {
					return err
				}
				continue
			}
			if c < 2 || seen[c] {
				continue
			}
			seen[c] = true
			sub, err := fs.list(c)
			if err == nil && depth > maxDepth {
				err = errCorrupt
			}
			if err == nil {
				err = dir(sub, full, depth+1)
			}
			if err = orDamaged(err, full, fn); err != nil {
				return err
			}
		}
		return nil
	}
	raw := fs.rootDir
	if fs.bits == 32 {
		var err error
		if raw, err = fs.list(fs.root); err != nil {
			return err
		}
	}
	return dir(raw, "/", 0)
}

func (fs *fat) list(c uint32) ([]byte, error) {
	r, err := fs.chain(c, -1)
	if err != nil {
		return nil, err
	}
	if r.size > maxRead {
		return nil, errCorrupt
	}
	return io.ReadAll(r)
}
