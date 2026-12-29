// Package disk lists and reads the files inside disk images and encrypted
// file archives.
//
// The images come from guests, so their content is not trusted. The parsers
// run in a child process that has no credentials, no files and no network
// (see child.go), check every offset against the volume and bound every loop.
package disk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// File is one regular file on a volume.
type File struct {
	Path  string
	Size  int64
	MTime int64 // nanoseconds since the epoch
	// Token changes with every write, also when size and time were put back.
	Token string
	// Ref finds the file again on the same volume.
	Ref string
	// Pos is where the content starts. Reading in this order avoids
	// fetching the same block of the image twice.
	Pos int64
}

// filesystem reads one file system.
type filesystem interface {
	walk(fn func(File) error) error
	open(ref string) (io.Reader, error)
}

// scope limits a walk to the directories somebody is interested in.
type scope struct {
	volume string
	dirs   map[string]bool // nil means all
}

func (s *scope) limit(to scope) { *s = to }

// skips tells whether a directory can be left out. The parent knows a name
// that is no valid text by another one, so such a directory is read.
func (s *scope) skips(dir string) bool {
	return s.dirs != nil && !s.dirs[path.Join("/", s.volume, dir)] && utf8.ValidString(dir)
}

// Volume is a partition or logical volume.
type Volume struct {
	Name string
	// Problem says why the files on it cannot be read. Empty if they can.
	Problem string

	fs filesystem
}

// Image is one disk of a machine.
type Image struct {
	Name string
	Size int64
	R    io.ReaderAt
}

const (
	sector      = 512
	maxRead     = 64 << 20
	maxDepth    = 256
	maxVolumes  = 256
	maxDirBytes = 1 << 30
)

var (
	le = binary.LittleEndian
	be = binary.BigEndian

	errCorrupt = errors.New("the file system is damaged")
)

// volume restricts reads to a part of an image.
type volume struct {
	r    io.ReaderAt
	size int64
}

func newVolume(r io.ReaderAt, off, size int64) *volume {
	return &volume{r: io.NewSectionReader(r, off, size), size: size}
}

func (v *volume) ReadAt(p []byte, off int64) (int, error) { return v.r.ReadAt(p, off) }

// bytes reads exactly n bytes at off.
func (v *volume) bytes(off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || n > maxRead || off > v.size-n {
		return nil, errCorrupt
	}
	b := make([]byte, n)
	if m, err := v.r.ReadAt(b, off); int64(m) < n {
		if err == nil || errors.Is(err, io.EOF) {
			err = errCorrupt
		}
		return nil, err
	}
	return b, nil
}

// Volumes finds the partitions and logical volumes on all disks of a
// machine. Volumes without files, such as swap, are left out.
func Volumes(images []Image) ([]Volume, error) {
	var out []Volume
	var pvs []physicalVolume
	for _, img := range images {
		whole := newVolume(img.R, 0, img.Size)
		parts, err := partitions(whole)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", img.Name, err)
		}
		if len(parts) == 0 {
			parts = []partition{{size: img.Size}}
		}
		for _, p := range parts {
			name := img.Name
			if p.name != "" {
				name += "/" + p.name
			}
			v := newVolume(img.R, p.off, p.size)
			pv, err := readPhysicalVolume(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if pv != nil {
				pv.name = name
				pvs = append(pvs, *pv)
				continue
			}
			vol, err := probe(name, v)
			if err != nil {
				return nil, err
			}
			if vol != nil {
				out = append(out, *vol)
			}
			if len(out) > maxVolumes {
				return nil, errors.New("too many volumes")
			}
		}
	}
	lvs, err := logicalVolumes(pvs)
	if err != nil {
		return nil, err
	}
	return append(out, lvs...), nil
}

// probe recognises the file system on v. It returns nil for a volume that
// holds no files.
func probe(name string, v *volume) (*Volume, error) {
	if v.size < 128<<10 {
		return nil, nil
	}
	head, err := v.bytes(0, 128<<10)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	vol := &Volume{Name: name}
	var ferr error
	switch {
	case bytes.HasPrefix(head, []byte("LUKS\xba\xbe")):
		vol.Problem = "encrypted with LUKS"
	case string(head[3:11]) == "-FVE-FS-":
		vol.Problem = "encrypted with BitLocker"
	case string(head[3:11]) == "NTFS    ":
		vol.fs, ferr = openNTFS(v)
	case string(head[3:11]) == "EXFAT   ":
		vol.Problem = "exFAT is not supported"
	case bytes.HasPrefix(head, []byte("XFSB")):
		vol.fs, ferr = openXFS(v)
	case le.Uint16(head[1024+56:]) == 0xEF53:
		vol.fs, ferr = openExt(v)
	case string(head[65536+64:65536+72]) == "_BHRfS_M":
		vol.Problem = "Btrfs is not supported"
	case string(head[4086:4096]) == "SWAPSPACE2":
		return nil, nil
	case le.Uint32(head[4096:]) == 0xa92b4efc:
		vol.Problem = "software RAID is not supported"
	case head[510] == 0x55 && head[511] == 0xAA &&
		(string(head[82:87]) == "FAT32" || string(head[54:58]) == "FAT1"):
		vol.fs, ferr = openFAT(v)
	case len(bytes.Trim(head, "\x00")) == 0:
		return nil, nil
	default:
		vol.Problem = "unknown content"
	}
	if ferr != nil {
		var u unsupported
		if !errors.As(ferr, &u) && !errors.Is(ferr, errCorrupt) {
			return nil, fmt.Errorf("%s: %w", name, ferr)
		}
		vol.Problem = ferr.Error()
	}
	return vol, nil
}

// unsupported is a feature this package does not know.
type unsupported string

func (u unsupported) Error() string { return string(u) }

type partition struct {
	name      string
	off, size int64
}

// Partition types without files.
var emptyTypes = map[string]bool{
	"\x48\x61\x68\x21\x49\x64\x6f\x6e\x74\x4e\x65\x65\x64\x45\x46\x49": true, // BIOS boot
	"\x16\xe3\xc9\xe3\x5c\x0b\xb8\x4d\x81\x7d\xf9\x2d\xf0\x02\x15\xae": true, // Microsoft reserved
}

func partitions(v *volume) ([]partition, error) {
	if v.size < 4096 {
		return nil, nil
	}
	mbr, err := v.bytes(0, sector)
	if err != nil {
		return nil, err
	}
	var out []partition
	add := func(n int, start, sectors uint64) {
		if limit := uint64(v.size / sector); start == 0 || start >= limit {
			return
		} else if sectors > limit-start {
			sectors = limit - start
		}
		out = append(out, partition{name: fmt.Sprintf("p%d", n), off: int64(start) * sector, size: int64(sectors) * sector})
	}

	gpt, err := v.bytes(sector, sector)
	if err != nil {
		return nil, err
	}
	if string(gpt[:8]) == "EFI PART" {
		lba, n, size := le.Uint64(gpt[72:]), le.Uint32(gpt[80:]), le.Uint32(gpt[84:])
		if lba > uint64(v.size/sector) || n > 1024 || size < 128 || size > 4096 {
			return nil, errCorrupt
		}
		table, err := v.bytes(int64(lba)*sector, int64(n)*int64(size))
		if err != nil {
			return nil, err
		}
		for i := 0; i < int(n); i++ {
			e := table[i*int(size):]
			first, last := le.Uint64(e[32:]), le.Uint64(e[40:])
			if typ := string(e[:16]); typ == strings.Repeat("\x00", 16) || emptyTypes[typ] || last < first {
				continue
			}
			add(i+1, first, last-first+1)
		}
		return out, nil
	}

	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return nil, nil
	}
	// A boot sector of a file system without partition table looks the same.
	if s := string(mbr[3:11]); s == "NTFS    " || s == "EXFAT   " || s == "-FVE-FS-" ||
		string(mbr[82:87]) == "FAT32" || string(mbr[54:58]) == "FAT1" {
		return nil, nil
	}
	extended := func(t byte) bool { return t == 0x05 || t == 0x0f || t == 0x85 }
	for i := 0; i < 4; i++ {
		e := mbr[446+16*i:]
		start, count := uint64(le.Uint32(e[8:])), uint64(le.Uint32(e[12:]))
		switch {
		case e[4] == 0 || count == 0:
		case extended(e[4]):
			next := start
			for n := 5; n < 64; n++ {
				if next == 0 || next >= uint64(v.size/sector) {
					break
				}
				ebr, err := v.bytes(int64(next)*sector, sector)
				if err != nil {
					return nil, err
				}
				if ebr[510] != 0x55 || ebr[511] != 0xAA {
					break
				}
				if c := le.Uint32(ebr[446+12:]); c != 0 {
					add(n, next+uint64(le.Uint32(ebr[446+8:])), uint64(c))
				}
				if !extended(ebr[462+4]) {
					break
				}
				next = start + uint64(le.Uint32(ebr[462+8:]))
			}
		default:
			add(i+1, start, count)
		}
	}
	return out, nil
}

// run is a stretch of a file that is stored in one piece.
type run struct {
	logical, phys, count int64 // in blocks
	zero                 bool  // allocated but never written
}

// runReader reads a file from its runs. What no run covers is a hole and
// reads as zeros.
type runReader struct {
	v    *volume
	bs   int64
	runs []run // sorted by logical
	size int64
	pos  int64
}

// next returns where in the volume the data at the current position is, and up
// to limit bytes of how much follows there. In a hole at is -1.
func (r *runReader) next(limit int64) (at, n int64) {
	for len(r.runs) > 0 && (r.runs[0].logical+r.runs[0].count)*r.bs <= r.pos {
		r.runs = r.runs[1:]
	}
	if len(r.runs) == 0 {
		return -1, min(limit, r.size-r.pos)
	}
	cur := r.runs[0]
	in := r.pos - cur.logical*r.bs
	if in < 0 {
		return -1, min(limit, r.size-r.pos, -in)
	}
	n = min(limit, r.size-r.pos, cur.count*r.bs-in)
	if cur.zero {
		return -1, n
	}
	return cur.phys*r.bs + in, n
}

func (r *runReader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	at, left := r.next(int64(len(p)))
	p = p[:left]
	if at < 0 {
		clear(p)
		r.pos += left
		return len(p), nil
	}
	n, err := r.v.ReadAt(p, at)
	r.pos += int64(n)
	if n > 0 {
		return n, nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = errCorrupt
	}
	return 0, err
}

// locate follows a position in a volume down to the image it is stored in and
// returns how many of the n bytes are there in one piece.
func locate(r io.ReaderAt, off, n int64) (img *remote, at, m int64, ok bool) {
	for off >= 0 && n > 0 {
		switch x := r.(type) {
		case *volume:
			r = x.r
		case *io.SectionReader:
			inner, base, size := x.Outer()
			r, off, n = inner, base+off, min(n, size-off)
		case *segments:
			i := sort.Search(len(x.list), func(i int) bool { return x.list[i].off+x.list[i].size > off })
			if i == len(x.list) {
				return nil, 0, 0, false
			}
			g := x.list[i]
			r, off, n = g.r, g.at+off-g.off, min(n, g.off+g.size-off)
		case *remote:
			n = min(n, x.size-off)
			return x, off, n, n > 0
		default:
			return nil, 0, 0, false
		}
	}
	return nil, 0, 0, false
}

// checkRuns validates runs that came from the disk.
func checkRuns(v *volume, bs int64, runs []run) error {
	end := int64(0)
	for _, r := range runs {
		if r.logical < end || r.count <= 0 || r.count > 1<<44 || r.logical > 1<<50 {
			return errCorrupt
		}
		if !r.zero && (r.phys < 0 || r.phys > v.size/bs-r.count) {
			return errCorrupt
		}
		end = r.logical + r.count
	}
	return nil
}

// validName rejects names that cannot be a single path element.
func validName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\x00")
}

func join(dir, name string) string { return path.Join("/", dir, name) }

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// damaged stands for a file or directory that cannot be read. It has a size
// but no content, so that the snapshot counts as incomplete.
func damaged(path string) File { return File{Path: path, Size: 1, Ref: "damaged"} }

// orDamaged reports damage as an unreadable entry, so that one broken
// directory does not cost the verdict on everything else.
func orDamaged(err error, path string, fn func(File) error) error {
	if err == nil || err != errCorrupt { //nolint:errorlint // errors of fn are wrapped or different
		return err
	}
	return fn(damaged(path))
}
