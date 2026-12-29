package disk

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

// ext reads ext2, ext3 and ext4.
type ext struct {
	v              *volume
	bs             int64
	inodeSize      int64
	inodes         uint32
	inodesPerGroup uint32
	tables         []int64 // first block of each group's inode table
	scope
}

const (
	extJournalDev = 0x8
	extMetaBG     = 0x10
	ext64Bit      = 0x80
	extInlineData = 0x8000
	// recover, filetype, extents, 64bit, mmp, flex_bg, ea_inode, csum_seed,
	// largedir, encrypt, casefold
	extKnown = 0x2 | 0x4 | 0x40 | ext64Bit | 0x100 | 0x200 | 0x400 | 0x2000 | 0x4000 | 0x10000 | 0x20000

	extEncrypted = 0x800
	extExtents   = 0x80000
)

func openExt(v *volume) (filesystem, error) {
	sb, err := v.bytes(1024, 1024)
	if err != nil {
		return nil, err
	}
	incompat := le.Uint32(sb[96:])
	if incompat&^extKnown != 0 {
		return nil, unsupported(fmt.Sprintf("ext4 with unsupported features (%#x)", incompat&^extKnown))
	}
	logBS := le.Uint32(sb[24:])
	if logBS > 6 {
		return nil, errCorrupt
	}
	fs := &ext{v: v, bs: 1024 << logBS, inodeSize: 128, inodes: le.Uint32(sb), inodesPerGroup: le.Uint32(sb[40:])}
	if le.Uint32(sb[76:]) > 0 {
		fs.inodeSize = int64(le.Uint16(sb[88:]))
	}
	if fs.inodesPerGroup == 0 || fs.inodes == 0 || fs.inodeSize < 128 || fs.inodeSize > fs.bs {
		return nil, errCorrupt
	}
	desc := int64(32)
	if incompat&ext64Bit != 0 {
		desc = int64(le.Uint16(sb[254:]))
	}
	groups := (int64(fs.inodes) + int64(fs.inodesPerGroup) - 1) / int64(fs.inodesPerGroup)
	if desc < 32 || desc > 1024 {
		return nil, errCorrupt
	}
	gd, err := v.bytes((int64(le.Uint32(sb[20:]))+1)*fs.bs, groups*desc)
	if err != nil {
		return nil, err
	}
	for i := int64(0); i < groups; i++ {
		d := gd[i*desc:]
		t := int64(le.Uint32(d[8:]))
		if desc >= 64 {
			t |= int64(le.Uint32(d[0x28:])) << 32
		}
		fs.tables = append(fs.tables, t)
	}
	return fs, nil
}

type extInode struct {
	mode, links  uint16
	flags        uint32
	size         int64
	mtime, ctime int64
	block        []byte
}

func (fs *ext) inode(n uint32) (*extInode, error) {
	if n == 0 || n > fs.inodes {
		return nil, errCorrupt
	}
	g, i := (n-1)/fs.inodesPerGroup, (n-1)%fs.inodesPerGroup
	if fs.tables[g] < 0 || fs.tables[g] > fs.v.size/fs.bs {
		return nil, errCorrupt
	}
	b, err := fs.v.bytes(fs.tables[g]*fs.bs+int64(i)*fs.inodeSize, fs.inodeSize)
	if err != nil {
		return nil, err
	}
	in := &extInode{
		mode: le.Uint16(b), links: le.Uint16(b[26:]), flags: le.Uint32(b[32:]),
		size: int64(le.Uint32(b[4:])) | int64(le.Uint32(b[108:]))<<32, block: b[40:100],
	}
	stamp := func(off, extra int) int64 {
		sec, nsec := int64(int32(le.Uint32(b[off:]))), int64(0)
		if len(b) >= 160 && int(le.Uint16(b[128:]))+128 >= extra+4 {
			x := le.Uint32(b[extra:])
			sec += int64(x&3) << 32
			nsec = int64(x >> 2)
		}
		return sec*int64(time.Second) + nsec
	}
	in.ctime, in.mtime = stamp(12, 132), stamp(16, 136)
	if in.size < 0 {
		return nil, errCorrupt
	}
	return in, nil
}

func (fs *ext) runs(in *extInode) ([]run, error) {
	var out []run
	var err error
	if in.flags&extExtents != 0 {
		budget := 1 << 16
		out, err = fs.extents(in.block, 5, &budget, nil)
	} else {
		out, err = fs.indirect(in)
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].logical < out[j].logical })
	return out, checkRuns(fs.v, fs.bs, out)
}

func (fs *ext) extents(b []byte, depth int, budget *int, out []run) ([]run, error) {
	if *budget--; *budget < 0 || depth < 0 || len(b) < 12 || le.Uint16(b) != 0xF30A {
		return nil, errCorrupt
	}
	n, level := int(le.Uint16(b[2:])), le.Uint16(b[6:])
	if 12+12*n > len(b) {
		return nil, errCorrupt
	}
	for i := 0; i < n; i++ {
		e := b[12+12*i:]
		if level == 0 {
			r := run{logical: int64(le.Uint32(e)), count: int64(le.Uint16(e[4:])),
				phys: int64(le.Uint16(e[6:]))<<32 | int64(le.Uint32(e[8:]))}
			if r.count > 32768 {
				r.count, r.zero = r.count-32768, true
			}
			out = append(out, r)
			continue
		}
		child, err := fs.v.bytes((int64(le.Uint16(e[8:]))<<32|int64(le.Uint32(e[4:])))*fs.bs, fs.bs)
		if err != nil {
			return nil, err
		}
		if out, err = fs.extents(child, depth-1, budget, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// indirect reads the block map of files without extents.
func (fs *ext) indirect(in *extInode) ([]run, error) {
	blocks := (in.size + fs.bs - 1) / fs.bs
	var out []run
	pos := int64(0)
	add := func(phys int64) {
		if phys != 0 {
			if n := len(out); n > 0 && out[n-1].logical+out[n-1].count == pos && out[n-1].phys+out[n-1].count == phys {
				out[n-1].count++
			} else {
				out = append(out, run{logical: pos, phys: phys, count: 1})
			}
		}
		pos++
	}
	per := fs.bs / 4
	var walk func(block int64, level int) error
	walk = func(block int64, level int) error {
		if pos >= blocks {
			return nil
		}
		if level == 0 {
			add(block)
			return nil
		}
		if block == 0 {
			span := int64(1)
			for i := 0; i < level; i++ {
				span *= per
			}
			pos += span
			return nil
		}
		b, err := fs.v.bytes(block*fs.bs, fs.bs)
		if err != nil {
			return err
		}
		for i := int64(0); i < per && pos < blocks; i++ {
			if err := walk(int64(le.Uint32(b[4*i:])), level-1); err != nil {
				return err
			}
		}
		return nil
	}
	for i := 0; i < 15; i++ {
		if err := walk(int64(le.Uint32(in.block[4*i:])), max(0, i-11)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (fs *ext) reader(in *extInode) (*runReader, error) {
	if in.flags&extEncrypted != 0 {
		return nil, unsupported("the file is encrypted by the file system")
	}
	runs, err := fs.runs(in)
	if err != nil {
		return nil, err
	}
	return &runReader{v: fs.v, bs: fs.bs, runs: runs, size: in.size}, nil
}

func (fs *ext) open(ref string) (io.Reader, error) {
	n, err := strconv.ParseUint(ref, 10, 32)
	if err != nil {
		return nil, err
	}
	in, err := fs.inode(uint32(n))
	if err != nil {
		return nil, err
	}
	return fs.reader(in)
}

func (fs *ext) walk(fn func(File) error) error {
	seen := map[uint32]bool{} // directories and hard-linked files
	var dir func(n uint32, path string, depth int) error
	dir = func(n uint32, path string, depth int) error {
		if seen[n] {
			return nil
		}
		seen[n] = true
		in, err := fs.inode(n)
		if err != nil {
			return err
		}
		if in.size > maxDirBytes || depth > maxDepth {
			return errCorrupt
		}
		r, err := fs.reader(in)
		if err != nil {
			return err
		}
		var subs []struct {
			ino  uint32
			path string
		}
		block := make([]byte, fs.bs)
		for off := int64(0); off < in.size; off += fs.bs {
			if _, err := io.ReadFull(r, block); err != nil {
				return errOr(err)
			}
			for p := 0; p+8 <= len(block); {
				ino, rec, nameLen := le.Uint32(block[p:]), int(le.Uint16(block[p+4:])), int(block[p+6])
				if rec < 8 || p+rec > len(block) {
					if rec == 0 {
						break // block of a hole
					}
					return errCorrupt
				}
				if ino != 0 && 8+nameLen <= rec {
					name := string(block[p+8 : p+8+nameLen])
					if validName(name) {
						full := join(path, name)
						child, err := fs.inode(ino)
						if err != nil {
							if err = orDamaged(err, full, fn); err != nil {
								return err
							}
							p += rec
							continue
						}
						switch child.mode & 0xF000 {
						case 0x4000:
							if fs.skips(full) {
								break
							}
							subs = append(subs, struct {
								ino  uint32
								path string
							}{ino, full})
						case 0x8000:
							if child.links > 1 {
								if seen[ino] {
									break
								}
								seen[ino] = true
							}
							f := File{Path: full, Size: child.size, MTime: child.mtime, Ref: strconv.FormatUint(uint64(ino), 10),
								Token: fmt.Sprintf("%d.%d", ino, child.ctime)}
							if child.flags&extExtents != 0 && le.Uint16(child.block[6:]) == 0 && le.Uint16(child.block[2:]) > 0 {
								f.Pos = (int64(le.Uint16(child.block[18:]))<<32 | int64(le.Uint32(child.block[20:]))) * fs.bs
							} else {
								f.Pos = int64(le.Uint32(child.block)) * fs.bs
							}
							if err := fn(f); err != nil {
								return err
							}
						}
					}
				}
				p += rec
			}
		}
		for _, s := range subs {
			if err := orDamaged(dir(s.ino, s.path, depth+1), s.path, fn); err != nil {
				return err
			}
		}
		return nil
	}
	return dir(2, "/", 0)
}

// errOr turns a short read into damage and keeps every other error.
func errOr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errCorrupt
	}
	return err
}
