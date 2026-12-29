package disk

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

type xfs struct {
	v                       *volume
	bs, inodeSize, dirBlock int64
	agBlocks                int64
	agBlkLog, inoPbLog      uint
	agCount                 int64
	root                    uint64
	v5, ftype               bool
	scope
}

func openXFS(v *volume) (filesystem, error) {
	sb, err := v.bytes(0, sector)
	if err != nil {
		return nil, err
	}
	version := be.Uint16(sb[100:]) & 0xf
	fs := &xfs{v: v, bs: int64(be.Uint32(sb[4:])), inodeSize: int64(be.Uint16(sb[104:])),
		agBlocks: int64(be.Uint32(sb[84:])), agCount: int64(be.Uint32(sb[88:])),
		agBlkLog: uint(sb[124]), inoPbLog: uint(sb[123]), root: be.Uint64(sb[56:]), v5: version == 5}
	if fs.bs < 512 || fs.bs > 65536 || fs.bs&(fs.bs-1) != 0 || sb[192] > 7 || fs.agBlkLog > 32 || fs.inoPbLog > 8 ||
		fs.inodeSize < 256 || fs.inodeSize > 2048 || fs.agBlocks == 0 || fs.agBlocks > 1<<fs.agBlkLog {
		return nil, errCorrupt
	}
	fs.dirBlock = fs.bs << sb[192]
	switch version {
	case 4:
		fs.ftype = be.Uint32(sb[200:])&0x200 != 0
	case 5:
		in := be.Uint32(sb[216:])
		if in&^0xff != 0 {
			return nil, unsupported(fmt.Sprintf("XFS with unsupported features (%#x)", in&^0xff))
		}
		fs.ftype = in&1 != 0
	default:
		return nil, unsupported(fmt.Sprintf("XFS version %d is not supported", version))
	}
	return fs, nil
}

// block converts a file system block number to one counted from the start.
func (fs *xfs) block(n int64) int64 {
	ag, b := n>>fs.agBlkLog, n&(1<<fs.agBlkLog-1)
	if n < 0 || ag >= fs.agCount || b >= fs.agBlocks {
		return -1
	}
	return ag*fs.agBlocks + b
}

type xfsInode struct {
	mode         uint16
	links        uint32
	format       byte
	realtime     bool
	size         int64
	mtime, ctime int64
	extents      uint64
	fork         []byte
}

func (fs *xfs) inode(n uint64) (*xfsInode, error) {
	if n>>62 != 0 {
		return nil, errCorrupt
	}
	b := fs.block(int64(n >> fs.inoPbLog))
	if b < 0 {
		return nil, errCorrupt
	}
	raw, err := fs.v.bytes(b*fs.bs+int64(n&(1<<fs.inoPbLog-1))*fs.inodeSize, fs.inodeSize)
	if err != nil {
		return nil, err
	}
	if string(raw[:2]) != "IN" {
		return nil, errCorrupt
	}
	in := &xfsInode{mode: be.Uint16(raw[2:]), format: raw[5], links: be.Uint32(raw[16:]), size: int64(be.Uint64(raw[56:])),
		extents: uint64(be.Uint32(raw[76:])), realtime: be.Uint16(raw[90:])&1 != 0}
	core, flags2 := 100, uint64(0)
	if raw[4] >= 3 {
		core, flags2 = 176, be.Uint64(raw[120:])
	} else if raw[4] == 1 {
		in.links = uint32(be.Uint16(raw[6:]))
	}
	stamp := func(off int) int64 {
		if flags2&8 != 0 {
			return int64(be.Uint64(raw[off:]) - uint64(1<<31)*uint64(time.Second))
		}
		return int64(int32(be.Uint32(raw[off:])))*int64(time.Second) + int64(be.Uint32(raw[off+4:]))
	}
	in.mtime, in.ctime = stamp(40), stamp(48)
	if flags2&16 != 0 {
		in.extents = be.Uint64(raw[24:])
	}
	end := len(raw)
	if off := int(raw[82]) * 8; off != 0 {
		end = core + off
	}
	if in.size < 0 || end > len(raw) {
		return nil, errCorrupt
	}
	in.fork = raw[core:end]
	return in, nil
}

func (fs *xfs) extent(b []byte) (run, bool) {
	l0, l1 := be.Uint64(b), be.Uint64(b[8:])
	phys := fs.block(int64((l0&0x1ff)<<43 | l1>>21))
	return run{logical: int64(l0 >> 9 & (1<<54 - 1)), phys: phys, count: int64(l1 & (1<<21 - 1)), zero: l0>>63 != 0}, phys >= 0
}

func (fs *xfs) runs(in *xfsInode) ([]run, error) {
	var out []run
	add := func(b []byte, n uint64) error {
		if n > uint64(len(b)/16) {
			return errCorrupt
		}
		for i := 0; i < int(n); i++ {
			r, ok := fs.extent(b[16*i:])
			if !ok {
				return errCorrupt
			}
			out = append(out, r)
		}
		return nil
	}
	switch in.format {
	case 2:
		if err := add(in.fork, in.extents); err != nil {
			return nil, err
		}
	case 3:
		header := 24
		if fs.v5 {
			header = 72
		}
		budget := 1 << 16
		var node func(ptrs []byte, n, level int) error
		node = func(ptrs []byte, n, level int) error {
			if level < 1 || level > 9 || 8*n > len(ptrs) {
				return errCorrupt
			}
			for i := 0; i < n; i++ {
				if budget--; budget < 0 {
					return errCorrupt
				}
				at := fs.block(int64(be.Uint64(ptrs[8*i:])))
				if at < 0 {
					return errCorrupt
				}
				b, err := fs.v.bytes(at*fs.bs, fs.bs)
				if err != nil {
					return err
				}
				if m := string(b[:4]); (m != "BMAP" && m != "BMA3") || int(be.Uint16(b[4:])) != level-1 {
					return errCorrupt
				}
				recs, body := int(be.Uint16(b[6:])), b[header:]
				if level == 1 {
					err = add(body, uint64(recs))
				} else {
					err = node(body[len(body)/16*8:], recs, level-1)
				}
				if err != nil {
					return err
				}
			}
			return nil
		}
		if len(in.fork) < 20 {
			return nil, errCorrupt
		}
		body := in.fork[4:]
		if err := node(body[len(body)/16*8:], int(be.Uint16(in.fork[2:])), int(be.Uint16(in.fork))); err != nil {
			return nil, err
		}
	default:
		return nil, errCorrupt
	}
	sort.Slice(out, func(i, j int) bool { return out[i].logical < out[j].logical })
	return out, checkRuns(fs.v, fs.bs, out)
}

func (fs *xfs) open(ref string) (io.Reader, error) {
	n, err := strconv.ParseUint(ref, 10, 64)
	if err != nil {
		return nil, err
	}
	in, err := fs.inode(n)
	if err != nil {
		return nil, err
	}
	if in.realtime {
		return nil, unsupported("the file is on a realtime device")
	}
	runs, err := fs.runs(in)
	if err != nil {
		return nil, err
	}
	return &runReader{v: fs.v, bs: fs.bs, runs: runs, size: in.size}, nil
}

type xfsEntry struct {
	ino  uint64
	name string
}

func (fs *xfs) entries(in *xfsInode) ([]xfsEntry, error) {
	var out []xfsEntry
	extra := 0
	if fs.ftype {
		extra = 1
	}
	if in.format == 1 { // inside the inode
		b := in.fork
		if len(b) < 6 {
			return nil, errCorrupt
		}
		width, count := 4, int(b[0])
		if b[1] != 0 {
			width = 8
		}
		p := 2 + width
		for i := 0; i < count; i++ {
			if p+3 > len(b) || p+3+int(b[p])+extra+width > len(b) {
				return nil, errCorrupt
			}
			n := int(b[p])
			e := xfsEntry{name: string(b[p+3 : p+3+n])}
			p += 3 + n + extra
			if width == 4 {
				e.ino = uint64(be.Uint32(b[p:]))
			} else {
				e.ino = be.Uint64(b[p:])
			}
			p += width
			out = append(out, e)
		}
		return out, nil
	}
	if in.size > maxDirBytes {
		return nil, errCorrupt
	}
	runs, err := fs.runs(in)
	if err != nil {
		return nil, err
	}
	header := 16
	if fs.v5 {
		header = 64
	}
	r := &runReader{v: fs.v, bs: fs.bs, runs: runs, size: in.size}
	b := make([]byte, fs.dirBlock)
	for off := int64(0); off+fs.dirBlock <= in.size; off += fs.dirBlock {
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, errOr(err)
		}
		end := len(b)
		switch string(b[:4]) {
		case "XD2B", "XDB3":
			n := int64(be.Uint32(b[end-8:]))
			if n*8+8 > int64(end-header) {
				return nil, errCorrupt
			}
			end -= 8 + int(n)*8
		case "XD2D", "XDD3":
		case "\x00\x00\x00\x00":
			continue // hole
		default:
			return nil, errCorrupt
		}
		for p := header; p+16 <= end; {
			if be.Uint16(b[p:]) == 0xffff {
				n := int(be.Uint16(b[p+2:]))
				if n < 8 {
					return nil, errCorrupt
				}
				p += n
				continue
			}
			n := int(b[p+8])
			size := (8 + 1 + n + extra + 2 + 7) &^ 7
			if p+size > end {
				return nil, errCorrupt
			}
			out = append(out, xfsEntry{ino: be.Uint64(b[p:]), name: string(b[p+9 : p+9+n])})
			p += size
		}
	}
	return out, nil
}

func (fs *xfs) walk(fn func(File) error) error {
	seen := map[uint64]bool{}
	var dir func(n uint64, in *xfsInode, path string, depth int) error
	dir = func(n uint64, in *xfsInode, path string, depth int) error {
		if seen[n] {
			return nil
		}
		seen[n] = true
		if depth > maxDepth {
			return errCorrupt
		}
		list, err := fs.entries(in)
		if err != nil {
			return err
		}
		for _, e := range list {
			if !validName(e.name) {
				continue
			}
			full := join(path, e.name)
			child, err := fs.inode(e.ino)
			if err != nil {
				if err = orDamaged(err, full, fn); err != nil {
					return err
				}
				continue
			}
			switch child.mode & 0xF000 {
			case 0x4000:
				if fs.skips(full) {
					continue
				}
				if err := orDamaged(dir(e.ino, child, full, depth+1), full, fn); err != nil {
					return err
				}
			case 0x8000:
				if child.links > 1 {
					if seen[e.ino] {
						continue
					}
					seen[e.ino] = true
				}
				f := File{Path: full, Size: child.size, MTime: child.mtime, Ref: strconv.FormatUint(e.ino, 10),
					Token: fmt.Sprintf("%d.%d", e.ino, child.ctime)}
				if child.format == 2 && child.extents > 0 && len(child.fork) >= 16 {
					if r, ok := fs.extent(child.fork); ok {
						f.Pos = r.phys * fs.bs
					}
				}
				if err := fn(f); err != nil {
					return err
				}
			}
		}
		return nil
	}
	root, err := fs.inode(fs.root)
	if err != nil {
		return err
	}
	return dir(fs.root, root, "/", 0)
}
