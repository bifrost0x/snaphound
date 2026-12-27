package disk

import (
	"fmt"
	"io"
	"sort"
	"strconv"
)

type ntfs struct {
	v          *volume
	cluster    int64
	recordSize int64
	mft        []run
	records    int64
}

const (
	ntfsStandard  = 0x10
	ntfsList      = 0x20
	ntfsName      = 0x30
	ntfsData      = 0x80
	ntfsReparse   = 0xC0
	ntfsRoot      = 5
	ntfsFirstUser = 24
)

func openNTFS(v *volume) (filesystem, error) {
	b, err := v.bytes(0, sector)
	if err != nil {
		return nil, err
	}
	bps, spc := int64(le.Uint16(b[11:])), int64(b[13])
	if spc > 0x80 {
		if spc < 0xf0 {
			return nil, errCorrupt
		}
		spc = 1 << (256 - spc)
	}
	fs := &ntfs{v: v, cluster: bps * spc}
	if bps < 512 || bps > 4096 || fs.cluster < 512 || fs.cluster > 2<<20 || fs.cluster&(fs.cluster-1) != 0 {
		return nil, errCorrupt
	}
	if c := int8(b[64]); c > 0 {
		fs.recordSize = int64(c) * fs.cluster
	} else if c < -9 && c > -17 {
		fs.recordSize = 1 << -c
	}
	if fs.recordSize < 1024 || fs.recordSize > 65536 {
		return nil, errCorrupt
	}
	raw, err := v.bytes(int64(le.Uint64(b[48:]))*fs.cluster, fs.recordSize)
	if err != nil {
		return nil, err
	}
	rec, err := fs.parse(raw)
	if err != nil {
		return nil, err
	}
	// The table describes itself. Its own later pieces may be described in
	// records that only the first pieces make readable.
	var size int64
	for _, a := range rec.attrs {
		if a.typ == ntfsData && a.name == "" && !a.resident {
			fs.mft, size = append(fs.mft, a.runs...), max(size, a.size)
		}
	}
	fs.records = size / fs.recordSize
	if err := checkRuns(v, fs.cluster, fs.mft); err != nil || fs.records == 0 {
		return nil, errCorrupt
	}
	if a := rec.find(ntfsList); a != nil {
		all, err := fs.data(0)
		if err != nil {
			return nil, err
		}
		if checkRuns(v, fs.cluster, all.runs) != nil {
			return nil, errCorrupt
		}
		fs.mft = all.runs
	}
	return fs, nil
}

type ntfsAttr struct {
	typ      uint32
	name     string
	flags    uint16
	resident bool
	value    []byte
	first    int64 // first cluster of this piece
	runs     []run
	unit     uint  // clusters per compression unit, as a power of two
	size     int64 // only valid in the first piece
	init     int64
}

type ntfsRecord struct {
	inUse, dir bool
	base       int64
	seq        uint16
	attrs      []ntfsAttr
}

func (r *ntfsRecord) find(typ uint32) *ntfsAttr {
	for i := range r.attrs {
		if r.attrs[i].typ == typ && r.attrs[i].name == "" {
			return &r.attrs[i]
		}
	}
	return nil
}

func (fs *ntfs) record(n int64) (*ntfsRecord, error) {
	if n < 0 || n >= fs.records {
		return nil, errCorrupt
	}
	r := &runReader{v: fs.v, bs: fs.cluster, runs: fs.mft, size: fs.records * fs.recordSize, pos: n * fs.recordSize}
	b := make([]byte, fs.recordSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, errOr(err)
	}
	return fs.parse(b)
}

// parse decodes a record. b is modified.
func (fs *ntfs) parse(b []byte) (*ntfsRecord, error) {
	if string(b[:4]) != "FILE" {
		return nil, errCorrupt
	}
	// The last two bytes of every sector are kept aside to detect torn writes.
	off, n := int(le.Uint16(b[4:])), int(le.Uint16(b[6:]))
	if n < 1 || off+2*n > len(b) || (n-1)*sector > len(b) {
		return nil, errCorrupt
	}
	for i := 1; i < n; i++ {
		end := b[i*sector-2 : i*sector]
		if end[0] != b[off] || end[1] != b[off+1] {
			return nil, errCorrupt
		}
		copy(end, b[off+2*i:off+2*i+2])
	}
	flags := le.Uint16(b[22:])
	rec := &ntfsRecord{inUse: flags&1 != 0, dir: flags&2 != 0, base: int64(le.Uint64(b[32:]) & (1<<48 - 1)), seq: le.Uint16(b[16:])}
	for p := int(le.Uint16(b[20:])); p+24 <= len(b); {
		a := b[p:]
		typ, size := le.Uint32(a), int(le.Uint32(a[4:]))
		if typ == 0xffffffff {
			break
		}
		if size < 24 || size > len(a) {
			return nil, errCorrupt
		}
		a = a[:size]
		p += size
		at := ntfsAttr{typ: typ, flags: le.Uint16(a[12:]), resident: a[8] == 0}
		if nl, no := int(a[9]), int(le.Uint16(a[10:])); nl > 0 {
			if no+2*nl > size {
				return nil, errCorrupt
			}
			at.name = utf16String(a[no : no+2*nl])
		}
		if at.resident {
			vl, vo := int(le.Uint32(a[16:])), int(le.Uint16(a[20:]))
			if vl < 0 || vo+vl > size || vo+vl < 0 {
				return nil, errCorrupt
			}
			at.value, at.size = a[vo:vo+vl], int64(vl)
			at.init = at.size
		} else {
			if size < 64 {
				return nil, errCorrupt
			}
			at.first, at.unit = int64(le.Uint64(a[16:])), uint(le.Uint16(a[34:]))
			at.size, at.init = int64(le.Uint64(a[48:])), int64(le.Uint64(a[56:]))
			ro := int(le.Uint16(a[32:]))
			if ro > size || at.size < 0 || at.init < 0 {
				return nil, errCorrupt
			}
			var err error
			if at.runs, err = ntfsRuns(a[ro:], at.first); err != nil {
				return nil, err
			}
		}
		rec.attrs = append(rec.attrs, at)
	}
	return rec, nil
}

func ntfsRuns(b []byte, logical int64) ([]run, error) {
	var out []run
	phys := int64(0)
	for len(b) > 0 && b[0] != 0 {
		nl, no := int(b[0]&15), int(b[0]>>4)
		if nl == 0 || nl > 8 || no > 8 || 1+nl+no > len(b) {
			return nil, errCorrupt
		}
		count, delta := int64(0), int64(0)
		for i := nl; i > 0; i-- {
			count = count<<8 | int64(b[i])
		}
		for i := nl + no; i > nl; i-- {
			if i == nl+no {
				delta = int64(int8(b[i]))
			} else {
				delta = delta<<8 | int64(b[i])
			}
		}
		if count <= 0 || count > 1<<44 || logical < 0 || logical > 1<<50 {
			return nil, errCorrupt
		}
		if no > 0 { // otherwise a hole
			phys += delta
			out = append(out, run{logical: logical, phys: phys, count: count})
		}
		logical += count
		b = b[1+nl+no:]
	}
	return out, nil
}

// data collects the unnamed data attribute of a file from all its records.
func (fs *ntfs) data(n int64) (*ntfsAttr, error) {
	rec, err := fs.record(n)
	if err != nil {
		return nil, err
	}
	list := rec.find(ntfsList)
	if list == nil {
		if a := rec.find(ntfsData); a != nil {
			return a, nil
		}
		return nil, errCorrupt
	}
	raw := list.value
	if !list.resident {
		if list.size > 1<<20 || checkRuns(fs.v, fs.cluster, list.runs) != nil {
			return nil, errCorrupt
		}
		raw = make([]byte, list.size)
		if _, err := io.ReadFull(&runReader{v: fs.v, bs: fs.cluster, runs: list.runs, size: list.size}, raw); err != nil {
			return nil, errOr(err)
		}
	}
	var pieces []ntfsAttr
	seen := map[int64]bool{}
	for p := 0; p+26 <= len(raw); {
		size := int(le.Uint16(raw[p+4:]))
		if size < 26 || p+size > len(raw) {
			return nil, errCorrupt
		}
		at := int64(le.Uint64(raw[p+16:]) & (1<<48 - 1))
		if le.Uint32(raw[p:]) == ntfsData && raw[p+6] == 0 && !seen[at] {
			seen[at] = true
			part := rec
			if at != n {
				if part, err = fs.record(at); err != nil {
					return nil, err
				}
				if part.base != n {
					return nil, errCorrupt
				}
			}
			for _, a := range part.attrs {
				if a.typ == ntfsData && a.name == "" {
					pieces = append(pieces, a)
				}
			}
		}
		p += size
	}
	if len(pieces) == 0 {
		return nil, errCorrupt
	}
	sort.Slice(pieces, func(i, j int) bool { return pieces[i].first < pieces[j].first })
	out := pieces[0]
	for _, a := range pieces[1:] {
		out.runs = append(out.runs, a.runs...)
	}
	return &out, nil
}

func (fs *ntfs) open(ref string) (io.Reader, error) {
	n, err := strconv.ParseInt(ref, 10, 64)
	if err != nil {
		return nil, err
	}
	a, err := fs.data(n)
	if err != nil {
		return nil, err
	}
	switch {
	case a.flags&0x4000 != 0:
		return nil, unsupported("the file is encrypted by the file system")
	case a.resident:
		return &byteReader{b: a.value}, nil
	}
	if err := checkRuns(fs.v, fs.cluster, a.runs); err != nil {
		return nil, err
	}
	var r io.Reader
	if a.flags&0xff != 0 {
		if a.unit == 0 || a.unit > 8 || fs.cluster > 4096 {
			return nil, errCorrupt
		}
		r = &ntfsCompressed{fs: fs, runs: a.runs, unit: 1 << a.unit, size: a.size}
	} else {
		r = &runReader{v: fs.v, bs: fs.cluster, runs: a.runs, size: a.size}
	}
	if a.init < a.size { // the rest was never written
		r = io.MultiReader(io.LimitReader(r, a.init), io.LimitReader(zeros{}, a.size-a.init))
	}
	return r, nil
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type byteReader struct{ b []byte }

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// ntfsCompressed reads files compressed by NTFS. They are stored in units
// of usually 16 clusters. A unit with fewer clusters is compressed.
type ntfsCompressed struct {
	fs   *ntfs
	runs []run
	unit int64
	size int64
	pos  int64
	buf  []byte
}

func (r *ntfsCompressed) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	if len(r.buf) == 0 {
		start := r.pos / r.fs.cluster
		for len(r.runs) > 0 && r.runs[0].logical+r.runs[0].count <= start {
			r.runs = r.runs[1:]
		}
		stored := int64(0)
		for _, x := range r.runs {
			if x.logical >= start+r.unit {
				break
			}
			stored += min(x.logical+x.count, start+r.unit) - max(x.logical, start)
		}
		full := r.unit * r.fs.cluster
		raw := make([]byte, stored*r.fs.cluster)
		in := &runReader{v: r.fs.v, bs: r.fs.cluster, runs: r.runs, size: start*r.fs.cluster + int64(len(raw)), pos: start * r.fs.cluster}
		if _, err := io.ReadFull(in, raw); err != nil {
			return 0, errOr(err)
		}
		if stored > 0 && stored < r.unit {
			raw = lznt1(raw, int(full))
		}
		r.buf = append(raw, make([]byte, full-int64(len(raw)))...)
		if rest := r.size - r.pos; int64(len(r.buf)) > rest {
			r.buf = r.buf[:rest]
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	r.pos += int64(n)
	return n, nil
}

func lznt1(in []byte, limit int) []byte {
	out := make([]byte, 0, limit)
	for len(in) >= 2 && len(out) < limit {
		h := le.Uint16(in)
		if h == 0 {
			break
		}
		n := int(h&0xfff) + 1
		in = in[2:]
		if n > len(in) {
			break
		}
		chunk := in[:n]
		in = in[n:]
		if h&0x8000 == 0 {
			out = append(out, chunk...)
			continue
		}
		start := len(out)
		for len(chunk) > 0 {
			tags := chunk[0]
			chunk = chunk[1:]
			for bit := 0; bit < 8 && len(chunk) > 0; bit++ {
				if tags>>bit&1 == 0 {
					out = append(out, chunk[0])
					chunk = chunk[1:]
					continue
				}
				if len(chunk) < 2 || len(out) == start {
					return out
				}
				token := int(le.Uint16(chunk))
				chunk = chunk[2:]
				shift := 12
				for i := len(out) - start - 1; i >= 0x10; i >>= 1 {
					shift--
				}
				back, length := token>>shift+1, token&(1<<shift-1)+3
				if back > len(out)-start || len(out)-start+length > 4096 {
					return out
				}
				for ; length > 0; length-- {
					out = append(out, out[len(out)-back])
				}
			}
		}
		for len(out)-start < 4096 && len(in) >= 2 { // a short chunk is padded
			out = append(out, 0)
		}
	}
	return out[:min(len(out), limit)]
}

type ntfsNode struct {
	name    string
	parent  int64
	size    int64
	mtime   int64
	changed int64
	pos     int64
	dir     bool
	bad     bool
	hasData bool
	reparse bool
}

func fileTime(v uint64) int64 {
	const epoch = 116444736000000000
	return (int64(v) - epoch) * 100
}

func (fs *ntfs) walk(fn func(File) error) error {
	if fs.records > 1<<27 {
		return errCorrupt
	}
	nodes := map[int64]*ntfsNode{}
	node := func(n int64) *ntfsNode {
		if nodes[n] == nil {
			nodes[n] = &ntfsNode{parent: -1}
		}
		return nodes[n]
	}
	// Reading the whole table in order is much faster than following the
	// directories, and it also finds files whose directory entry is hidden.
	table := &runReader{v: fs.v, bs: fs.cluster, runs: fs.mft, size: fs.records * fs.recordSize}
	b := make([]byte, fs.recordSize)
	for n := int64(0); n < fs.records; n++ {
		if _, err := io.ReadFull(table, b); err != nil {
			return errOr(err)
		}
		if n != ntfsRoot && n < ntfsFirstUser {
			continue
		}
		if string(b[:4]) != "FILE" && string(b[:4]) != "BAAD" || le.Uint16(b[22:])&1 == 0 {
			continue
		}
		rec, err := fs.parse(b)
		if err != nil {
			nd := node(n)
			nd.bad, nd.name, nd.parent = true, fmt.Sprintf("record %d", n), ntfsRoot
			continue
		}
		id := n
		if rec.base != 0 {
			id = rec.base
		}
		nd := node(id)
		if id == n {
			nd.dir = rec.dir
		}
		for _, a := range rec.attrs {
			switch {
			case a.typ == ntfsStandard && len(a.value) >= 32:
				nd.mtime, nd.changed = fileTime(le.Uint64(a.value[8:])), fileTime(le.Uint64(a.value[16:]))
			case a.typ == ntfsName && len(a.value) >= 66:
				l := int(a.value[64])
				if len(a.value) < 66+2*l || (nd.name != "" && a.value[65] == 2) { // a DOS name
					continue
				}
				if nd.name == "" || nd.parent < 0 || a.value[65] != 2 && !nd.hasLong() {
					nd.name, nd.parent = utf16String(a.value[66:66+2*l]), int64(le.Uint64(a.value)&(1<<48-1))
				}
			case a.typ == ntfsReparse:
				nd.reparse = true
			case a.typ == ntfsData && a.name == "" && a.first == 0:
				nd.hasData, nd.size = true, a.size
				if len(a.runs) > 0 {
					nd.pos = a.runs[0].phys * fs.cluster
				}
			}
		}
	}

	paths := map[int64]string{ntfsRoot: "/"}
	var pathOf func(n int64, depth int) (string, bool)
	pathOf = func(n int64, depth int) (string, bool) {
		if p, ok := paths[n]; ok {
			return p, true
		}
		nd := nodes[n]
		if nd == nil || !nd.dir || depth > maxDepth || !validName(nd.name) {
			return "", false
		}
		parent, ok := pathOf(nd.parent, depth+1)
		if !ok {
			return "", false
		}
		paths[n] = join(parent, nd.name)
		return paths[n], true
	}
	ids := make([]int64, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		nd := nodes[id]
		// Reparse points are links, or files whose content lives elsewhere
		// (cloud placeholders, system files compressed by Windows).
		if id == ntfsRoot || nd.dir || nd.reparse || !nd.hasData && !nd.bad || !validName(nd.name) {
			continue
		}
		dir, ok := pathOf(nd.parent, 0)
		if !ok {
			dir = "/$orphans"
		}
		f := File{Path: join(dir, nd.name), Size: nd.size, MTime: nd.mtime, Pos: nd.pos,
			Ref: strconv.FormatInt(id, 10), Token: fmt.Sprintf("%d.%d", id, nd.changed)}
		if nd.bad {
			f = damaged(f.Path)
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

// hasLong reports whether the name cannot be a DOS name, which would have to
// give way to the long one.
func (n *ntfsNode) hasLong() bool {
	for i := 0; i < len(n.name); i++ {
		if n.name[i] == '~' {
			return false
		}
	}
	return true
}
