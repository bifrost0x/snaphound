package disk

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// pxar reads the archives of Proxmox Backup Server. The server reads them
// itself, except when the client encrypted them.
type pxar struct {
	meta    *volume
	payload *volume // the same as meta for archives in one piece
}

const (
	pxarEntry      = 0xd5956474e588acef
	pxarFilename   = 0x16701121063917b3
	pxarPayload    = 0x28147a1b0b7c1a25
	pxarPayloadRef = 0x419d3d6bc4ba977e
	pxarGoodbye    = 0x2fec4fa642d5731d
)

func (a *pxar) walk(fn func(File) error) error {
	type level struct{ path string }
	var stack []level
	var name string
	var mode uint64
	var mtime int64
	started := false
	emit := func(ref string, size, pos int64) error {
		if mode&0o170000 != 0o100000 || len(stack) == 0 || !validName(name) {
			return nil
		}
		return fn(File{Path: join(stack[len(stack)-1].path, name), Size: size, MTime: mtime, Ref: ref, Pos: pos})
	}
	for off := int64(0); off < a.meta.size; {
		h, err := a.meta.bytes(off, 16)
		if err != nil {
			return err
		}
		typ, size := le.Uint64(h), int64(le.Uint64(h[8:]))
		if size < 16 || size > a.meta.size-off {
			return errCorrupt
		}
		switch typ {
		case pxarFilename:
			if size > 16+4097 {
				return errCorrupt
			}
			b, err := a.meta.bytes(off+16, size-16)
			if err != nil {
				return err
			}
			name = strings.TrimSuffix(string(b), "\x00")
		case pxarEntry:
			if size < 16+40 {
				return errCorrupt
			}
			b, err := a.meta.bytes(off+16, 40)
			if err != nil {
				return err
			}
			mode = le.Uint64(b)
			mtime = int64(le.Uint64(b[24:]))*int64(time.Second) + int64(le.Uint32(b[32:]))
			if mode&0o170000 == 0o040000 {
				p := "/"
				if started {
					if len(stack) == 0 || !validName(name) || len(stack) > 4*maxDepth {
						return errCorrupt
					}
					p = join(stack[len(stack)-1].path, name)
				}
				started = true
				stack = append(stack, level{p})
			}
		case pxarPayload:
			if err := emit(fmt.Sprintf("%d.%d", off+16, size-16), size-16, off); err != nil {
				return err
			}
		case pxarPayloadRef:
			b, err := a.meta.bytes(off+16, 16)
			if err != nil {
				return err
			}
			at, n := int64(le.Uint64(b)), int64(le.Uint64(b[8:]))
			if at < 0 || n < 0 || at > a.payload.size-16 || n > a.payload.size-16-at {
				return errCorrupt
			}
			if err := emit(fmt.Sprintf("%d.%d", at+16, n), n, at); err != nil {
				return err
			}
		case pxarGoodbye:
			if len(stack) == 0 {
				return errCorrupt
			}
			if stack = stack[:len(stack)-1]; len(stack) == 0 {
				return nil
			}
		}
		off += size
	}
	if len(stack) > 0 || !started {
		return errCorrupt
	}
	return nil
}

func (a *pxar) open(ref string) (io.Reader, error) {
	x, y, _ := strings.Cut(ref, ".")
	at, err := strconv.ParseInt(x, 10, 64)
	n, err2 := strconv.ParseInt(y, 10, 64)
	if err != nil || err2 != nil || at < 0 || n < 0 || at > a.payload.size-n {
		return nil, errCorrupt
	}
	return &runReader{v: a.payload, bs: 1, runs: []run{{phys: at, count: n}}, size: n}, nil
}
