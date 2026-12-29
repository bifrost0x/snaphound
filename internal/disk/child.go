package disk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/bifrost0x/snaphound/internal/execx"
)

// The child asks its parent for pieces of the images and sends back what it
// found. Every message is a type byte, a length and that many bytes.
//
//	parent → child  request                      what to do
//	child  → parent read    disk, offset, length
//	parent → child  data                         or fail
//	child  → parent volume  name, problem
//	child  → parent file    one File
//	child  → parent begin   index into Want, then content or stored…, then end or skip
//	child  → parent stored  disk, offset, length: the content is there as it is
//	child  → parent done | fail  error text
const (
	msgRequest = 'q'
	msgRead    = 'r'
	msgData    = 'd'
	msgFail    = 'x'
	msgVolume  = 'v'
	msgFile    = 'f'
	msgBegin   = 'b'
	msgContent = 'c'
	msgStored  = 'p'
	msgEnd     = 'e'
	msgSkip    = 's'
	msgDone    = 'z'

	maxMessage = 96 << 20
	maxDirs    = 10_000 // more are not worth to be sent

	// ChildArg is the hidden command under which the service starts itself
	// to read a disk.
	ChildArg = "read-disk"
)

type message struct {
	typ  byte
	body []byte
}

func send(w *bufio.Writer, typ byte, body []byte) error {
	var h [5]byte
	h[0] = typ
	le.PutUint32(h[1:], uint32(len(body)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func receive(r *bufio.Reader, limit int) (message, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return message{}, err
	}
	n := int(le.Uint32(h[1:]))
	if n > limit {
		return message{}, errors.New("oversized message")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return message{h[0], b}, err
}

// Wanted is a file whose content is wanted.
type Wanted struct {
	Volume, Ref string
	// Size is how much of it. A file may claim to be longer than it is.
	Size int64
}

type request struct {
	Disks []string
	Sizes []int64
	// Archive reads the disks as a file archive: its only part, or metadata
	// and payload.
	Archive bool
	Want    []Wanted
	Dirs    []string
}

// Reader lists and reads files on the disks of one machine in a child
// process.
type Reader struct {
	// Command starts the child, usually this program with ChildArg.
	Command execx.Cmd
	Images  []Image
	Archive bool
	// Dirs, if set, holds the directories to list with all their parents, each
	// beginning with the volume. Files in others may be left out.
	Dirs []string
}

// Handler receives what the child finds. Paths and names in it come from
// the guest.
type Handler struct {
	Volume  func(name, problem string) error
	File    func(volume string, f File) error
	Content func(index int, r io.Reader) error
}

// List reports the volumes and their files.
func (r *Reader) List(ctx context.Context, h Handler) error { return r.run(ctx, nil, h) }

// Read hands the content of the wanted files to h.Content, in any order.
// Files that cannot be read are left out or end early.
func (r *Reader) Read(ctx context.Context, want []Wanted, h Handler) error {
	if len(want) == 0 {
		return nil
	}
	return r.run(ctx, want, h)
}

func (r *Reader) run(ctx context.Context, want []Wanted, h Handler) error {
	req := request{Archive: r.Archive, Want: want}
	if len(want) == 0 && len(r.Dirs) <= maxDirs {
		req.Dirs = r.Dirs
	}
	for _, img := range r.Images {
		req.Disks, req.Sizes = append(req.Disks, img.Name), append(req.Sizes, img.Size)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	in, out := io.Pipe()
	defer in.Close()
	cmd := r.Command
	cmd.Stdin = in
	// The service must not hang on a child that stopped reading.
	stop := context.AfterFunc(ctx, func() { out.CloseWithError(ctx.Err()) })
	defer stop()
	return cmd.Stream(ctx, func(stdout io.Reader) error {
		defer out.Close()
		w, br := bufio.NewWriterSize(out, 64<<10), bufio.NewReaderSize(stdout, 256<<10)
		if err := send(w, msgRequest, raw); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
		p := &parent{r: r, w: w, br: br, h: h, want: want}
		err := p.serve()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("the process reading the disk ended early")
		}
		return err
	})
}

type parent struct {
	r    *Reader
	w    *bufio.Writer
	br   *bufio.Reader
	h    Handler
	want []Wanted
	vol  string
	buf  []byte
}

// next answers reads until another message arrives.
func (p *parent) next() (message, error) {
	for {
		m, err := receive(p.br, maxMessage)
		if err != nil || m.typ != msgRead {
			return m, err
		}
		disk, off, n, err := p.place(m.body)
		if err != nil {
			return m, err
		}
		if n > maxRead {
			return m, errors.New("invalid message")
		}
		if int64(cap(p.buf)) < n {
			p.buf = make([]byte, n)
		}
		if _, err := io.ReadFull(io.NewSectionReader(p.r.Images[disk].R, off, n), p.buf[:n]); err != nil {
			// The backup cannot be read. That is no property of the guest and
			// ends the scan.
			return m, fmt.Errorf("read %s: %w", p.r.Images[disk].Name, err)
		}
		if err := send(p.w, msgData, p.buf[:n]); err != nil {
			return m, err
		}
		if err := p.w.Flush(); err != nil {
			return m, err
		}
	}
}

// place reads a range of an image from a message and checks it.
func (p *parent) place(b []byte) (disk int, off, n int64, err error) {
	if len(b) == 20 {
		disk, off, n = int(le.Uint32(b)), int64(le.Uint64(b[4:])), int64(le.Uint64(b[12:]))
		if disk < len(p.r.Images) && off >= 0 && n > 0 && off <= p.r.Images[disk].Size-n {
			return disk, off, n, nil
		}
	}
	return 0, 0, 0, errors.New("invalid message")
}

func (p *parent) serve() error {
	for {
		m, err := p.next()
		if err != nil {
			return err
		}
		switch m.typ {
		case msgDone:
			return nil
		case msgFail:
			return errors.New(clean(string(m.body)))
		case msgVolume:
			name, problem, _ := strings.Cut(string(m.body), "\x00")
			p.vol = name
			if p.h.Volume != nil {
				err = p.h.Volume(name, clean(problem))
			}
		case msgFile:
			var f File
			if err = json.Unmarshal(m.body, &f); err == nil {
				err = p.h.File(p.vol, f)
			}
		case msgBegin:
			if len(m.body) != 4 || int(le.Uint32(m.body)) >= len(p.want) {
				return errors.New("invalid message")
			}
			i := int(le.Uint32(m.body))
			c := &content{p: p, left: p.want[i].Size}
			if err = p.h.Content(i, c); err == nil {
				err = c.skip()
			}
			if errors.Is(err, errUnread) {
				err = nil
			}
		default:
			return errors.New("invalid message")
		}
		if err != nil {
			return err
		}
	}
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s[:min(len(s), 300)])
}

var errUnread = errors.New("the file cannot be read")

// content is one file on its way from the child. Most of it stays where it is:
// the child only says in which part of an image it is stored, and it is read
// from there directly.
type content struct {
	p    *parent
	left int64 // how much more of the file the child may announce
	rest []byte
	err  error

	disk   int
	off, n int64 // the stored part that is being read
}

// advance takes the next message about the file.
func (c *content) advance() {
	m, err := c.p.next()
	switch {
	case err != nil:
		c.err = err
		return
	case m.typ == msgContent:
		c.rest = m.body
		c.left -= int64(len(m.body))
	case m.typ == msgStored:
		if c.disk, c.off, c.n, c.err = c.p.place(m.body); c.err != nil {
			return
		}
		c.left -= c.n
	case m.typ == msgEnd:
		c.err = io.EOF
	case m.typ == msgSkip:
		c.err = errUnread
	default:
		c.err = errors.New("invalid message")
	}
	if c.left < 0 {
		c.err = errors.New("invalid message")
	}
}

func (c *content) Read(b []byte) (int, error) {
	for len(c.rest) == 0 && c.n == 0 && c.err == nil {
		c.advance()
	}
	switch {
	case c.err != nil:
		return 0, c.err
	case c.n > 0:
		img := c.p.r.Images[c.disk]
		n, err := img.R.ReadAt(b[:min(int64(len(b)), c.n)], c.off)
		c.off, c.n = c.off+int64(n), c.n-int64(n)
		if n == 0 && len(b) > 0 {
			// As in next, this ends the scan.
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrNoProgress
			}
			c.err = fmt.Errorf("read %s: %w", img.Name, err)
			return 0, c.err
		}
		return n, nil
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// skip passes over what nobody read.
func (c *content) skip() error {
	for c.err == nil {
		c.rest, c.n = nil, 0
		c.advance()
	}
	if errors.Is(c.err, io.EOF) {
		return nil
	}
	return c.err
}

// remote reads an image through the parent and keeps recently used pages,
// because metadata is read in small pieces from the same places.
type remote struct {
	c     *child
	disk  int
	size  int64
	pages map[int64]*cachedPage
	clock int64
}

type cachedPage struct {
	data []byte
	used int64
}

const (
	pageSize = 128 << 10
	maxPages = 1024
)

// rangeOf is how a message names a part of an image.
func rangeOf(disk int, off, n int64) []byte {
	b := le.AppendUint32(make([]byte, 0, 20), uint32(disk))
	return le.AppendUint64(le.AppendUint64(b, uint64(off)), uint64(n))
}

func (r *remote) fetch(off, n int64) ([]byte, error) {
	if err := send(r.c.w, msgRead, rangeOf(r.disk, off, n)); err != nil {
		return nil, r.c.lost(err)
	}
	if err := r.c.w.Flush(); err != nil {
		return nil, r.c.lost(err)
	}
	m, err := receive(r.c.r, maxMessage)
	if err != nil || m.typ != msgData || int64(len(m.body)) != n {
		return nil, r.c.lost(err)
	}
	return m.body, nil
}

func (r *remote) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		if off >= r.size {
			return done, io.EOF
		}
		if off%pageSize == 0 && len(p)-done >= pageSize && r.size-off >= pageSize {
			n := min(int64(len(p)-done)/pageSize*pageSize, (r.size-off)/pageSize*pageSize, 8<<20)
			b, err := r.fetch(off, n)
			if err != nil {
				return done, err
			}
			copy(p[done:], b)
			done, off = done+int(n), off+n
			continue
		}
		no := off / pageSize
		pg := r.pages[no]
		if pg == nil {
			b, err := r.fetch(no*pageSize, min(pageSize, r.size-no*pageSize))
			if err != nil {
				return done, err
			}
			if len(r.pages) >= maxPages {
				r.evict()
			}
			pg = &cachedPage{data: b}
			r.pages[no] = pg
		}
		r.clock++
		pg.used = r.clock
		n := copy(p[done:], pg.data[off%pageSize:])
		done, off = done+n, off+int64(n)
	}
	return done, nil
}

// evict drops the older half.
func (r *remote) evict() {
	used := make([]int64, 0, len(r.pages))
	for _, p := range r.pages {
		used = append(used, p.used)
	}
	sort.Slice(used, func(i, j int) bool { return used[i] < used[j] })
	limit := used[len(used)/2]
	for no, p := range r.pages {
		if p.used <= limit {
			delete(r.pages, no)
		}
	}
}

type child struct {
	r    *bufio.Reader
	w    *bufio.Writer
	gone error
}

// lost remembers that the parent is gone, so that parsers which tolerate
// damage do not carry on.
func (c *child) lost(err error) error {
	if err == nil {
		err = errors.New("invalid answer")
	}
	c.gone = err
	return err
}

// RunChild is the body of the child process.
func RunChild(stdin io.Reader, stdout io.Writer) error {
	// The hard limit in confine is the safety net; this one makes the
	// garbage collector work before it is reached.
	debug.SetMemoryLimit(600 << 20)
	if err := confine(); err != nil {
		return fmt.Errorf("restrict process: %w", err)
	}
	c := &child{r: bufio.NewReaderSize(stdin, 256<<10), w: bufio.NewWriterSize(stdout, 256<<10)}
	err := c.run()
	if c.gone != nil {
		return c.gone
	}
	if err != nil {
		if err := send(c.w, msgFail, []byte(err.Error())); err != nil {
			return err
		}
	} else if err := send(c.w, msgDone, nil); err != nil {
		return err
	}
	return c.w.Flush()
}

func (c *child) run() (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("the disk could not be parsed: %v", p)
		}
	}()
	m, err := receive(c.r, maxMessage)
	if err != nil {
		return c.lost(err)
	}
	var req request
	if m.typ != msgRequest || json.Unmarshal(m.body, &req) != nil || len(req.Disks) != len(req.Sizes) {
		return errors.New("invalid request")
	}
	var images []Image
	for i, name := range req.Disks {
		images = append(images, Image{Name: name, Size: req.Sizes[i],
			R: &remote{c: c, disk: i, size: req.Sizes[i], pages: map[int64]*cachedPage{}}})
	}
	vols, err := open(images, req.Archive)
	if err != nil {
		return err
	}
	if len(req.Want) == 0 {
		return c.list(vols, req.Dirs)
	}
	return c.contents(vols, req.Want)
}

func open(images []Image, archive bool) ([]Volume, error) {
	if !archive {
		return Volumes(images)
	}
	if len(images) == 0 || len(images) > 2 {
		return nil, errors.New("invalid request")
	}
	first, last := images[0], images[len(images)-1]
	return []Volume{{Name: first.Name, fs: &pxar{
		meta: newVolume(first.R, 0, first.Size), payload: newVolume(last.R, 0, last.Size)}}}, nil
}

func (c *child) list(vols []Volume, dirs []string) error {
	var wanted map[string]bool
	if len(dirs) > 0 {
		wanted = map[string]bool{}
		for _, d := range dirs {
			wanted[d] = true
		}
	}
	for _, v := range vols {
		if err := send(c.w, msgVolume, []byte(v.Name+"\x00"+v.Problem)); err != nil {
			return c.lost(err)
		}
		only := scope{v.Name, wanted}
		if v.Problem != "" || only.skips("/") {
			continue
		}
		if fs, ok := v.fs.(interface{ limit(scope) }); ok {
			fs.limit(only)
		}
		file := func(f File) error {
			b, err := json.Marshal(f)
			if err == nil {
				err = send(c.w, msgFile, b)
			}
			if err != nil {
				return c.lost(err)
			}
			return nil
		}
		err := v.fs.walk(file)
		if c.gone != nil {
			return c.gone
		}
		if err = orDamaged(err, "/", file); err != nil {
			return fmt.Errorf("%s: %w", v.Name, err)
		}
	}
	return nil
}

func (c *child) contents(vols []Volume, want []Wanted) error {
	byName := map[string]filesystem{}
	for _, v := range vols {
		if v.fs != nil {
			byName[v.Name] = v.fs
		}
	}
	buf := make([]byte, 256<<10)
	for i, w := range want {
		fs := byName[w.Volume]
		if fs == nil {
			continue
		}
		r, err := fs.open(w.Ref)
		if c.gone != nil {
			return c.gone
		}
		if err != nil {
			continue
		}
		var no [4]byte
		le.PutUint32(no[:], uint32(i))
		if err := send(c.w, msgBegin, no[:]); err != nil {
			return c.lost(err)
		}
		end, err := c.content(r, w.Size, buf)
		if err != nil {
			return err
		}
		if err := send(c.w, end, nil); err != nil {
			return c.lost(err)
		}
	}
	return nil
}

// content sends up to size bytes of a file and returns how it ended. An error
// means that the parent is gone.
func (c *child) content(r io.Reader, size int64, buf []byte) (end byte, err error) {
	runs, _ := r.(*runReader)
	for size > 0 {
		if runs != nil && runs.pos < runs.size {
			at, n := runs.next(size)
			if img, off, n, ok := locate(runs.v, at, n); ok {
				if err := send(c.w, msgStored, rangeOf(img.disk, off, n)); err != nil {
					return 0, c.lost(err)
				}
				runs.pos += n
				size -= n
				continue
			}
		}
		n, err := r.Read(buf[:min(int64(len(buf)), size)])
		if c.gone != nil {
			return 0, c.gone
		}
		size -= int64(n)
		if n > 0 {
			if err := send(c.w, msgContent, buf[:n]); err != nil {
				return 0, c.lost(err)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return msgSkip, nil //nolint:nilerr // the file is unreadable, the parent is still there
		}
	}
	return msgEnd, nil
}
