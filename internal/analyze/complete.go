package analyze

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	edge = 4 << 10 // what is kept of the start and the end of a dump
	// zipTail holds the end record of a zip file with the longest comment.
	zipTail = 22 + 65535
	// maxInflate bounds what is unpacked of one file to see that it ends well.
	maxInflate = 8 << 30
	// zstdWindow bounds the memory a zstd file may ask for. A file that wants
	// more is not judged.
	zstdWindow = 128 << 20
)

// Incomplete says what is wrong with a file that should be whole.
type Incomplete struct {
	// Format names what the file is: "MySQL dump", "gzip archive".
	Format string
	// Problem is one sentence for the reader.
	Problem string
	// Database is true for a dump or a database file, as opposed to an archive
	// of anything.
	Database bool
}

// Checker is an io.Writer that tells whether a database dump, a database
// file or an archive is whole. It goes by the format's own end marks and
// checksums and says nothing where it cannot tell.
type Checker struct {
	name   string
	size   int64
	head   []byte
	tail   []byte
	keep   int
	pw     *io.PipeWriter
	done   chan struct{}
	inner  *Checker
	packed string
	err    error
}

// NewChecker returns a Checker for a file of this name, or nil if the name
// promises no format it knows.
func NewChecker(name string) *Checker {
	lower := strings.ToLower(name)
	c := &Checker{name: lower, keep: edge}
	switch Ext(lower) {
	case "sql", "sqlite", "sqlite3", "db", "db3":
	case "zip":
		c.keep = zipTail
	case "gz", "tgz":
		c.packed = "gzip"
	case "bz2":
		c.packed = "bzip2"
	case "zst":
		c.packed = "zstd"
	default:
		return nil
	}
	return c
}

var packMagic = map[string][]byte{
	"gzip": {0x1f, 0x8b}, "bzip2": []byte("BZh"), "zstd": {0x28, 0xb5, 0x2f, 0xfd},
}

// Write never fails: a file the check cannot follow is still read by others.
func (c *Checker) Write(p []byte) (int, error) {
	if c.size == 0 && c.packed != "" && bytes.HasPrefix(p, packMagic[c.packed]) {
		c.unpack()
	}
	c.size += int64(len(p))
	if c.pw != nil {
		// The error is kept by the reading side.
		_, _ = c.pw.Write(p)
		return len(p), nil
	}
	if want := edge - len(c.head); want > 0 {
		c.head = append(c.head, p[:min(want, len(p))]...)
	}
	c.tail = append(c.tail, p...)
	if len(c.tail) > 2*c.keep {
		c.tail = append(c.tail[:0], c.tail[len(c.tail)-c.keep:]...)
	}
	return len(p), nil
}

// unpack starts reading the packed stream to its end, and checks what is
// inside if its name tells what it is.
func (c *Checker) unpack() {
	pr, pw := io.Pipe()
	c.pw, c.done = pw, make(chan struct{})
	c.inner = NewChecker(c.name[:strings.LastIndexByte(c.name, '.')])
	if c.inner != nil && c.inner.packed != "" {
		c.inner = nil // one layer is enough
	}
	go func() {
		defer close(c.done)
		var r io.Reader
		var err error
		switch c.packed {
		case "gzip":
			r, err = gzip.NewReader(pr)
		case "bzip2":
			r = bzip2.NewReader(pr)
		default:
			var d *zstd.Decoder
			if d, err = zstd.NewReader(pr, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstdWindow)); err == nil {
				defer d.Close()
				r = d
			}
		}
		if err == nil {
			w := io.Discard
			if c.inner != nil {
				w = c.inner
			}
			var n int64
			if n, err = io.Copy(w, io.LimitReader(r, maxInflate+1)); err == nil && n > maxInflate {
				err, c.inner = errTooMuch, nil
			}
		}
		c.err = err
		// Whatever follows is of no use; writes must not wait for a reader.
		pr.CloseWithError(io.ErrClosedPipe)
	}()
}

var errTooMuch = errors.New("more than is unpacked")

// Close ends the check without a result. It is safe to call after Finish.
func (c *Checker) Close() {
	if c.pw != nil {
		c.pw.Close()
		<-c.done
		c.pw = nil
	}
}

// Finish returns what is wrong with the file, or nil if it is whole or the
// check cannot tell.
func (c *Checker) Finish() *Incomplete {
	if c.packed != "" {
		if c.pw == nil {
			return nil
		}
		c.Close()
		format := c.packed + " archive"
		var corrupt flate.CorruptInputError
		var structural bzip2.StructuralError
		switch {
		case c.err == nil:
			if c.inner == nil {
				return nil
			}
			in := c.inner.Finish()
			if in != nil {
				in.Format += ", packed with " + c.packed
			}
			return in
		case errors.Is(c.err, io.ErrUnexpectedEOF):
			return &Incomplete{Format: format, Problem: "The file ends in the middle of the packed data.", Database: c.inner != nil}
		case errors.Is(c.err, gzip.ErrChecksum), errors.Is(c.err, zstd.ErrCRCMismatch),
			errors.As(c.err, &corrupt), errors.As(c.err, &structural):
			return &Incomplete{Format: format, Problem: "The packed data is damaged: it does not unpack to what its checksum promises.", Database: c.inner != nil}
		}
		return nil
	}
	switch {
	case bytes.HasPrefix(c.head, []byte("SQLite format 3\x00")) && len(c.head) >= 100:
		return c.sqlite()
	case Ext(c.name) == "sql":
		return c.dump()
	case Ext(c.name) == "zip" && bytes.HasPrefix(c.head, []byte("PK\x03\x04")):
		return c.zip()
	}
	return nil
}

func (c *Checker) end() []byte {
	return c.tail[max(0, len(c.tail)-c.keep):]
}

// dump goes by the last comment mysqldump and pg_dump write. A dump made
// without comments has neither that nor the first one, and is not judged.
func (c *Checker) dump() *Incomplete {
	for _, d := range []struct{ format, start, end string }{
		{"MySQL dump", "-- MySQL dump", "-- Dump completed"},
		{"MariaDB dump", "-- MariaDB dump", "-- Dump completed"},
		{"PostgreSQL dump", "-- PostgreSQL database dump", "-- PostgreSQL database dump complete"},
		{"PostgreSQL dump", "-- PostgreSQL database cluster dump", "-- PostgreSQL database cluster dump complete"},
	} {
		if bytes.Contains(c.head, []byte(d.start)) {
			if bytes.Contains(c.end(), []byte(d.end)) {
				return nil
			}
			return &Incomplete{Format: d.format, Database: true,
				Problem: "The dump does not end with the line the dump program writes last. It was cut short."}
		}
	}
	return nil
}

// sqlite compares the size with the number of pages the header counts.
func (c *Checker) sqlite() *Incomplete {
	page := int64(binary.BigEndian.Uint16(c.head[16:]))
	if page == 1 {
		page = 65536
	}
	if page < 512 || page&(page-1) != 0 {
		return nil
	}
	pages := int64(binary.BigEndian.Uint32(c.head[28:]))
	// The count is only kept current by versions that also write this mark.
	if pages > 0 && bytes.Equal(c.head[24:28], c.head[92:96]) && c.size < pages*page {
		return &Incomplete{Format: "SQLite database", Database: true,
			Problem: fmt.Sprintf("The file holds %d of the %d pages its header counts.", c.size/page, pages)}
	}
	if c.size%page != 0 {
		return &Incomplete{Format: "SQLite database", Database: true, Problem: "The file ends in the middle of a page."}
	}
	return nil
}

// zip looks for the directory every zip file ends with.
func (c *Checker) zip() *Incomplete {
	end := c.end()
	for at := len(end) - 22; at >= 0; at-- {
		if !bytes.HasPrefix(end[at:], []byte("PK\x05\x06")) || at+22+int(binary.LittleEndian.Uint16(end[at+20:])) > len(end) {
			continue
		}
		size, offset := binary.LittleEndian.Uint32(end[at+12:]), binary.LittleEndian.Uint32(end[at+16:])
		pos := c.size - int64(len(end)-at)
		if size != 0xffffffff && offset != 0xffffffff && int64(size)+int64(offset) > pos {
			return &Incomplete{Format: "zip archive", Problem: "The list of files at the end points beyond the file. A part in the middle is missing."}
		}
		return nil
	}
	return &Incomplete{Format: "zip archive", Problem: "The list of files that ends every zip archive is missing. The file was cut short."}
}
