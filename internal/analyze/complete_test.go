package analyze

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func check(name string, body []byte) *Incomplete {
	c := NewChecker(name)
	if c == nil {
		return nil
	}
	defer c.Close()
	// In pieces, as a copy delivers it.
	for len(body) > 0 {
		n := min(len(body), 1000)
		_, _ = c.Write(body[:n])
		body = body[n:]
	}
	return c.Finish()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestAFileThatWasCutShortIsNoticed(t *testing.T) {
	rows := strings.Repeat("INSERT INTO t VALUES (1,'some text that fills the table');\n", 2000)
	mysql := []byte("-- MySQL dump 10.13  Distrib 8.0.36\n--\n" + rows + "-- Dump completed on 2026-01-31  3:00:01\n")
	maria := []byte("/*M!999999\\- enable the sandbox mode */\n-- MariaDB dump 10.19\n" + rows + "-- Dump completed\n")
	pg := []byte("--\n-- PostgreSQL database dump\n--\n\\restrict abc\n" + rows + "--\n-- PostgreSQL database dump complete\n--\n\n\\unrestrict abc\n")
	all := []byte("--\n-- PostgreSQL database cluster dump\n--\n" + rows + "--\n-- PostgreSQL database cluster dump complete\n--\n")

	lite := make([]byte, 8*4096)
	copy(lite, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(lite[16:], 4096)
	binary.BigEndian.PutUint32(lite[24:], 7)
	binary.BigEndian.PutUint32(lite[28:], 8)
	binary.BigEndian.PutUint32(lite[92:], 7)

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for _, n := range []string{"a.txt", "b.txt"} {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(rows))
	}
	zw.Close()
	zipped := zbuf.Bytes()

	enc, _ := zstd.NewWriter(nil)
	zst := enc.EncodeAll(mysql, nil)

	damaged := gz(mysql)
	damaged = append([]byte{}, damaged...)
	damaged[len(damaged)-6] ^= 0xff // in the checksum

	half := func(b []byte) []byte { return b[:len(b)/2] }
	for _, c := range []struct {
		name     string
		body     []byte
		format   string // "" for a whole file
		database bool
	}{
		{"a.sql", mysql, "", false},
		{"a.sql", maria, "", false},
		{"a.sql", pg, "", false},
		{"a.sql", all, "", false},
		{"a.sql", half(mysql), "MySQL dump", true},
		{"a.sql", half(maria), "MariaDB dump", true},
		{"a.sql", half(pg), "PostgreSQL dump", true},
		{"a.sql", half(all), "PostgreSQL dump", true},
		{"a.sql", []byte(rows), "", false}, // without comments there is nothing to go by
		{"A.SQL.GZ", gz(mysql), "", false},
		{"a.sql.gz", gz(half(mysql)), "MySQL dump, packed with gzip", true},
		{"a.sql.gz", half(gz(mysql)), "gzip archive", true},
		{"a.sql.gz", damaged, "gzip archive", true},
		{"a.tar.gz", half(gz(mysql)), "gzip archive", false},
		{"a.gz", mysql, "", false}, // not gzip at all
		{"a.sql.zst", zst, "", false},
		{"a.sql.zst", half(zst), "zstd archive", true},
		{"app.db", lite, "", false},
		{"app.db", lite[:5*4096], "SQLite database", true},
		{"app.sqlite", lite[:8*4096-10], "SQLite database", true},
		{"app.db", []byte(rows), "", false}, // any file may be called .db
		{"a.zip", zipped, "", false},
		{"a.zip", half(zipped), "zip archive", false},
		{"a.zip", append(append([]byte{}, zipped[:100]...), zipped[300:]...), "zip archive", false},
		{"a.txt", half(mysql), "", false},
	} {
		got := check(c.name, c.body)
		switch {
		case c.format == "" && got != nil:
			t.Errorf("%s (%d bytes): %+v, want nothing", c.name, len(c.body), got)
		case c.format != "" && (got == nil || got.Format != c.format || got.Database != c.database || got.Problem == ""):
			t.Errorf("%s (%d bytes): %+v, want %s", c.name, len(c.body), got, c.format)
		}
	}
}

// A stream that ends before the reader does must not leave the writer waiting.
func TestACheckThatIsDroppedEndsItsReader(t *testing.T) {
	c := NewChecker("a.gz")
	_, _ = c.Write(gz(bytes.Repeat([]byte("x"), 1<<20))[:500])
	c.Close()
	c.Close()
	c = NewChecker("a.gz")
	_, _ = c.Write(append(gz([]byte("short")), bytes.Repeat([]byte("x"), 1<<20)...))
	c.Close()
}
