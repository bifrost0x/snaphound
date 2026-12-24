package source

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"

	"github.com/bifrost0x/snaphound/internal/disk"
	"github.com/bifrost0x/snaphound/internal/execx"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == disk.ChildArg {
		if disk.RunChild(os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testKey(b byte) (file string, key *pbsKey) {
	file = fmt.Sprintf(`{"kdf":null,"data":%q}`, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)))
	key, err := parseKey(file, "")
	if err != nil {
		panic(err)
	}
	return file, key
}

func blob(data []byte, key *pbsKey, compress bool) []byte {
	magic := blobPlain
	if compress {
		enc, _ := zstd.NewWriter(nil)
		data, magic = enc.EncodeAll(data, nil), blobZstd
	}
	var head []byte
	if key != nil {
		iv := bytes.Repeat([]byte{7}, 16)
		sealed := key.aead.Seal(nil, iv, data, nil)
		data = sealed[:len(sealed)-16]
		head = append(iv, sealed[len(sealed)-16:]...)
		if magic = blobSealed; compress {
			magic = blobSealedZstd
		}
	}
	out := binary.LittleEndian.AppendUint32(magic[:], crc32.ChecksumIEEE(data))
	return append(append(out, head...), data...)
}

func TestDecodeBlob(t *testing.T) {
	_, key := testKey(1)
	_, other := testKey(2)
	dec, _ := zstd.NewReader(nil)
	data := bytes.Repeat([]byte("chunk "), 1000)
	for _, compress := range []bool{false, true} {
		for _, k := range []*pbsKey{nil, key} {
			raw := blob(data, k, compress)
			got, sealed, err := decodeBlob(raw, key, dec)
			if err != nil || sealed != (k != nil) || !bytes.Equal(got, data) {
				t.Fatalf("compress=%v sealed=%v: %v", compress, sealed, err)
			}
			raw[len(raw)-1] ^= 1
			if _, _, err := decodeBlob(raw, key, dec); err == nil {
				t.Error("damage went unnoticed")
			}
			for n := range min(60, len(raw)) {
				_, _, _ = decodeBlob(raw[:n], key, dec)
			}
		}
	}
	var ue *UnsupportedError
	if _, _, err := decodeBlob(blob(data, key, true), nil, dec); !errors.As(err, &ue) {
		t.Errorf("without a key: %v", err)
	}
	if _, _, err := decodeBlob(blob(data, key, true), other, dec); !errors.As(err, &ue) {
		t.Errorf("with another key: %v", err)
	}
}

func TestParseKey(t *testing.T) {
	_, plain := testKey(1)
	salt := []byte("0123456789abcdef0123456789abcdef")
	wrap, _ := scrypt.Key([]byte("test"), salt, 1024, 8, 1, 32)
	block, _ := aes.NewCipher(wrap)
	gcm, _ := cipher.NewGCMWithNonceSize(block, 16)
	iv := bytes.Repeat([]byte{9}, 16)
	sealed := gcm.Seal(nil, iv, bytes.Repeat([]byte{1}, 32), nil)
	data := append(append(iv, sealed[32:]...), sealed[:32]...)
	file := fmt.Sprintf(`{"kdf":{"Scrypt":{"n":1024,"r":8,"p":1,"salt":%q}},"data":%q}`,
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(data))
	if k, err := parseKey(file, "test"); err != nil || !bytes.Equal(k.id, plain.id) {
		t.Errorf("right password: %v", err)
	}
	for _, c := range [][2]string{{file, ""}, {file, "wrong"}, {"", ""}, {"{}", ""}, {`{"data":"AAAA"}`, ""},
		{strings.Replace(file, "1024", "1099511627776", 1), "test"}, {strings.Replace(file, "1024", "0", 1), "test"}} {
		if _, err := parseKey(c[0], c[1]); err == nil {
			t.Errorf("accepted %.60s with %q", c[0], c[1])
		}
	}
}

// oneConn is a listener that hands out a single connection.
type oneConn struct{ conn net.Conn }

func (l *oneConn) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	c := l.conn
	l.conn = nil
	return c, nil
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

// fakeReader is a backup server with one encrypted virtual machine.
func fakeReader(t *testing.T, disks map[string][]byte, key *pbsKey) *httptest.Server {
	const size = 1 << 20
	files := map[string][]byte{}
	chunks := map[string][]byte{}
	var listed []string
	for name, img := range disks {
		head := make([]byte, fidxHeader)
		copy(head, fidxMagic)
		binary.LittleEndian.PutUint64(head[64:], uint64(len(img)))
		binary.LittleEndian.PutUint64(head[72:], size)
		for off := 0; off < len(img); off += size {
			part := img[off:min(off+size, len(img))]
			sum := sha256.Sum256(append(bytes.Clone(part), key.id...))
			head = append(head, sum[:]...)
			chunks[hex.EncodeToString(sum[:])] = blob(part, key, true)
		}
		files[name] = head
		listed = append(listed, fmt.Sprintf(`{"filename":%q,"crypt-mode":"encrypt","size":%d}`, name, len(img)))
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Query().Get("file-name")]
		if r.URL.Path == "/chunk" {
			body, ok = chunks[r.URL.Query().Get("digest")]
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(body)
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/reader") {
			fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(listed, ","))
			return
		}
		if r.Header.Get("Upgrade") != pbsReaderProtocol || r.URL.Query().Get("backup-id") != "100" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+pbsReaderProtocol+"\r\n\r\n")
		h2 := &http.Server{Handler: inner, Protocols: new(http.Protocols)}
		h2.Protocols.SetUnencryptedHTTP2(true)
		// The wrapper hides that TLS is in use, or the server would insist on
		// having negotiated HTTP/2 there.
		_ = h2.Serve(&oneConn{conn: struct{ net.Conn }{conn}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFilesInsideAnEncryptedMachine(t *testing.T) {
	packed, err := os.ReadFile("../disk/testdata/linux.img.zst")
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := zstd.NewReader(nil)
	img, err := dec.DecodeAll(packed, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../disk/testdata/linux.sums")
	if err != nil {
		t.Fatal(err)
	}
	file, key := testKey(1)
	unknown := bytes.Repeat([]byte{0x5a}, 3<<20)
	srv := fakeReader(t, map[string][]byte{"drive-scsi0.img.fidx": img, "drive-scsi1.img.fidx": unknown,
		"drive-efidisk0.img.fidx": unknown}, key)
	sum := sha256.Sum256(srv.Certificate().Raw)
	exe, _ := os.Executable()
	openWith := func(key string) Source {
		s, err := Open("pbs", Env{Helper: execx.Cmd{Name: exe, Args: []string{disk.ChildArg}}},
			map[string]string{"server": strings.TrimPrefix(srv.URL, "https://"), "datastore": "d", "token_id": "a@pbs!b",
				"fingerprint": hex.EncodeToString(sum[:]), "vm_files": vmFiles},
			map[string]string{"token_secret": "x", "key": key})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ctx := context.Background()
	snap := Snapshot{ID: "vm/100/2026-11-01T00:00:00Z", Workload: "\x1fvm/100" + filesSuffix, Kind: KindFiles}
	s := openWith(file)
	var want []Entry
	unreadable := 0
	err = s.Manifest(ctx, snap, func(e Entry) error {
		if strings.HasPrefix(e.Path, "/scsi1 (") {
			unreadable++
		}
		want = append(want, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if unreadable != 1 {
		t.Errorf("the disk nobody can read is listed %d times", unreadable)
	}
	good := 0
	err = s.Contents(ctx, snap, want, true, func(e Entry, r io.Reader) error {
		h := sha256.New()
		if n, err := io.Copy(h, r); err != nil || n != e.Size {
			t.Errorf("%s: %d of %d bytes, %v", e.Path, n, e.Size, err)
		}
		if bytes.Contains(raw, []byte(hex.EncodeToString(h.Sum(nil)))) {
			good++
		}
		return nil
	})
	if lines := bytes.Count(raw, []byte("\n")); err != nil || good < lines || lines == 0 {
		t.Errorf("%d of %d files, %v", good, lines, err)
	}

	var ue *UnsupportedError
	for name, key := range map[string]string{"no key": "", "another key": strings.Replace(file, "AQEB", "AgIC", 1)} {
		if err := openWith(key).Manifest(ctx, snap, func(Entry) error { return nil }); !errors.As(err, &ue) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
