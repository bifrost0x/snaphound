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
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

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

	target := want[len(want)/2]
	snap.Dirs = map[string]bool{}
	for d := path.Dir(target.Path); !snap.Dirs[d]; d = path.Dir(d) {
		snap.Dirs[d] = true
	}
	few, found := 0, false
	if err := s.Manifest(ctx, snap, func(e Entry) error {
		few++
		found = found || e == target
		return nil
	}); err != nil || !found || few >= len(want)/2 {
		t.Errorf("%s: found %v among %d of %d files, %v", target.Path, found, few, len(want), err)
	}
	snap.Dirs = nil

	var ue *UnsupportedError
	for name, key := range map[string]string{"no key": "", "another key": strings.Replace(file, "AQEB", "AgIC", 1)} {
		if err := openWith(key).Manifest(ctx, snap, func(Entry) error { return nil }); !errors.As(err, &ue) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// chunkServer is an open session with one archive of n chunks of random
// content, in an index with fixed or with varying chunk sizes.
type chunkServer struct {
	content []byte
	chunks  map[string][]byte
	digests []string

	mu     sync.Mutex
	asked  map[string]int
	active int
	most   int
	hold   chan struct{} // requests wait until it is closed
}

func newChunkServer(t *testing.T, readers, n int, fixed bool) (*chunkServer, *chunked) {
	t.Helper()
	const size = 64 << 10
	rnd := rand.New(rand.NewPCG(1, 2))
	s := &chunkServer{chunks: map[string][]byte{}, asked: map[string]int{}}
	index := make([]byte, fidxHeader)
	name := "a.pxar.didx"
	copy(index, didxMagic)
	if fixed {
		name = "a.img.fidx"
		copy(index, fidxMagic)
		binary.LittleEndian.PutUint64(index[64:], uint64(n*size-100))
		binary.LittleEndian.PutUint64(index[72:], size)
	}
	for i := range n {
		part := make([]byte, size)
		if fixed && i == n-1 {
			part = part[:size-100]
		} else if !fixed {
			part = part[:1+rnd.IntN(size)]
		}
		for k := range part {
			part[k] = byte(rnd.Uint32())
		}
		s.content = append(s.content, part...)
		if !fixed {
			index = binary.LittleEndian.AppendUint64(index, uint64(len(s.content)))
		}
		sum := sha256.Sum256(part)
		index = append(index, sum[:]...)
		s.digests = append(s.digests, hex.EncodeToString(sum[:]))
		s.chunks[s.digests[i]] = blob(part, nil, true)
	}
	client, server := net.Pipe()
	h2 := &http.Server{Protocols: new(http.Protocols), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chunk" {
			w.Write(index)
			return
		}
		d := r.URL.Query().Get("digest")
		s.mu.Lock()
		s.asked[d]++
		s.active++
		s.most = max(s.most, s.active)
		hold, body := s.hold, s.chunks[d]
		s.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
			}
		}
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
		w.Write(body)
	})}
	h2.Protocols.SetUnencryptedHTTP2(true)
	go h2.Serve(&oneConn{conn: server})
	src := &pbsSource{server: "test:8007", readers: readers}
	r, err := src.session(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	a, err := r.archive(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}

func (s *chunkServer) requests() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.asked {
		n += k
	}
	return n
}

func TestReadingAheadReturnsTheSameBytes(t *testing.T) {
	for _, fixed := range []bool{true, false} {
		for _, readers := range []int{1, 4, maxReaders} {
			s, a := newChunkServer(t, readers, 60, fixed)
			got, err := io.ReadAll(io.NewSectionReader(a, 0, a.size))
			if err != nil || !bytes.Equal(got, s.content) {
				t.Fatalf("fixed %v, %d readers: %d of %d bytes, %v", fixed, readers, len(got), len(s.content), err)
			}
			if s.most > readers {
				t.Errorf("fixed %v: %d requests at the same time, allowed are %d", fixed, s.most, readers)
			}
			if n := s.requests(); n != 60 {
				t.Errorf("fixed %v, %d readers: %d requests for 60 chunks", fixed, readers, n)
			}
			var wg sync.WaitGroup
			for g := range 4 {
				wg.Go(func() {
					rnd := rand.New(rand.NewPCG(uint64(g), 0))
					for range 50 {
						off := rnd.IntN(len(s.content) - 1)
						b := make([]byte, 1+rnd.IntN(min(200_000, len(s.content)-off)))
						n, err := a.ReadAt(b, int64(off))
						if err != nil && n < len(b) || !bytes.Equal(b[:n], s.content[off:off+n]) {
							t.Errorf("%d bytes at %d: %d, %v", len(b), off, n, err)
						}
					}
				})
			}
			wg.Wait()
		}
	}
}

func TestReadingAheadOverlapsRequests(t *testing.T) {
	s, a := newChunkServer(t, 4, 40, true)
	buf := make([]byte, 1)
	for i := range 6 {
		if _, err := a.ReadAt(buf, int64(i)*a.fixed); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(10 * time.Second); s.requests() < 10 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if n := s.requests(); n != 10 {
		t.Errorf("%d chunks requested after reading 6, want 4 more", n)
	}
}

// Changed files are scattered. Fetching what follows each of them would load
// the server for nothing.
func TestScatteredReadsFetchNothingElse(t *testing.T) {
	s, a := newChunkServer(t, maxReaders, 60, true)
	buf := make([]byte, 100)
	for i := 0; i < 60; i += 3 {
		if _, err := a.ReadAt(buf, int64(i)*a.fixed); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.requests(); n != 20 {
		t.Errorf("%d requests for 20 scattered chunks", n)
	}
}

func TestDamageCountsOnlyWhereItIsRead(t *testing.T) {
	s, a := newChunkServer(t, 4, 20, true)
	s.mu.Lock()
	s.chunks[s.digests[4]] = []byte("not a chunk")
	s.mu.Unlock()
	if _, err := a.ReadAt(make([]byte, 4*a.fixed), 0); err != nil {
		t.Errorf("chunks before the damaged one: %v", err)
	}
	if _, err := a.ReadAt(make([]byte, 10), 5*a.fixed); err != nil {
		t.Errorf("chunk after the damaged one: %v", err)
	}
	if _, err := a.ReadAt(make([]byte, 10), 4*a.fixed); err == nil {
		t.Error("the damaged chunk was read without an error")
	}
}

func TestClosingWhileChunksAreFetched(t *testing.T) {
	s, a := newChunkServer(t, 4, 20, true)
	s.mu.Lock()
	s.hold = make(chan struct{})
	s.mu.Unlock()
	failed := make(chan error, 1)
	go func() {
		_, err := a.ReadAt(make([]byte, 10), 0)
		failed <- err
	}()
	a.expect(1)
	a.expect(2)
	for end := time.Now().Add(10 * time.Second); s.requests() < 3 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() { a.r.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("closing waits for the server")
	}
	if err := <-failed; err == nil {
		t.Error("the read did not fail")
	}
}

func TestPBSMachinesCarryTheNamesFromTheNotes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		files := `"files":[{"filename":"drive-scsi0.img.fidx"}]`
		switch path.Base(r.URL.Path) {
		case "namespace":
			io.WriteString(w, `{"data":[{"ns":""}]}`)
		case "snapshots":
			io.WriteString(w, `{"data":[
				{"backup-type":"vm","backup-id":"121","backup-time":200,"comment":"webserver\nsecond line",`+files+`},
				{"backup-type":"vm","backup-id":"121","backup-time":100,"comment":"old name",`+files+`},
				{"backup-type":"vm","backup-id":"122","backup-time":100,"comment":"from the backup",`+files+`},
				{"backup-type":"vm","backup-id":"123","backup-time":100,`+files+`},
				{"backup-type":"vm","backup-id":"124","backup-time":100,"comment":"a · b\u0007",`+files+`},
				{"backup-type":"host","backup-id":"nas","backup-time":100,"comment":"nas","files":[{"filename":"root.pxar.didx"}]}]}`)
		case "groups":
			io.WriteString(w, `{"data":[{"backup-type":"vm","backup-id":"122","comment":"from the group"},
				{"backup-type":"vm","backup-id":"121"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	src, err := openPBS(Env{}, map[string]string{
		"server": strings.TrimPrefix(srv.URL, "https://"), "datastore": "tank", "token_id": "a@pbs!b",
		"fingerprint": hex.EncodeToString(sum[:]), "vm_files": vmFiles,
	}, map[string]string{"token_secret": "s"})
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := src.Snapshots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range snaps {
		got[s.Workload] = s.WorkloadName
	}
	want := map[string]string{
		"\x1fvm/121":               "vm/121 · webserver",
		"\x1fvm/121" + filesSuffix: "vm/121 · webserver",
		"\x1fvm/122":               "vm/122 · from the group",
		"\x1fvm/123":               "vm/123",
		"\x1fvm/124":               "vm/124 · a   b",
		"\x1fhost/nas":             "host/nas",
	}
	for key, name := range want {
		if got[key] != name {
			t.Errorf("%q is called %q, want %q", key, got[key], name)
		}
	}
}
