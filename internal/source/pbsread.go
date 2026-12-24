package source

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"
)

// pbsReader is a session of the protocol that Proxmox' own client uses for
// restores. It hands out single chunks, which the management API cannot, and
// leaves decryption to this side. It needs no more than read access. While
// it is open the server does not prune the snapshot.
type pbsReader struct {
	conn io.Closer
	cc   *http.ClientConn
	host string
	key  *pbsKey
	zstd *zstd.Decoder
}

const (
	pbsReaderProtocol = "proxmox-backup-reader-protocol-v1"
	maxChunk          = 16 << 20
	chunkTimeout      = 2 * time.Minute
)

func (s *pbsSource) openReader(ctx context.Context, q url.Values) (*pbsReader, error) {
	rq := cloneQuery(q)
	rq.Set("store", s.store)
	u := "https://" + s.server + "/api2/json/reader?" + rq.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", s.auth)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", pbsReaderProtocol)
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("backup server %s: %w", s.server, err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		return nil, fmt.Errorf("backup server refused to open the backup (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return nil, errors.New("the connection to the backup server cannot be upgraded")
	}
	// From here on the connection, which is encrypted already, speaks HTTP/2.
	tr := &http.Transport{Protocols: new(http.Protocols), DialContext: func(context.Context, string, string) (net.Conn, error) {
		return streamConn{rw}, nil
	}}
	tr.Protocols.SetUnencryptedHTTP2(true)
	cc, err := tr.NewClientConn(ctx, "http", s.server)
	if err != nil {
		rw.Close()
		return nil, err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxChunk))
	if err != nil {
		rw.Close()
		return nil, err
	}
	return &pbsReader{conn: rw, cc: cc, host: s.server, key: s.key, zstd: dec}, nil
}

func (r *pbsReader) Close() {
	r.zstd.Close()
	r.conn.Close()
}

func (r *pbsReader) get(ctx context.Context, path string, q url.Values, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, chunkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.host+"/"+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.cc.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("read from the backup server: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read from the backup server: %w", err)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("backup server answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 2048)])))
	case int64(len(b)) > limit:
		return nil, errors.New("the backup server sent more than expected")
	}
	return b, nil
}

var (
	blobPlain      = [8]byte{66, 171, 56, 7, 190, 131, 112, 161}
	blobZstd       = [8]byte{49, 185, 88, 66, 111, 182, 163, 127}
	blobSealed     = [8]byte{123, 103, 133, 190, 34, 45, 76, 240}
	blobSealedZstd = [8]byte{230, 89, 27, 191, 11, 191, 216, 11}

	didxMagic = []byte{28, 145, 78, 165, 25, 186, 179, 205}
)

// errOtherKey says that a chunk does not open with the configured key.
var errOtherKey = &UnsupportedError{Reason: "the backup is encrypted with a different key than the one configured"}

// chunk fetches, opens and verifies one chunk.
func (r *pbsReader) chunk(ctx context.Context, digest []byte, size int64) ([]byte, error) {
	raw, err := r.get(ctx, "chunk", url.Values{"digest": {hex.EncodeToString(digest)}}, maxChunk+4096)
	if err != nil {
		return nil, err
	}
	data, sealed, err := decodeBlob(raw, r.key, r.zstd)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(data)
	if sealed {
		h.Write(r.key.id)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), digest) != 1 || int64(len(data)) != size {
		return nil, fmt.Errorf("chunk %x… is damaged on the backup server", digest[:6])
	}
	return data, nil
}

func decodeBlob(raw []byte, key *pbsKey, dec *zstd.Decoder) (data []byte, sealed bool, err error) {
	damaged := errors.New("the backup server sent a damaged chunk")
	if len(raw) < 12 {
		return nil, false, damaged
	}
	magic := [8]byte(raw[:8])
	body := raw[12:]
	text := body // the checksum leaves out nonce and tag
	if magic == blobSealed || magic == blobSealedZstd {
		if len(body) < 32 {
			return nil, true, damaged
		}
		text = body[32:]
	}
	if crc32.ChecksumIEEE(text) != binary.LittleEndian.Uint32(raw[8:]) {
		return nil, false, damaged
	}
	switch magic {
	case blobPlain, blobZstd:
	case blobSealed, blobSealedZstd:
		if key == nil {
			return nil, true, errNoKey
		}
		iv, tag := body[:16], body[16:32]
		if body, err = key.aead.Open(nil, iv, append(text[:len(text):len(text)], tag...), nil); err != nil {
			return nil, true, errOtherKey
		}
		sealed = true
	default:
		return nil, false, errors.New("the backup server sent a chunk of an unknown format")
	}
	if magic == blobZstd || magic == blobSealedZstd {
		if body, err = dec.DecodeAll(body, nil); err != nil || len(body) > maxChunk {
			return nil, sealed, damaged
		}
	}
	return body, sealed, nil
}

// chunked reads an archive through its index.
type chunked struct {
	ctx     context.Context
	r       *pbsReader
	size    int64
	fixed   int64   // chunk size, or 0
	ends    []int64 // otherwise the end of each chunk
	digests []byte

	mu    sync.Mutex
	cache map[int]*cachedChunk
	clock int64
}

type cachedChunk struct {
	data []byte
	used int64
}

// maxCached chunks of usually 4 MiB are kept per archive.
const maxCached = 16

func (r *pbsReader) archive(ctx context.Context, name string) (*chunked, error) {
	raw, err := r.get(ctx, "download", url.Values{"file-name": {name}}, 1<<30)
	if err != nil {
		return nil, err
	}
	c := &chunked{ctx: ctx, r: r, cache: map[int]*cachedChunk{}}
	if strings.HasSuffix(name, ".fidx") {
		ix, err := parseFidx(raw, name)
		if err != nil {
			return nil, err
		}
		c.size, c.fixed, c.digests = ix.size, ix.chunkSize, ix.digests
		if c.fixed > maxChunk {
			return nil, fmt.Errorf("index %s is inconsistent", name)
		}
		return c, nil
	}
	if len(raw) < fidxHeader || !bytes.Equal(raw[:8], didxMagic) || (len(raw)-fidxHeader)%40 != 0 {
		return nil, fmt.Errorf("%s is not a dynamic chunk index", name)
	}
	for p := raw[fidxHeader:]; len(p) > 0; p = p[40:] {
		end := int64(binary.LittleEndian.Uint64(p))
		if end <= c.size || end-c.size > maxChunk {
			return nil, fmt.Errorf("index %s is inconsistent", name)
		}
		c.ends, c.size = append(c.ends, end), end
		c.digests = append(c.digests, p[8:40]...)
	}
	return c, nil
}

func (c *chunked) digest(i int) []byte { return c.digests[i*32 : i*32+32] }

// bounds returns the range of chunk i.
func (c *chunked) bounds(i int) (start, end int64) {
	if c.fixed > 0 {
		return int64(i) * c.fixed, min(int64(i+1)*c.fixed, c.size)
	}
	if i > 0 {
		start = c.ends[i-1]
	}
	return start, c.ends[i]
}

func (c *chunked) chunk(i int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clock++
	if hit := c.cache[i]; hit != nil {
		hit.used = c.clock
		return hit.data, nil
	}
	start, end := c.bounds(i)
	data, err := c.r.chunk(c.ctx, c.digest(i), end-start)
	if err != nil {
		return nil, err
	}
	if len(c.cache) >= maxCached {
		oldest := -1
		for k, v := range c.cache {
			if oldest < 0 || v.used < c.cache[oldest].used {
				oldest = k
			}
		}
		delete(c.cache, oldest)
	}
	c.cache[i] = &cachedChunk{data: data, used: c.clock}
	return data, nil
}

func (c *chunked) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		if off < 0 || off >= c.size {
			return done, io.EOF
		}
		i := 0
		if c.fixed > 0 {
			i = int(off / c.fixed)
		} else {
			i = sort.Search(len(c.ends), func(i int) bool { return c.ends[i] > off })
		}
		data, err := c.chunk(i)
		if err != nil {
			return done, err
		}
		start, _ := c.bounds(i)
		n := copy(p[done:], data[off-start:])
		done, off = done+n, off+int64(n)
	}
	return done, nil
}

// pbsKey is a client-side encryption key.
type pbsKey struct {
	aead cipher.AEAD
	id   []byte // goes into the digests, so that they reveal nothing
}

// parseKey reads the key file that proxmox-backup-client writes.
func parseKey(file, password string) (*pbsKey, error) {
	var k struct {
		KDF *struct {
			Scrypt *struct {
				N, R, P int
				Salt    string
			}
			PBKDF2 *struct {
				Iter int
				Salt string
			}
		}
		Data string
	}
	if err := json.Unmarshal([]byte(file), &k); err != nil {
		return nil, errors.New("the encryption key is not a key file of proxmox-backup-client")
	}
	key, err := base64.StdEncoding.DecodeString(k.Data)
	if err != nil {
		return nil, errors.New("the encryption key file is damaged")
	}
	if k.KDF != nil {
		if password == "" {
			return nil, errors.New("the encryption key is protected by a password; enter it as well")
		}
		var wrap []byte
		switch {
		case k.KDF.Scrypt != nil:
			p := k.KDF.Scrypt
			salt, serr := base64.StdEncoding.DecodeString(p.Salt)
			if serr != nil || p.N > 1<<20 || p.R > 32 || p.P > 16 {
				return nil, errors.New("the encryption key file is damaged")
			}
			wrap, err = scrypt.Key([]byte(password), salt, p.N, p.R, p.P, 32)
		case k.KDF.PBKDF2 != nil:
			p := k.KDF.PBKDF2
			salt, serr := base64.StdEncoding.DecodeString(p.Salt)
			if serr != nil || p.Iter < 1 || p.Iter > 10_000_000 {
				return nil, errors.New("the encryption key file is damaged")
			}
			wrap, err = pbkdf2.Key(sha256.New, password, salt, p.Iter, 32)
		default:
			return nil, errors.New("the encryption key file uses an unknown password scheme")
		}
		if err != nil || len(key) < 32 {
			return nil, errors.New("the encryption key file is damaged")
		}
		gcm, gerr := newGCM(wrap)
		if gerr != nil {
			return nil, gerr
		}
		if key, err = gcm.Open(nil, key[:16], append(key[32:len(key):len(key)], key[16:32]...), nil); err != nil {
			return nil, errors.New("the password does not open the encryption key")
		}
	}
	if len(key) != 32 {
		return nil, errors.New("the encryption key file is damaged")
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	id, err := pbkdf2.Key(sha256.New, string(key), []byte("_id_key"), 10, 32)
	if err != nil {
		return nil, err
	}
	return &pbsKey{aead: aead, id: id}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, 16)
}

// streamConn makes an upgraded connection usable as a net.Conn. Deadlines
// come from the contexts of the requests instead.
type streamConn struct{ io.ReadWriteCloser }

func (streamConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (streamConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (streamConn) SetDeadline(time.Time) error      { return nil }
func (streamConn) SetReadDeadline(time.Time) error  { return nil }
func (streamConn) SetWriteDeadline(time.Time) error { return nil }
