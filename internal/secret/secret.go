// Package secret seals repository credentials at rest.
//
// The database never holds usable credentials: every secret is encrypted with
// XChaCha20-Poly1305 under a master key that lives outside the database,
// either in the environment or in a key file next to it. The associated data
// binds a ciphertext to the record it belongs to, so a sealed value cannot be
// moved to another record.
package secret

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keySize = chacha20poly1305.KeySize
	version = 1
)

// ErrInvalid is returned when a sealed value cannot be opened.
var ErrInvalid = errors.New("secret: ciphertext is invalid or was sealed with a different key")

// Box seals and opens secrets with one master key.
type Box struct {
	key [keySize]byte
}

// Load obtains the master key. A non-empty env value (base64, 32 bytes) wins;
// otherwise the key file is read, and created with a fresh key if absent.
func Load(envValue, keyFile string) (*Box, error) {
	if v := strings.TrimSpace(envValue); v != "" {
		raw, err := decodeKey(v)
		if err != nil {
			return nil, fmt.Errorf("master key from environment: %w", err)
		}
		return fromBytes(raw)
	}

	data, err := os.ReadFile(keyFile)
	switch {
	case err == nil:
		raw, err := decodeKey(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("master key file %s: %w", keyFile, err)
		}
		return fromBytes(raw)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("read master key file: %w", err)
	}

	raw := make([]byte, keySize)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	f, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create master key file: %w", err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n"); err != nil {
		f.Close()
		return nil, fmt.Errorf("write master key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("write master key file: %w", err)
	}
	return fromBytes(raw)
}

func decodeKey(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, errors.New("not valid base64")
	}
	if len(raw) != keySize {
		return nil, fmt.Errorf("must decode to %d bytes, got %d", keySize, len(raw))
	}
	return raw, nil
}

func fromBytes(raw []byte) (*Box, error) {
	if len(raw) != keySize {
		return nil, fmt.Errorf("master key must be %d bytes", keySize)
	}
	b := &Box{}
	copy(b.key[:], raw)
	return b, nil
}

// NewForTest returns a Box with a random key.
func NewForTest() *Box {
	raw := make([]byte, keySize)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	b, _ := fromBytes(raw)
	return b
}

// Seal encrypts plaintext and binds it to context.
func (b *Box) Seal(plaintext []byte, context string) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(b.key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+aead.NonceSize(), 1+aead.NonceSize()+len(plaintext)+aead.Overhead())
	out[0] = version
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	return aead.Seal(out, out[1:1+aead.NonceSize()], plaintext, []byte(context)), nil
}

// Open decrypts a value sealed with the same key and context.
func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(b.key[:])
	if err != nil {
		return nil, err
	}
	if len(sealed) < 1+aead.NonceSize()+aead.Overhead() || sealed[0] != version {
		return nil, ErrInvalid
	}
	nonce := sealed[1 : 1+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, sealed[1+aead.NonceSize():], []byte(context))
	if err != nil {
		return nil, ErrInvalid
	}
	return plain, nil
}
