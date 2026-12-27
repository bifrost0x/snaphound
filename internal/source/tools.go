package source

import (
	"archive/tar"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func toolsAvailable(tools []string) (bool, string) {
	var missing []string
	for _, t := range tools {
		if !execx.Available(t) {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return true, ""
	}
	return false, "not installed: " + strings.Join(missing, ", ")
}

// normPath turns a path from a tool listing or archive into the canonical
// form used in the index: absolute, slash-separated, cleaned.
func normPath(p string) string {
	return path.Clean("/" + p)
}

// tarPath maps a path in an archive to the one in a JSON listing, where every
// undecodable byte has become U+FFFD.
func tarPath(p string) string { return normPath(string([]rune(p))) }

// isRegular reports whether an entry of an archive is a file with content. A
// file with holes has a type of its own in the format of GNU tar.
func isRegular(hdr *tar.Header) bool {
	return hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeGNUSparse
}

// readTar walks a tar stream and passes the wanted regular files to fn. canon
// turns a name in the archive into the path that keys want.
func readTar(r io.Reader, canon func(string) string, want map[string]Entry, fn ContentFunc) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive stream: %w", err)
		}
		e, ok := want[canon(hdr.Name)]
		if !ok || !isRegular(hdr) {
			continue
		}
		if err := fn(e, tr); err != nil {
			return err
		}
	}
}

// fileFailures decides what a file that cannot be fetched means: the file is
// left out while the repository still answers, but an outage ends the scan so
// that it is repeated.
type fileFailures struct {
	probe func(context.Context) error
	n     int
}

func (f *fileFailures) add(ctx context.Context) error {
	f.n++
	if f.n > 1 {
		return ctx.Err()
	}
	return f.probe(ctx)
}

// done checks once more, for an outage that began after the first failure.
func (f *fileFailures) done(ctx context.Context) error {
	if f.n < 2 {
		return nil
	}
	return f.probe(ctx)
}

// sshFiles materialises an SSH private key and known-hosts list in the
// source's volatile run directory and returns the ssh options that use them. Host
// keys are always verified; without a known-hosts entry the connection fails.
func sshFiles(env Env, key, knownHosts string) ([]string, error) {
	dir := filepath.Join(env.RunDir, "ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare ssh directory: %w", err)
	}
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(strings.TrimSpace(knownHosts)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write known_hosts: %w", err)
	}
	opts := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=20",
		"-o", "ServerAliveInterval=30",
	}
	if strings.TrimSpace(key) != "" {
		kf := filepath.Join(dir, "id")
		if err := os.WriteFile(kf, []byte(strings.TrimSpace(key)+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write ssh key: %w", err)
		}
		opts = append(opts, "-i", kf, "-o", "IdentitiesOnly=yes")
	}
	return opts, nil
}

// caFile materialises an additional certificate authority in the source's
// run directory. Go programs read it through SSL_CERT_FILE on top of the
// system's certificate directory.
func caFile(env Env, pemText string) (string, error) {
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(pemText)) {
		return "", errors.New("CA certificate must be in PEM format")
	}
	if err := os.MkdirAll(env.RunDir, 0o700); err != nil {
		return "", fmt.Errorf("prepare run directory: %w", err)
	}
	p := filepath.Join(env.RunDir, "ca.pem")
	if err := os.WriteFile(p, []byte(strings.TrimSpace(pemText)+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write CA certificate: %w", err)
	}
	return p, nil
}

var caField = Field{Key: "ca_cert", Label: "CA certificate", Type: "textarea", Target: true, More: true,
	Places: []string{"rest", "s3"},
	Help:   "PEM, only for servers whose certificate no public authority has signed."}

var sshFields = []Field{
	{Key: "ssh_key", Label: "SSH private key", Type: "textarea", Secret: true, Places: []string{"sftp", "ssh"},
		Help: "Only for SSH repositories. Use a key that is restricted to read access on the remote side."},
	{Key: "ssh_known_hosts", Label: "SSH known hosts", Type: "textarea", Target: true, Places: []string{"sftp", "ssh"},
		Help: "All host key lines printed by ssh-keyscan, not just one. Required for SSH repositories; unknown hosts are refused."},
}

// literalPattern escapes a path for programs that read it as a pattern. Without
// this "bill [2026].pdf" matches nothing, and the restore reports success.
var literalPattern = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)

// shellQuote quotes s for a POSIX shell. Strings with characters that a
// terminal would act on or hide get the $'…' form of bash and zsh.
func shellQuote(s string) string {
	if !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		var b strings.Builder
		b.WriteString("$'")
		for i := 0; i < len(s); i++ {
			switch c := s[i]; {
			case c == '\'' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < 0x20 || c >= 0x7f:
				fmt.Fprintf(&b, `\%03o`, c)
			default:
				b.WriteByte(c)
			}
		}
		return b.String() + "'"
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("/._-:@=+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
