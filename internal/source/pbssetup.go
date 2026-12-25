package source

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Certificate is what a backup server shows to a client.
type Certificate struct {
	Fingerprint string `json:"fingerprint"`
	// Trusted means that a public authority signed it for this host, so
	// that nothing has to be compared by hand.
	Trusted bool `json:"trusted"`
}

func pbsAddress(server string) (string, error) {
	if !pbsHost.MatchString(server) {
		return "", errors.New("server must be a host name or address, optionally with a port")
	}
	if !strings.Contains(strings.TrimPrefix(server, "["), ":") || strings.HasSuffix(server, "]") {
		server += ":8007"
	}
	return server, nil
}

// PBSCertificate fetches the certificate of a backup server. It sends no
// credentials; whoever sets up the source has to confirm the fingerprint
// before any are.
func PBSCertificate(ctx context.Context, server string) (Certificate, error) {
	addr, err := pbsAddress(strings.TrimSpace(server))
	if err != nil {
		return Certificate{}, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Certificate{}, errors.New("server must be a host name or address, optionally with a port")
	}
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		// Nothing is sent over this connection. It only shows the certificate.
		Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: true}, //nolint:gosec // see above
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Certificate{}, fmt.Errorf("backup server %s: %w", addr, err)
	}
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok || len(tc.ConnectionState().PeerCertificates) == 0 {
		return Certificate{}, errors.New("server presented no certificate")
	}
	certs := tc.ConnectionState().PeerCertificates
	pool := x509.NewCertPool()
	for _, c := range certs[1:] {
		pool.AddCert(c)
	}
	_, verr := certs[0].Verify(x509.VerifyOptions{DNSName: strings.Trim(host, "[]"), Intermediates: pool})
	sum := sha256.Sum256(certs[0].Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return Certificate{Fingerprint: strings.Join(parts, ":"), Trusted: verr == nil}, nil
}

// PBSDatastores lists the datastores that a token may read.
func PBSDatastores(ctx context.Context, config, secret map[string]string) ([]string, error) {
	cfg := map[string]string{"datastore": "any"}
	for _, k := range []string{"server", "token_id", "fingerprint"} {
		cfg[k] = config[k]
	}
	src, err := openPBS(Env{}, cfg, map[string]string{"token_secret": secret["token_secret"]})
	if err != nil {
		return nil, err
	}
	s, ok := src.(*pbsSource)
	if !ok {
		return nil, errors.New("unexpected source type")
	}
	defer s.client.CloseIdleConnections()
	var list []struct {
		Store string `json:"store"`
	}
	if err := s.getURL(ctx, "https://"+s.server+"/api2/json/admin/datastore", url.Values{}, &list); err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range list {
		if pbsID.MatchString(d.Store) {
			out = append(out, d.Store)
		}
	}
	sort.Strings(out)
	return out, nil
}
