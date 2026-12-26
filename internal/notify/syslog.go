package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// A datagram above this may not arrive in one piece.
const maxSyslogDatagram = 1400

// syslogLevel maps the severities to those of syslog: critical, error,
// warning, notice and informational.
var syslogLevel = map[string]int{"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}

func syslogTarget(cfg map[string]string) (network, address string, err error) {
	network = strings.ToLower(strings.TrimSpace(cfg["protocol"]))
	if network == "" {
		network = "udp"
	}
	if network != "udp" && network != "tcp" && network != "tls" {
		return "", "", errors.New("Protocol must be udp, tcp or tls")
	}
	port := strings.TrimSpace(cfg["port"])
	if port == "" {
		port = "514"
		if network == "tls" {
			port = "6514"
		}
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", errors.New("Port must be a number from 1 to 65535")
	}
	host := strings.TrimSpace(cfg["host"])
	if strings.ContainsAny(host, " /") {
		return "", "", errors.New("Server must be a host name or an address, without a scheme or a path")
	}
	return network, net.JoinHostPort(host, port), nil
}

// syslogLine returns the event as one message of RFC 5424. The text of the
// message is the event as JSON, the same a webhook receives.
func syslogLine(ev Event, limit int) ([]byte, error) {
	level, ok := syslogLevel[ev.Severity]
	if !ok {
		level = 5
	}
	host, err := os.Hostname()
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n") {
		host = "-"
	}
	at := ev.Time
	if at.IsZero() {
		at = time.Now()
	}
	id := ev.Type
	if id == "" {
		id = "-"
	}
	// Facility 16 is local0.
	head := fmt.Sprintf("<%d>1 %s %s snaphound - %s - ", 16*8+level, at.UTC().Format("2006-01-02T15:04:05.000Z"), host, id)
	body, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(head)+len(body) > limit {
		// The reasons are the long part and the address leads to them.
		ev.Reasons = nil
		if body, err = json.Marshal(ev); err != nil {
			return nil, err
		}
	}
	return append([]byte(head), body...), nil
}

func sendSyslog(ctx context.Context, cfg map[string]string, ev Event) error {
	network, address, err := syslogTarget(cfg)
	if err != nil {
		return err
	}
	limit := 0
	if network == "udp" {
		limit = maxSyslogDatagram
	}
	line, err := syslogLine(ev, limit)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	switch network {
	case "tls":
		// Over TLS a message is preceded by its length (RFC 5425).
		line = append([]byte(strconv.Itoa(len(line))+" "), line...)
		conn, err = (&tls.Dialer{NetDialer: &d, Config: &tls.Config{MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", address)
	case "tcp":
		line = append(line, '\n')
		conn, err = d.DialContext(ctx, "tcp", address)
	default:
		conn, err = d.DialContext(ctx, "udp", address)
	}
	if err != nil {
		return fmt.Errorf("reach the syslog server: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(line); err != nil {
		return fmt.Errorf("send to the syslog server: %w", err)
	}
	return nil
}
