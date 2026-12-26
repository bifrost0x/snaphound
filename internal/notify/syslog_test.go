package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSyslogSendsTheEventAsOneMessage(t *testing.T) {
	ev := Event{Type: "verdict", Severity: "critical", Title: "Malware found in a backup of web01", Workload: "web01",
		Message: "line one\nline two", Reasons: []string{"a", "b"}, Time: time.Date(2026, 1, 31, 22, 0, 0, 0, time.UTC)}
	check := func(t *testing.T, line string, reasons int) {
		t.Helper()
		head, body, ok := strings.Cut(line, " - {")
		if !ok || !strings.HasPrefix(head, "<130>1 2026-01-31T22:00:00.000Z ") || !strings.HasSuffix(head, " snaphound - verdict") {
			t.Fatalf("header %q", line)
		}
		var got Event
		if err := json.Unmarshal([]byte("{"+body), &got); err != nil || got.Workload != "web01" || len(got.Reasons) != reasons {
			t.Errorf("%v: %+v", err, got)
		}
		if strings.ContainsAny(strings.TrimRight(line, "\n"), "\r\n") {
			t.Errorf("more than one line: %q", line)
		}
	}

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_, port, _ := net.SplitHostPort(udp.LocalAddr().String())
	read := func() string {
		buf := make([]byte, 4096)
		udp.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := udp.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	cfg := map[string]string{"host": "127.0.0.1", "port": port}
	if err := Send(context.Background(), "syslog", cfg, ev); err != nil {
		t.Fatal(err)
	}
	check(t, read(), 2)
	// What does not fit into a datagram goes without the list of reasons.
	long := ev
	long.Reasons = []string{strings.Repeat("x", 2000)}
	if err := Send(context.Background(), "syslog", cfg, long); err != nil {
		t.Fatal(err)
	}
	if line := read(); len(line) > maxSyslogDatagram {
		t.Errorf("a datagram of %d bytes", len(line))
	} else {
		check(t, line, 0)
	}

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		got <- line
	}()
	_, port, _ = net.SplitHostPort(tcp.Addr().String())
	if err := Send(context.Background(), "syslog", map[string]string{"host": "127.0.0.1", "port": port, "protocol": "TCP"}, long); err != nil {
		t.Fatal(err)
	}
	if line := <-got; !strings.HasSuffix(line, "\n") {
		t.Errorf("no end of line: %q", line)
	} else {
		check(t, line, 1)
	}
	tcp.Close()
	if err := Send(context.Background(), "syslog", map[string]string{"host": "127.0.0.1", "port": port, "protocol": "tcp"}, ev); err == nil {
		t.Error("a server that is away is no error")
	}
}

func TestSyslogSettingsAreChecked(t *testing.T) {
	for name, cfg := range map[string]map[string]string{
		"no server":        {"port": "514"},
		"a strange port":   {"host": "siem.example.com", "port": "0"},
		"a protocol":       {"host": "siem.example.com", "protocol": "http"},
		"an address":       {"host": "udp://siem.example.com"},
		"an unknown field": {"host": "siem.example.com", "url": "x"},
	} {
		if err := Validate("syslog", cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := Validate("syslog", map[string]string{"host": "siem.example.com", "protocol": "tls"}); err != nil {
		t.Error(err)
	}
}
