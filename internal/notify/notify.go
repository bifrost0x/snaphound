// Package notify delivers alerts to webhook, ntfy and SMTP destinations.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// Severities in ascending order.
var severities = []string{"info", "low", "medium", "high", "critical"}

// Rank returns the position of a severity; unknown values rank lowest.
func Rank(sev string) int {
	for i, s := range severities {
		if s == sev {
			return i
		}
	}
	return 0
}

// Event is one alert.
type Event struct {
	Type     string    `json:"type"` // verdict, source_error, test
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Message  string    `json:"message"`
	Workload string    `json:"workload,omitempty"`
	Snapshot string    `json:"snapshot,omitempty"`
	Verdict  string    `json:"verdict,omitempty"`
	Reasons  []string  `json:"reasons,omitempty"`
	URL      string    `json:"url,omitempty"`
	Time     time.Time `json:"time"`
}

// Kinds lists the channel kinds and their configuration keys. Keys marked
// secret are never returned by the API.
type KindSpec struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Fields []FieldSpec `json:"fields"`
}

type FieldSpec struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Type   string `json:"type"`
	Secret bool   `json:"secret"`
	// Target marks where credentials are sent.
	Target      bool   `json:"-"`
	Required    bool   `json:"required"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
}

var Kinds = []KindSpec{
	{ID: "ntfy", Name: "ntfy", Fields: []FieldSpec{
		{Key: "url", Label: "Topic URL", Type: "text", Target: true, Required: true, Placeholder: "https://ntfy.example.com/backups"},
		{Key: "token", Label: "Access token", Type: "password", Secret: true},
	}},
	{ID: "webhook", Name: "Webhook", Fields: []FieldSpec{
		{Key: "url", Label: "URL", Type: "text", Target: true, Required: true, Placeholder: "https://hooks.example.com/snaphound"},
		{Key: "secret", Label: "Signing secret", Type: "password", Secret: true,
			Help: "When set, each request carries an X-Snaphound-Signature header: the hex HMAC-SHA256 of the body."},
	}},
	{ID: "smtp", Name: "E-mail (SMTP)", Fields: []FieldSpec{
		{Key: "host", Label: "Server", Type: "text", Target: true, Required: true, Placeholder: "mail.example.com"},
		{Key: "port", Label: "Port", Type: "text", Target: true, Placeholder: "587"},
		{Key: "username", Label: "User", Type: "text"},
		{Key: "password", Label: "Password", Type: "password", Secret: true},
		{Key: "from", Label: "From", Type: "text", Required: true, Placeholder: "snaphound@example.com"},
		{Key: "to", Label: "To", Type: "text", Required: true, Placeholder: "admin@example.com"},
	}},
}

// Spec returns the description of a channel kind.
func Spec(kind string) (KindSpec, bool) {
	for _, k := range Kinds {
		if k.ID == kind {
			return k, true
		}
	}
	return KindSpec{}, false
}

// Validate checks a channel configuration.
func Validate(kind string, cfg map[string]string) error {
	spec, ok := Spec(kind)
	if !ok {
		return fmt.Errorf("unknown channel kind %q", kind)
	}
	known := map[string]bool{}
	for _, f := range spec.Fields {
		known[f.Key] = true
		v := cfg[f.Key]
		if f.Required && strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is required", f.Label)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("%s must be a single line", f.Label)
		}
	}
	for k := range cfg {
		if !known[k] {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	switch kind {
	case "ntfy", "webhook":
		u, err := url.Parse(cfg["url"])
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("URL must start with http:// or https://")
		}
		if u.User != nil {
			return errors.New("put credentials in the token or secret field, not in the URL")
		}
	case "smtp":
		if _, err := mail.ParseAddress(cfg["from"]); err != nil {
			return errors.New("From is not a valid address")
		}
		if _, err := mail.ParseAddressList(cfg["to"]); err != nil {
			return errors.New("To is not a valid address list")
		}
	}
	return nil
}

var httpClient = &http.Client{
	Timeout: 20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// Send delivers one event to one channel.
func Send(ctx context.Context, kind string, cfg map[string]string, ev Event) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch kind {
	case "ntfy":
		return sendNtfy(ctx, cfg, ev)
	case "webhook":
		return sendWebhook(ctx, cfg, ev)
	case "smtp":
		return sendSMTP(ctx, cfg, ev)
	}
	return fmt.Errorf("unknown channel kind %q", kind)
}

func body(ev Event) string {
	var b strings.Builder
	b.WriteString(ev.Message)
	for _, r := range ev.Reasons {
		b.WriteString("\n- " + r)
	}
	if ev.URL != "" {
		b.WriteString("\n\n" + ev.URL)
	}
	return b.String()
}

func doHTTP(req *http.Request) error {
	resp, err := httpClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("destination answered %d", resp.StatusCode)
	}
	return nil
}

func sendNtfy(ctx context.Context, cfg map[string]string, ev Event) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg["url"], strings.NewReader(body(ev)))
	if err != nil {
		return err
	}
	prio := map[string]string{"critical": "5", "high": "4", "medium": "3", "low": "2", "info": "2"}[ev.Severity]
	req.Header.Set("Title", mimeHeader(ev.Title))
	req.Header.Set("Priority", prio)
	req.Header.Set("Tags", "floppy_disk")
	if ev.URL != "" {
		req.Header.Set("Click", ev.URL)
	}
	if t := cfg["token"]; t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	return doHTTP(req)
}

func sendWebhook(ctx context.Context, cfg map[string]string, ev Event) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg["url"], bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "snaphound")
	if secret := cfg["secret"]; secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		req.Header.Set("X-Snaphound-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
	return doHTTP(req)
}

func sendSMTP(ctx context.Context, cfg map[string]string, ev Event) error {
	port := cfg["port"]
	if port == "" {
		port = "587"
	}
	host := cfg["host"]
	from, err := mail.ParseAddress(cfg["from"])
	if err != nil {
		return err
	}
	to, err := mail.ParseAddressList(cfg["to"])
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	if port == "465" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsCfg}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	} else {
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return err
			}
		} else if cfg["username"] != "" {
			return errors.New("server does not offer STARTTLS; refusing to send credentials in the clear")
		}
	}
	if cfg["username"] != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg["username"], cfg["password"], host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	var rcpt []string
	for _, a := range to {
		if err := c.Rcpt(a.Address); err != nil {
			return err
		}
		rcpt = append(rcpt, a.String())
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := "From: " + from.String() + "\r\n" +
		"To: " + strings.Join(rcpt, ", ") + "\r\n" +
		"Subject: " + mimeHeader(ev.Title) + "\r\n" +
		"Date: " + ev.Time.Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(body(ev), "\n", "\r\n") + "\r\n"
	if _, err := io.WriteString(w, msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// mimeHeader makes a title safe for a header. Titles contain names taken from
// backups, which may hold line breaks or any other byte.
func mimeHeader(s string) string {
	return mime.QEncoding.Encode("utf-8", strings.ToValidUTF8(s, "?"))
}
