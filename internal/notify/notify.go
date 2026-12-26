// Package notify delivers alerts to push services, messengers, webhooks and
// mail servers.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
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
	Type     string    `json:"type"` // verdict, snapshot_unscanned, backup_overdue, source_error, report, test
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
	ID   string `json:"id"`
	Name string `json:"name"`
	// Setup lists what has to be done on the other side first.
	Setup  []string    `json:"setup"`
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
	Default     string `json:"default,omitempty"`
	Help        string `json:"help,omitempty"`
}

var Kinds = []KindSpec{
	{ID: "ntfy", Name: "ntfy", Setup: []string{
		"Install the ntfy app and subscribe to a topic. On the public server anyone who knows the topic can read it, so pick a name nobody can guess.",
		"Enter the address of the topic here.",
	}, Fields: []FieldSpec{
		{Key: "url", Label: "Topic URL", Type: "text", Target: true, Required: true, Placeholder: "https://ntfy.example.com/backups"},
		{Key: "token", Label: "Access token", Type: "password", Secret: true},
	}},
	{ID: "gotify", Name: "Gotify", Setup: []string{
		"In Gotify open Apps and create an application.",
		"Copy its token. A client token does not work.",
	}, Fields: []FieldSpec{
		{Key: "url", Label: "Server URL", Type: "text", Target: true, Required: true, Placeholder: "https://gotify.example.com"},
		{Key: "token", Label: "Application token", Type: "password", Secret: true, Required: true},
	}},
	{ID: "telegram", Name: "Telegram", Setup: []string{
		"Write to @BotFather in Telegram, send /newbot and copy the token.",
		"Open the new bot and send it any message, or add it to a group and write there. A bot cannot write first.",
		"Enter the token here and look up the chat.",
	}, Fields: []FieldSpec{
		{Key: "token", Label: "Bot token", Type: "password", Secret: true, Required: true},
		{Key: "chat", Label: "Chat ID", Type: "text", Required: true, Placeholder: "123456789",
			Help: "A number, negative for groups, or @name for a public channel."},
		{Key: "topic", Label: "Topic ID", Type: "text", Help: "Only for groups with topics."},
	}},
	{ID: "whatsapp", Name: "WhatsApp (Meta Cloud API)", Setup: []string{
		"Create an app with WhatsApp at developers.facebook.com. Note the phone number ID and create a permanent access token.",
		"WhatsApp only allows alerts that use an approved template. Create one of the category Utility with the body: Snaphound reports: {{1}}. Details: {{2}}. Check your backups.",
		"Wait until Meta has approved the template, then enter its name and language here.",
	}, Fields: []FieldSpec{
		{Key: "phone_id", Label: "Phone number ID", Type: "text", Required: true, Placeholder: "106540352242922",
			Help: "The ID of the sending number, not the number itself."},
		{Key: "token", Label: "Access token", Type: "password", Secret: true, Required: true},
		{Key: "to", Label: "Recipient", Type: "text", Required: true, Placeholder: "+49 151 23456789",
			Help: "With country code. The recipient must have agreed to get messages."},
		{Key: "template", Label: "Template name", Type: "text", Required: true, Default: "snaphound_alert"},
		{Key: "language", Label: "Template language", Type: "text", Required: true, Default: "en_US"},
	}},
	{ID: "waha", Name: "WhatsApp (own WAHA server)", Setup: []string{
		"Run WAHA, a self-hosted WhatsApp gateway, and link it to an account with the QR code.",
		"WAHA is not made by WhatsApp. WhatsApp may block accounts that are used this way, so do not link your main number.",
	}, Fields: []FieldSpec{
		{Key: "url", Label: "Server URL", Type: "text", Target: true, Required: true, Placeholder: "http://waha:3000"},
		{Key: "key", Label: "API key", Type: "password", Secret: true},
		{Key: "to", Label: "Recipient", Type: "text", Required: true, Placeholder: "+49 151 23456789",
			Help: "A number with country code, or a chat ID such as 1203630...@g.us for a group."},
		{Key: "session", Label: "Session", Type: "text", Default: "default"},
	}},
	{ID: "webhook", Name: "Webhook", Setup: []string{"Sends each event as JSON with a POST request."}, Fields: []FieldSpec{
		{Key: "url", Label: "URL", Type: "text", Target: true, Required: true, Placeholder: "https://hooks.example.com/snaphound"},
		{Key: "secret", Label: "Signing secret", Type: "password", Secret: true,
			Help: "When set, each request carries an X-Snaphound-Signature header: the hex HMAC-SHA256 of the body."},
	}},
	{ID: "syslog", Name: "Syslog", Setup: []string{
		"For a SIEM or a log server. Each event is one message of RFC 5424 with the event as JSON in its text.",
		"UDP and TCP are not encrypted and UDP does not tell whether a message arrived. Use TLS across networks you do not trust.",
	}, Fields: []FieldSpec{
		{Key: "host", Label: "Server", Type: "text", Target: true, Required: true, Placeholder: "siem.example.com"},
		{Key: "port", Label: "Port", Type: "text", Target: true, Placeholder: "514, with TLS 6514"},
		{Key: "protocol", Label: "Protocol", Type: "text", Target: true, Placeholder: "udp", Help: "udp, tcp or tls"},
	}},
	{ID: "smtp", Name: "E-mail (SMTP)", Setup: []string{}, Fields: []FieldSpec{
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
	case "ntfy", "webhook", "gotify", "waha":
		u, err := url.Parse(cfg["url"])
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("URL must start with http:// or https://")
		}
		if u.User != nil {
			return errors.New("put credentials in the token or secret field, not in the URL")
		}
		if (kind == "gotify" || kind == "waha") && (u.RawQuery != "" || u.Fragment != "") {
			return errors.New("enter only the address of the server, without ? or #")
		}
		if kind == "waha" {
			if _, err := wahaChat(cfg["to"]); err != nil {
				return err
			}
		}
	case "telegram":
		if !telegramToken.MatchString(cfg["token"]) {
			return errors.New("Bot token must look like 123456789:AAE...")
		}
		if !telegramChat.MatchString(cfg["chat"]) {
			return errors.New("Chat ID must be a number or start with @")
		}
		if t := cfg["topic"]; t != "" && !digits.MatchString(t) {
			return errors.New("Topic ID must be a number")
		}
	case "whatsapp":
		if !digits.MatchString(cfg["phone_id"]) {
			return errors.New("Phone number ID must be a number")
		}
		if _, err := phone(cfg["to"]); err != nil {
			return err
		}
	case "syslog":
		if _, _, err := syslogTarget(cfg); err != nil {
			return err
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
	return redact(send(ctx, kind, cfg, ev), kind, cfg)
}

// redact removes secrets from an error, which is stored and shown. Telegram
// has the token in the address, and a server may repeat what it was sent.
func redact(err error, kind string, cfg map[string]string) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	spec, _ := Spec(kind)
	for _, f := range spec.Fields {
		if v := cfg[f.Key]; f.Secret && v != "" {
			text = strings.ReplaceAll(strings.ReplaceAll(text, v, "***"), url.PathEscape(v), "***")
		}
	}
	return errors.New(text)
}

func send(ctx context.Context, kind string, cfg map[string]string, ev Event) error {
	switch kind {
	case "gotify":
		return sendGotify(ctx, cfg, ev)
	case "telegram":
		return sendTelegram(ctx, cfg, ev)
	case "whatsapp":
		return sendWhatsApp(ctx, cfg, ev)
	case "waha":
		return sendWAHA(ctx, cfg, ev)
	case "ntfy":
		return sendNtfy(ctx, cfg, ev)
	case "webhook":
		return sendWebhook(ctx, cfg, ev)
	case "syslog":
		return sendSyslog(ctx, cfg, ev)
	case "smtp":
		return sendSMTP(ctx, cfg, ev)
	}
	return fmt.Errorf("unknown channel kind %q", kind)
}

// Ping calls an address that expects a regular signal, such as a push monitor.
// Nothing is sent but the request.
func Ping(ctx context.Context, address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return errors.New("the address has to begin with http:// or https://")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return errors.New("the address is not valid")
	}
	status, _, err := answer(req)
	if err != nil {
		return err
	}
	if !ok(status) {
		return fmt.Errorf("%s answered %d", u.Host, status)
	}
	return nil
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
	if _, err := w.Write(mailMessage(from, rcpt, ev)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// mailMessage encodes the text, because it holds names from backups: a line may
// be longer than mail servers accept, or contain bytes beyond ASCII.
func mailMessage(from *mail.Address, rcpt []string, ev Event) []byte {
	var b bytes.Buffer
	b.WriteString("From: " + from.String() + "\r\n" +
		"To: " + strings.Join(rcpt, ", ") + "\r\n" +
		"Subject: " + mimeHeader(ev.Title) + "\r\n" +
		"Date: " + ev.Time.Format(time.RFC1123Z) + "\r\n" +
		"Message-ID: <" + rand.Text() + from.Address[strings.LastIndexByte(from.Address, '@'):] + ">\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	// Writing to a buffer cannot fail.
	_, _ = io.WriteString(w, body(ev)+"\n")
	_ = w.Close()
	return b.Bytes()
}

// mimeHeader makes a title safe for a header. Titles contain names taken from
// backups, which may hold line breaks or any other byte.
func mimeHeader(s string) string {
	return mime.QEncoding.Encode("utf-8", strings.ToValidUTF8(s, "?"))
}
