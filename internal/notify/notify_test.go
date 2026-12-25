package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func capture(t *testing.T, status int) (string, func() (http.Header, []byte)) {
	var h http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() (http.Header, []byte) { return h, body }
}

func TestHostileNameCannotSuppressAnAlert(t *testing.T) {
	url, got := capture(t, 200)
	ev := Event{Severity: "critical", Title: "Malware found in a backup of nas\r\nX-Evil: 1\x00ü", Message: "m", Time: time.Now()}
	if err := Send(context.Background(), "ntfy", map[string]string{"url": url, "token": "tk"}, ev); err != nil {
		t.Fatalf("alert was not delivered: %v", err)
	}
	h, _ := got()
	if h.Get("X-Evil") != "" {
		t.Error("header injected through a workload name")
	}
	title, err := new(mime.WordDecoder).DecodeHeader(h.Get("Title"))
	if err != nil || !strings.HasPrefix(title, "Malware found") || !strings.Contains(title, "ü") {
		t.Errorf("title %q, %v", title, err)
	}
	if h.Get("Priority") != "5" || h.Get("Authorization") != "Bearer tk" {
		t.Errorf("headers %v", h)
	}
}

func TestWebhookIsSigned(t *testing.T) {
	url, got := capture(t, 204)
	cfg := map[string]string{"url": url, "secret": "s3cret"}
	if err := Send(context.Background(), "webhook", cfg, Event{Type: "test", Title: "t"}); err != nil {
		t.Fatal(err)
	}
	h, body := got()
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(body)
	if h.Get("X-Snaphound-Signature") != hex.EncodeToString(mac.Sum(nil)) {
		t.Error("signature does not match the body")
	}
	var ev Event
	if json.Unmarshal(body, &ev) != nil || ev.Type != "test" {
		t.Errorf("body %s", body)
	}
}

func TestRefusedAndRedirectedDeliveriesAreErrors(t *testing.T) {
	for _, status := range []int{302, 401, 500} {
		url, _ := capture(t, status)
		if err := Send(context.Background(), "webhook", map[string]string{"url": url}, Event{}); err == nil {
			t.Errorf("status %d counts as delivered", status)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := []map[string]string{
		{}, {"url": "ftp://x"}, {"url": "file:///etc/passwd"}, {"url": "https://u:p@host/"},
		{"url": "https://host/\r\nX: 1"}, {"url": "https://host", "extra": "1"},
	}
	for _, cfg := range bad {
		if Validate("webhook", cfg) == nil {
			t.Errorf("accepted %v", cfg)
		}
	}
	if err := Validate("smtp", map[string]string{"host": "h", "from": "a@b.c", "to": "x@y.z, q@r.s"}); err != nil {
		t.Error(err)
	}
}

var pushEvent = Event{Type: "verdict", Severity: "critical", Title: "Malware found in a backup of nas\nforged: line",
	Message: "The snapshot contains files.", Reasons: []string{"[a](http://evil.example) *b*", "second"}, URL: "https://s.example/snapshots/7"}

// reply starts a server that answers with body and returns what it was sent.
func reply(t *testing.T, status int, body string) (string, func() (*http.Request, map[string]any)) {
	var req *http.Request
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, sent = r, nil
		_ = json.NewDecoder(r.Body).Decode(&sent)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() (*http.Request, map[string]any) { return req, sent }
}

const botToken = "123456789:AAEhBOweik6ad9r_QXMENQjcrGbqCr4K"

func TestGotify(t *testing.T) {
	url, got := reply(t, 200, `{"id":5}`)
	cfg := map[string]string{"url": url + "/", "token": "app-token"}
	if err := Send(context.Background(), "gotify", cfg, pushEvent); err != nil {
		t.Fatal(err)
	}
	r, m := got()
	if r.URL.Path != "/message" || r.Header.Get("X-Gotify-Key") != "app-token" || m["priority"] != 10.0 || strings.Contains(m["title"].(string), "\n") {
		t.Errorf("%s %v", r.URL.Path, m)
	}
	cfg["url"], _ = reply(t, 401, `{"errorDescription":"you need to provide a valid access token app-token"}`)
	if err := Send(context.Background(), "gotify", cfg, pushEvent); err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "app-token") {
		t.Errorf("refusal: %v", err)
	}
	// Another web server on that address must not look like a delivery.
	cfg["url"], _ = reply(t, 200, `<html>`)
	if err := Send(context.Background(), "gotify", cfg, pushEvent); err == nil {
		t.Error("a web page was taken for Gotify")
	}
}

func TestTelegram(t *testing.T) {
	old := telegramAPI
	defer func() { telegramAPI = old }()
	cfg := map[string]string{"token": botToken, "chat": "-1001234567890", "topic": "7"}
	if err := Validate("telegram", cfg); err != nil {
		t.Fatal(err)
	}
	var got func() (*http.Request, map[string]any)
	telegramAPI, got = reply(t, 200, `{"ok":true,"result":{}}`)
	long := pushEvent
	long.Message = strings.Repeat("ä", 5000)
	if err := Send(context.Background(), "telegram", cfg, long); err != nil {
		t.Fatal(err)
	}
	r, m := got()
	if r.URL.Path != "/bot"+botToken+"/sendMessage" || m["chat_id"] != "-1001234567890" || m["message_thread_id"] != 7.0 || m["parse_mode"] != nil {
		t.Errorf("%s %v", r.URL.Path, m)
	}
	if n := len([]rune(m["text"].(string))); n > 4096 {
		t.Errorf("text has %d characters", n)
	}
	for body, want := range map[string]string{
		`{"ok":false,"description":"Bad Request: chat not found"}`:                          "message first",
		`{"ok":false,"description":"upgraded","parameters":{"migrate_to_chat_id":-100999}}`: "-100999",
		`{"ok":false,"description":"echo ` + botToken + `"}`:                                "***",
		`not json`: "answered 400",
	} {
		telegramAPI, _ = reply(t, 400, body)
		if err := Send(context.Background(), "telegram", cfg, pushEvent); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), botToken) {
			t.Errorf("%s: %v", body, err)
		}
	}
	telegramAPI = "http://127.0.0.1:1"
	if err := Send(context.Background(), "telegram", cfg, pushEvent); err == nil || strings.Contains(err.Error(), botToken) {
		t.Errorf("connection error: %v", err)
	}
}

func TestTelegramChats(t *testing.T) {
	old := telegramAPI
	defer func() { telegramAPI = old }()
	telegramAPI, _ = reply(t, 200, `{"ok":true,"result":[
		{"message":{"chat":{"id":42,"type":"private","first_name":"Ada"}}},
		{"message":{"chat":{"id":42,"type":"private","first_name":"Ada"}}},
		{"my_chat_member":{"chat":{"id":-100123,"type":"supergroup","title":"Home"}}},{"poll":{}}]}`)
	list, err := TelegramChats(context.Background(), botToken)
	if err != nil || len(list) != 2 || list[0] != (Chat{"-100123", "Home", "supergroup"}) || list[1].ID != "42" {
		t.Errorf("%+v %v", list, err)
	}
}

func TestWhatsApp(t *testing.T) {
	old := graphAPI
	defer func() { graphAPI = old }()
	cfg := map[string]string{"phone_id": "106540352242922", "token": "EAAG", "to": "+49 (151) 234-56789", "template": "snaphound_alert", "language": "en_US"}
	if err := Validate("whatsapp", cfg); err != nil {
		t.Fatal(err)
	}
	var got func() (*http.Request, map[string]any)
	graphAPI, got = reply(t, 200, `{"messages":[{"id":"wamid.1"}]}`)
	if err := Send(context.Background(), "whatsapp", cfg, pushEvent); err != nil {
		t.Fatal(err)
	}
	r, m := got()
	raw, _ := json.Marshal(m)
	if r.URL.Path != "/106540352242922/messages" || r.Header.Get("Authorization") != "Bearer EAAG" || m["to"] != "+4915123456789" ||
		strings.Count(string(raw), `"type":"text"`) != 2 || strings.Contains(string(raw), `\n`) {
		t.Errorf("%s %s", r.URL.Path, raw)
	}
	for body, want := range map[string]string{
		`{"error":{"code":190,"message":"EAAG expired"}}`:                                                "expired",
		`{"error":{"code":132001,"message":"x"}}`:                                                        "approved",
		`{"error":{"code":131026,"message":"Undeliverable","error_data":{"details":"not on WhatsApp"}}}`: "not on WhatsApp",
	} {
		graphAPI, _ = reply(t, 400, body)
		if err := Send(context.Background(), "whatsapp", cfg, pushEvent); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "EAAG") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestWAHA(t *testing.T) {
	url, got := reply(t, 201, `{"id":"x"}`)
	cfg := map[string]string{"url": url, "key": "k3y", "to": "+49 151 23456789"}
	if err := Send(context.Background(), "waha", cfg, pushEvent); err != nil {
		t.Fatal(err)
	}
	r, m := got()
	if r.URL.Path != "/api/sendText" || r.Header.Get("X-Api-Key") != "k3y" || m["chatId"] != "4915123456789@c.us" || m["session"] != "default" {
		t.Errorf("%s %v", r.URL.Path, m)
	}
	cfg["url"], _ = reply(t, 422, `{"error":"Session status is not as expected","status":"SCAN_QR_CODE"}`)
	if err := Send(context.Background(), "waha", cfg, pushEvent); err == nil || !strings.Contains(err.Error(), "SCAN_QR_CODE") {
		t.Errorf("%v", err)
	}
	for to, valid := range map[string]bool{"120363000000@g.us": true, "0151 234567": false, "a b@c.us": false, "x@evil.example": false} {
		cfg["to"] = to
		if err := Validate("waha", cfg); (err == nil) != valid {
			t.Errorf("%s: %v", to, err)
		}
	}
}

func TestUnresolvableNameIsExplained(t *testing.T) {
	cfg := map[string]string{"url": "http://gotify.invalid", "token": "app-token"}
	err := Send(context.Background(), "gotify", cfg, pushEvent)
	if err == nil || !strings.Contains(err.Error(), "gotify.invalid cannot be resolved") {
		t.Errorf("%v", err)
	}
}

func TestMailSurvivesTheWay(t *testing.T) {
	from := &mail.Address{Name: "Snaphound", Address: "hound@example.org"}
	ev := Event{Title: "Größe", Message: "Ordner Größe\n.\n" + strings.Repeat("x", 2000), Time: time.Now()}
	raw := mailMessage(from, []string{"<you@example.org>"}, ev)
	for _, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > 200 || strings.ContainsAny(line, "\r\n") || strings.ContainsFunc(line, func(r rune) bool { return r > 126 }) {
			t.Errorf("a mail server may refuse or change this line: %.80q", line)
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if enc := msg.Header.Get("Content-Transfer-Encoding"); enc != "quoted-printable" {
		t.Errorf("encoding is %q", enc)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || strings.ReplaceAll(string(text), "\r\n", "\n") != ev.Message+"\n" {
		t.Errorf("the text changed: %.80q, %v", text, err)
	}
	id := msg.Header.Get("Message-ID")
	if !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@example.org>") {
		t.Errorf("message ID is %q", id)
	}
	if again, _ := mail.ReadMessage(strings.NewReader(string(mailMessage(from, nil, ev)))); again.Header.Get("Message-ID") == id {
		t.Error("two messages share an ID")
	}
}
