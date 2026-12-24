package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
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
