package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Fixed destinations; variables only for the tests.
var (
	telegramAPI = "https://api.telegram.org"
	graphAPI    = "https://graph.facebook.com/v27.0"
)

var (
	digits        = regexp.MustCompile(`^[0-9]{1,20}$`)
	telegramToken = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{20,100}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$`)
)

// clip shortens s to at most n bytes without cutting a character.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	const dots = "…"
	n -= len(dots)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + dots
}

// oneLine joins the lines of s and drops control characters.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// phone returns the digits of a number with country code.
func phone(s string) (string, error) {
	n := strings.NewReplacer(" ", "", "-", "", "(", "", ")", "", "/", "", "+", "").Replace(s)
	if !digits.MatchString(n) || len(n) < 8 || len(n) > 15 || n[0] == '0' {
		return "", errors.New("Recipient must be a phone number with country code, such as +49 151 23456789")
	}
	return n, nil
}

func wahaChat(to string) (string, error) {
	if name, host, ok := strings.Cut(to, "@"); ok {
		if name == "" || strings.ContainsAny(to, " /") || (host != "c.us" && host != "g.us" && host != "lid") {
			return "", errors.New("Recipient must be a phone number or a chat ID that ends in @c.us, @g.us or @lid")
		}
		return to, nil
	}
	n, err := phone(to)
	return n + "@c.us", err
}

// postJSON sends v and returns the status and the start of the answer.
func postJSON(ctx context.Context, target string, header map[string]string, v any) (int, []byte, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, val := range header {
		req.Header.Set(k, val)
	}
	return answer(req)
}

func answer(req *http.Request) (int, []byte, error) {
	resp, err := httpClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which may hold a token
		}
		var de *net.DNSError
		if errors.As(err, &de) {
			return 0, nil, fmt.Errorf("the name %s cannot be resolved; check the address, or whether a DNS filter such as Pi-hole blocks it", de.Name)
		}
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

func refused(service string, status int, reason string) error {
	if reason = clip(oneLine(reason), 300); reason != "" {
		return fmt.Errorf("%s answered %d: %s", service, status, reason)
	}
	return fmt.Errorf("%s answered %d", service, status)
}

func ok(status int) bool { return status >= 200 && status < 300 }

func sendGotify(ctx context.Context, cfg map[string]string, ev Event) error {
	// 4 and above make a sound on the phone, 8 and above vibrate.
	prio := map[string]int{"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 2}[ev.Severity]
	msg := map[string]any{"title": oneLine(ev.Title), "message": clip(body(ev), 8000), "priority": prio}
	if ev.URL != "" {
		msg["extras"] = map[string]any{
			"client::notification": map[string]any{"click": map[string]string{"url": ev.URL}},
		}
	}
	status, raw, err := postJSON(ctx, strings.TrimRight(cfg["url"], "/")+"/message",
		map[string]string{"X-Gotify-Key": cfg["token"]}, msg)
	if err != nil {
		return err
	}
	var res struct {
		ID          int64  `json:"id"`
		Description string `json:"errorDescription"`
	}
	bad := json.Unmarshal(raw, &res) != nil
	if !ok(status) {
		return refused("Gotify", status, res.Description)
	}
	if bad || res.ID == 0 {
		return errors.New("the server accepted the request but does not answer like Gotify; check the address")
	}
	return nil
}

type telegramReply struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
	Parameters  struct {
		MigrateTo int64 `json:"migrate_to_chat_id"`
	} `json:"parameters"`
}

func telegram(ctx context.Context, token, method string, v any) (json.RawMessage, error) {
	status, raw, err := postJSON(ctx, telegramAPI+"/bot"+token+"/"+method, nil, v)
	if err != nil {
		return nil, err
	}
	var res telegramReply
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, refused("Telegram", status, "")
	}
	switch {
	case res.OK:
		return res.Result, nil
	case status == http.StatusUnauthorized || status == http.StatusNotFound:
		return nil, errors.New("Telegram does not know this bot token")
	case res.Parameters.MigrateTo != 0:
		return nil, fmt.Errorf("the group has a new chat ID, enter %d", res.Parameters.MigrateTo)
	case strings.Contains(res.Description, "chat not found"):
		return nil, errors.New("Telegram does not know this chat; send the bot a message first and check the chat ID")
	}
	return nil, refused("Telegram", status, res.Description)
}

func sendTelegram(ctx context.Context, cfg map[string]string, ev Event) error {
	icon := map[string]string{"critical": "🔴", "high": "🟠", "medium": "🟡"}[ev.Severity]
	// Plain text: names from backups must not be able to add links.
	msg := map[string]any{
		"chat_id":              cfg["chat"],
		"text":                 clip(strings.TrimSpace(icon+" "+oneLine(ev.Title))+"\n\n"+body(ev), 4000),
		"link_preview_options": map[string]bool{"is_disabled": true},
		"disable_notification": Rank(ev.Severity) < Rank("medium"),
	}
	if t := cfg["topic"]; t != "" {
		id, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return errors.New("Topic ID must be a number")
		}
		msg["message_thread_id"] = id
	}
	_, err := telegram(ctx, cfg["token"], "sendMessage", msg)
	return err
}

// Chat is a place a Telegram bot was written to from.
type Chat struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// TelegramChats lists the chats that wrote to the bot within the last day,
// which is how a user finds their chat ID.
func TelegramChats(ctx context.Context, token string) ([]Chat, error) {
	if !telegramToken.MatchString(token) {
		return nil, errors.New("Bot token must look like 123456789:AAE...")
	}
	raw, err := telegram(ctx, token, "getUpdates", map[string]any{"limit": 100, "timeout": 0})
	if err != nil {
		return nil, redact(err, "telegram", map[string]string{"token": token})
	}
	type chat struct {
		ID        int64  `json:"id"`
		Type      string `json:"type"`
		Title     string `json:"title"`
		Username  string `json:"username"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	type message struct {
		Chat chat `json:"chat"`
	}
	var updates []struct {
		Message *message `json:"message"`
		Channel *message `json:"channel_post"`
		Member  *message `json:"my_chat_member"`
	}
	if err := json.Unmarshal(raw, &updates); err != nil {
		return nil, errors.New("Telegram sent an answer that could not be read")
	}
	out := []Chat{}
	seen := map[int64]bool{}
	for i := len(updates) - 1; i >= 0; i-- {
		for _, m := range []*message{updates[i].Message, updates[i].Channel, updates[i].Member} {
			if m == nil || m.Chat.ID == 0 || seen[m.Chat.ID] {
				continue
			}
			seen[m.Chat.ID] = true
			name := oneLine(m.Chat.Title + " " + m.Chat.FirstName + " " + m.Chat.LastName)
			if name == "" {
				name = m.Chat.Username
			}
			out = append(out, Chat{ID: strconv.FormatInt(m.Chat.ID, 10), Name: clip(name, 100), Type: m.Chat.Type})
		}
	}
	return out, nil
}

func sendWhatsApp(ctx context.Context, cfg map[string]string, ev Event) error {
	to, err := phone(cfg["to"])
	if err != nil {
		return err
	}
	// Outside a conversation WhatsApp takes nothing but approved templates.
	// Their values must be single lines, and the whole text is limited to
	// 1024 characters.
	param := func(s string, n int) map[string]string {
		return map[string]string{"type": "text", "text": clip(oneLine(s), n)}
	}
	status, raw, err := postJSON(ctx, graphAPI+"/"+url.PathEscape(cfg["phone_id"])+"/messages",
		map[string]string{"Authorization": "Bearer " + cfg["token"]},
		map[string]any{
			"messaging_product": "whatsapp", "recipient_type": "individual", "to": "+" + to, "type": "template",
			"template": map[string]any{
				"name": cfg["template"], "language": map[string]string{"code": cfg["language"]},
				"components": []any{map[string]any{"type": "body", "parameters": []any{
					param(ev.Title, 200), param(strings.ReplaceAll(body(ev), "\n- ", " • "), 600),
				}}},
			},
		})
	if err != nil {
		return err
	}
	var res struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Details string `json:"details"`
			} `json:"error_data"`
		} `json:"error"`
	}
	bad := json.Unmarshal(raw, &res) != nil
	if ok(status) && !bad && len(res.Messages) > 0 {
		return nil
	}
	switch res.Error.Code {
	case 190:
		return errors.New("WhatsApp does not accept the access token; it may have expired")
	case 132000, 132012:
		return errors.New("the template does not fit; its body needs exactly the two placeholders {{1}} and {{2}}")
	case 132001:
		return errors.New("WhatsApp does not know this template in this language, or has not approved it yet")
	}
	return refused("WhatsApp", status, res.Error.Message+" "+res.Error.Data.Details)
}

func sendWAHA(ctx context.Context, cfg map[string]string, ev Event) error {
	chat, err := wahaChat(cfg["to"])
	if err != nil {
		return err
	}
	session := cfg["session"]
	if session == "" {
		session = "default"
	}
	header := map[string]string{}
	if k := cfg["key"]; k != "" {
		header["X-Api-Key"] = k
	}
	status, raw, err := postJSON(ctx, strings.TrimRight(cfg["url"], "/")+"/api/sendText", header, map[string]any{
		"session": session, "chatId": chat, "linkPreview": false,
		"text": "*" + strings.ReplaceAll(oneLine(ev.Title), "*", "") + "*\n\n" + clip(body(ev), 4000),
	})
	if err != nil {
		return err
	}
	if ok(status) {
		if !json.Valid(raw) || len(bytes.TrimSpace(raw)) == 0 {
			return errors.New("the server accepted the request but does not answer like WAHA; check the address")
		}
		return nil
	}
	var res struct {
		Message any    `json:"message"`
		Error   string `json:"error"`
		Status  string `json:"status"`
	}
	_ = json.Unmarshal(raw, &res)
	if status == http.StatusUnauthorized {
		return errors.New("WAHA does not accept the API key")
	}
	reason := res.Error
	if res.Message != nil {
		reason += " " + fmt.Sprint(res.Message)
	}
	if res.Status != "" {
		reason += " (session " + res.Status + ")"
	}
	return refused("WAHA", status, reason)
}
