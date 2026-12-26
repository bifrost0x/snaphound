// Package api serves the REST API and the embedded web interface.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bifrost0x/snaphound/internal/auth"
	"github.com/bifrost0x/snaphound/internal/service"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Options configures the HTTP server.
type Options struct {
	Version string
	// SecureCookies marks the session cookie Secure. It must be on whenever
	// the interface is reached over HTTPS.
	SecureCookies bool
	// TrustedProxies lists the networks whose X-Forwarded-For header is
	// believed when determining the client address.
	TrustedProxies []*net.IPNet
	// PublicURL, when set, is an additional origin accepted for
	// state-changing requests.
	PublicURL string
	// SetupCode has to be entered to create the first administrator. It
	// keeps whoever reaches a fresh instance first from taking it over.
	// Without a code setup is refused.
	SetupCode string
	// SetupDone is called once the first administrator exists.
	SetupDone func()
	// Static is the built web interface.
	Static fs.FS
}

// Server is the HTTP front end.
type Server struct {
	Store *store.Store
	Svc   *service.Service
	Log   *slog.Logger
	opt   Options

	logins  *limiter
	started time.Time
	mux     *http.ServeMux
	// downloads holds a slot for each running restore.
	downloads chan struct{}
}

const (
	sessionTTL    = 7 * 24 * time.Hour
	sessionTouch  = 5 * time.Minute
	tokenPrefix   = "shd_"
	bodyLimit     = 1 << 20
	ruleBodyLimit = 6 << 20
)

// New builds the server and its routes.
func New(st *store.Store, svc *service.Service, log *slog.Logger, opt Options) *Server {
	s := &Server{Store: st, Svc: svc, Log: log, opt: opt, logins: newLimiter(10, 15*time.Minute),
		started: time.Now(), mux: http.NewServeMux(), downloads: make(chan struct{}, maxDownloads)}
	s.routes()
	return s
}

func (s *Server) cookieName() string {
	if s.opt.SecureCookies {
		return "__Host-snaphound"
	}
	return "snaphound"
}

// ServeHTTP applies the headers every response carries.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "+
			"connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	if s.opt.SecureCookies {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	s.mux.ServeHTTP(w, r)
}

// principal is the authenticated caller of a request.
type principal struct {
	Name        string
	Role        string
	UserID      int64
	viaToken    bool
	sessionHash []byte
	csrf        string
	// secondFactor tells whether the user signs in with one.
	secondFactor bool
}

func (p *principal) admin() bool { return p.Role == store.RoleAdmin }

// httpError is an error with a status code and a message safe to show.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func bad(format string, a ...any) error {
	return &httpError{http.StatusBadRequest, fmt.Sprintf(format, a...)}
}

var (
	errUnauthorized = &httpError{http.StatusUnauthorized, "sign in required"}
	errForbidden    = &httpError{http.StatusForbidden, "this action needs the administrator role"}
	errCSRF         = &httpError{http.StatusForbidden, "request rejected: missing or invalid CSRF token"}
)

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.Log.Debug("write response", "error", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var he *httpError
	var tooBig *http.MaxBytesError
	status, msg := http.StatusInternalServerError, "internal error"
	switch {
	case errors.As(err, &he):
		status, msg = he.status, he.msg
	case errors.As(err, &tooBig):
		status, msg = http.StatusRequestEntityTooLarge, "request body too large"
	case errors.Is(err, store.ErrNotFound):
		status, msg = http.StatusNotFound, "not found"
	case errors.Is(err, store.ErrConflict):
		status, msg = http.StatusConflict, "an entry with this name already exists"
	case errors.Is(err, store.ErrLastAdmin):
		status, msg = http.StatusConflict, store.ErrLastAdmin.Error()
	case errors.Is(err, service.ErrBusy):
		status, msg = http.StatusConflict, service.ErrBusy.Error()
	case errors.Is(err, context.Canceled):
		status, msg = 499, "request cancelled"
	default:
		if store.IsFull(err) {
			status, msg = http.StatusInsufficientStorage, "The disk that holds Snaphound's data is full. Nothing can be saved until there is room."
		}
		s.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	}
	s.writeJSON(w, status, map[string]string{"error": msg})
}

// decode reads a JSON request body into v, rejecting unknown fields and
// trailing data.
func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return &httpError{http.StatusUnsupportedMediaType, "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return bad("invalid request body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad("invalid request body")
	}
	return nil
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func queryInt(r *http.Request, key string) int64 {
	v, _ := strconv.ParseInt(r.URL.Query().Get(key), 10, 64)
	return v
}

func page(r *http.Request) store.Page {
	return store.Page{Limit: int(queryInt(r, "limit")), Offset: int(queryInt(r, "offset"))}
}

// clientIP returns the address of the peer, looking through proxies that
// were configured as trusted.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !s.trusted(ip) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := net.ParseIP(strings.TrimSpace(hops[i]))
		if hop == nil {
			break
		}
		if !s.trusted(hop) {
			return hop.String()
		}
	}
	return host
}

// limitKey is the address that attempts are counted against. Whoever has one
// IPv6 address has the whole /64.
func (s *Server) limitKey(r *http.Request) string {
	host := s.clientIP(r)
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return "ip:" + host
}

func (s *Server) trusted(ip net.IP) bool {
	for _, n := range s.opt.TrustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// authenticate resolves the caller from a bearer token or the session
// cookie.
func (s *Server) authenticate(r *http.Request) (*principal, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		token, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || !strings.HasPrefix(token, tokenPrefix) {
			return nil, errUnauthorized
		}
		t, err := s.Store.APITokenByHash(ctx, auth.HashToken(token))
		if errors.Is(err, store.ErrNotFound) {
			return nil, errUnauthorized
		}
		if err != nil {
			return nil, err
		}
		return &principal{Name: "token:" + t.Name, Role: t.Role, viaToken: true}, nil
	}
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" {
		return nil, errUnauthorized
	}
	hash := auth.HashToken(c.Value)
	se, u, err := s.Store.SessionUser(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if time.Since(se.LastSeen) > sessionTouch {
		if err := s.Store.TouchSession(ctx, hash); err != nil {
			s.Log.Warn("touch session", "error", err)
		}
	}
	return &principal{Name: u.Username, Role: u.Role, UserID: u.ID, sessionHash: hash, csrf: se.CSRF, secondFactor: u.SecondFactor}, nil
}

// sameOrigin reports whether a browser-supplied Origin header names this
// server. Requests without the header are not from a cross-site page.
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if s.opt.PublicURL != "" {
		if p, err := url.Parse(s.opt.PublicURL); err == nil && strings.EqualFold(u.Host, p.Host) {
			return true
		}
	}
	return false
}

type handler func(w http.ResponseWriter, r *http.Request, p *principal) error

const (
	anyRole = ""
	admin   = store.RoleAdmin
)

// guard wraps a handler with authentication, the role check and, for
// cookie-authenticated requests that change state, CSRF protection.
func (s *Server) guard(role string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !p.viaToken {
			got := r.Header.Get("X-CSRF-Token")
			if !s.sameOrigin(r) || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(p.csrf)) != 1 {
				s.fail(w, r, errCSRF)
				return
			}
		}
		if must, err := s.mustSetFactor(r, p); err != nil {
			s.fail(w, r, err)
			return
		} else if must && !accountPath(r.URL.Path) {
			s.writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "set up the second factor first; an administrator requires it", "second_factor_required": true})
			return
		}
		if role == admin && !p.admin() {
			s.fail(w, r, errForbidden)
			return
		}
		if err := h(w, r, p); err != nil {
			s.fail(w, r, err)
		}
	}
}

const requireFactorSetting = "require_second_factor"

// mustSetFactor tells whether the caller has to set up a second factor
// before anything else. Tokens are not people and have none.
func (s *Server) mustSetFactor(r *http.Request, p *principal) (bool, error) {
	if p.viaToken || p.secondFactor {
		return false, nil
	}
	v, err := s.Store.Setting(r.Context(), requireFactorSetting)
	return v == "1", err
}

// accountPath tells whether a request is one that a user without the
// required second factor still needs: to see who they are, to set it up and
// to sign out.
func accountPath(p string) bool {
	p = strings.TrimPrefix(p, "/api/v1")
	return p == "/session" || p == "/logout" || strings.HasPrefix(p, "/account/")
}

// open wraps a handler that needs no authentication.
func (s *Server) open(h func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && !s.sameOrigin(r) {
			s.fail(w, r, errCSRF)
			return
		}
		if err := h(w, r); err != nil {
			s.fail(w, r, err)
		}
	}
}

func (s *Server) audit(r *http.Request, p *principal, action, target, detail string) {
	actor := "anonymous"
	if p != nil {
		actor = p.Name
	}
	// The record must be written even if the client has gone away.
	ctx := context.WithoutCancel(r.Context())
	if err := s.Store.Audit(ctx, actor, action, target, detail, s.clientIP(r)); err != nil {
		s.Log.Error("write audit record", "action", action, "error", err)
	}
}

const maxLimiterKeys = 20000

// limiter counts unsuccessful attempts per key in a sliding window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	fails  map[string][]time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, fails: map[string][]time.Time{}}
}

// take counts an attempt against every key, or returns how long to wait. The
// attempt is counted before its outcome is known, so that parallel requests
// cannot exceed the limit; refund gives it back after a success.
func (l *limiter) take(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, key := range keys {
		if list := l.prune(key); len(list) >= l.max {
			return max(time.Until(list[0].Add(l.window)), time.Second)
		}
	}
	// A flood of distinct keys must not grow the table without bound, nor may
	// it release the keys that are locked.
	if len(l.fails) > maxLimiterKeys {
		for k := range l.fails {
			if len(l.prune(k)) < l.max {
				delete(l.fails, k)
			}
		}
		if len(l.fails) > maxLimiterKeys {
			return l.window
		}
	}
	for _, key := range keys {
		l.fails[key] = append(l.fails[key], time.Now())
	}
	return 0
}

// refund takes back the latest attempt counted against key.
func (l *limiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if list := l.fails[key]; len(list) > 1 {
		l.fails[key] = list[:len(list)-1]
	} else {
		delete(l.fails, key)
	}
}

func (l *limiter) prune(key string) []time.Time {
	list := l.fails[key]
	cut := time.Now().Add(-l.window)
	i := 0
	for i < len(list) && list[i].Before(cut) {
		i++
	}
	list = list[i:]
	if len(list) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = list
	}
	return list
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

// static serves the web interface. Unknown paths get the application shell
// so client-side routes survive a reload.
func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	if st, err := fs.Stat(s.opt.Static, name); err != nil || st.IsDir() {
		if path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		name = "index.html"
	}
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, s.opt.Static, name)
}
