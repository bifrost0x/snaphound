package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/auth"
	"github.com/bifrost0x/snaphound/internal/store"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)

// dummyHash keeps the cost of a login attempt the same whether or not the
// user exists.
var dummyHash, _ = auth.HashPassword("snaphound-placeholder-password")

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func totpContext(userID int64) string { return "totp:" + strconv.FormatInt(userID, 10) }

// secondFactor checks a code of the user's authenticator app and uses it up.
func (s *Server) secondFactor(r *http.Request, u store.User, code string) (bool, error) {
	secret, err := s.Svc.Box.Open(u.TOTP, totpContext(u.ID))
	if err != nil {
		return false, fmt.Errorf("open second factor of %s: %w", u.Username, err)
	}
	step := auth.TOTPStep(secret, code, time.Now(), u.TOTPStep)
	if step == 0 {
		return false, nil
	}
	return s.Store.UseTOTPStep(r.Context(), u.ID, step)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u store.User) (string, error) {
	token, err := auth.NewToken("")
	if err != nil {
		return "", err
	}
	csrf, err := auth.NewToken("")
	if err != nil {
		return "", err
	}
	if err := s.Store.CreateSession(r.Context(), auth.HashToken(token), u.ID, csrf, sessionTTL,
		s.clientIP(r), r.UserAgent()); err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: s.opt.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
	return csrf, nil
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.opt.SecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

type sessionView struct {
	User    store.User `json:"user"`
	CSRF    string     `json:"csrf"`
	Version string     `json:"version"`
	// RequireSecondFactor is the rule for everybody, MustSetSecondFactor
	// that this user has to set one up before anything else.
	RequireSecondFactor bool `json:"require_second_factor"`
	MustSetSecondFactor bool `json:"must_set_second_factor"`
}

// sessionOf describes a session that was just opened or looked up.
func (s *Server) sessionOf(r *http.Request, u store.User, csrf string) (sessionView, error) {
	v, err := s.Store.Setting(r.Context(), requireFactorSetting)
	required := v == "1"
	return sessionView{User: u, CSRF: csrf, Version: s.opt.Version,
		RequireSecondFactor: required, MustSetSecondFactor: required && !u.SecondFactor}, err
}

func (s *Server) setFactorPolicy(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Required bool `json:"required"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	// Otherwise a click would shut out an administrator who has no authenticator app at hand.
	if in.Required && !p.secondFactor {
		return bad("set up your own second factor first")
	}
	value, detail := "", "optional"
	if in.Required {
		value, detail = "1", "required"
	}
	if err := s.Store.SetSetting(r.Context(), requireFactorSetting, value); err != nil {
		return err
	}
	s.audit(r, p, "second_factor.policy", "", detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

// setupState tells the interface whether the first administrator still has
// to be created.
func (s *Server) setupState(w http.ResponseWriter, r *http.Request) error {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		return err
	}
	state := map[string]any{"needed": n == 0, "version": s.opt.Version}
	if n == 0 {
		// Enough to show the command that prints the setup code. Nothing of
		// it is told once the administrator exists.
		host, _ := os.Hostname()
		state["in_container"] = inContainer()
		state["container"] = containerID(inContainer(), host)
	}
	s.writeJSON(w, http.StatusOK, state)
	return nil
}

func inContainer() bool {
	for _, mark := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(mark); err == nil {
			return true
		}
	}
	return false
}

var shortID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// containerID is the host name where it is the short ID Docker and Podman
// give a container by default. Any other host name says nothing about how
// the container is called on its host, so it is not passed on.
func containerID(contained bool, hostname string) string {
	if contained && shortID.MatchString(hostname) {
		return hostname
	}
	return ""
}

// setup creates the first administrator. It works exactly once.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		credentials
		Code string `json:"code"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if n, err := s.Store.CountUsers(r.Context()); err != nil {
		return err
	} else if n > 0 {
		return &httpError{http.StatusConflict, "setup has already been completed"}
	}
	key := s.limitKey(r)
	if wait := s.logins.take(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		return &httpError{http.StatusTooManyRequests, "too many failed attempts; try again later"}
	}
	if !auth.SetupCodeMatches(s.opt.SetupCode, in.Code) {
		return &httpError{http.StatusForbidden, "wrong setup code; every start of Snaphound makes a new one"}
	}
	s.logins.refund(key)
	if !usernameRe.MatchString(in.Username) {
		return bad("the user name may contain letters, digits, dot, dash and underscore (2 to 64 characters)")
	}
	if err := auth.CheckPassword(in.Password); err != nil {
		return bad("%s", err.Error())
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	u, err := s.Store.CreateFirstUser(r.Context(), in.Username, hash)
	if errors.Is(err, store.ErrConflict) {
		return &httpError{http.StatusConflict, "setup has already been completed"}
	}
	if err != nil {
		return err
	}
	s.audit(r, &principal{Name: u.Username}, "setup", "user:"+u.Username, "first administrator created")
	if s.opt.SetupDone != nil {
		s.opt.SetupDone()
	}
	csrf, err := s.startSession(w, r, u)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, sessionView{User: u, CSRF: csrf, Version: s.opt.Version})
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		credentials
		Code string `json:"code"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	ip := s.limitKey(r)
	name := strings.ToLower(in.Username)
	if len(name) > 64 {
		name = name[:64]
	}
	if wait := s.logins.take(ip, "user:"+name); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		return &httpError{http.StatusTooManyRequests, "too many failed sign-in attempts; try again later"}
	}
	u, err := s.Store.UserByName(r.Context(), in.Username)
	found := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	hash := dummyHash
	if found {
		hash = u.PasswordHash
	}
	ok, verr := auth.VerifyPassword(hash, in.Password)
	if verr != nil {
		s.Log.Error("verify password", "user", in.Username, "error", verr)
	}
	if !found || !ok || u.Disabled {
		s.audit(r, nil, "login.failed", "user:"+name, "")
		return &httpError{http.StatusUnauthorized, "wrong user name or password"}
	}
	if u.SecondFactor {
		if in.Code == "" {
			// Asking for the code is not an attempt. Wrong codes are: they
			// count against the same limit as wrong passwords.
			s.logins.refund(ip)
			s.logins.refund("user:" + name)
			s.writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "enter the code from your authenticator app", "second_factor": true})
			return nil
		}
		ok, err := s.secondFactor(r, u, in.Code)
		if err != nil {
			return err
		}
		if !ok {
			s.audit(r, nil, "login.failed", "user:"+name, "wrong code")
			s.writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "wrong code; wait for the next one if you used this one already", "second_factor": true})
			return nil
		}
	}
	s.logins.reset("user:" + name)
	s.logins.refund(ip)
	csrf, err := s.startSession(w, r, u)
	if err != nil {
		return err
	}
	s.audit(r, &principal{Name: u.Username}, "login", "user:"+u.Username, "")
	view, err := s.sessionOf(r, u, csrf)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, view)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, p *principal) error {
	if p.sessionHash != nil {
		if err := s.Store.DeleteSession(r.Context(), p.sessionHash); err != nil {
			return err
		}
	}
	s.clearCookie(w)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) session(w http.ResponseWriter, r *http.Request, p *principal) error {
	if p.viaToken {
		s.writeJSON(w, http.StatusOK, sessionView{
			User: store.User{Username: p.Name, Role: p.Role}, Version: s.opt.Version})
		return nil
	}
	u, err := s.Store.User(r.Context(), p.UserID)
	if err != nil {
		return err
	}
	view, err := s.sessionOf(r, u, p.csrf)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, view)
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, p *principal) error {
	if p.viaToken {
		return bad("API tokens have no password")
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	key := "pw:" + strconv.FormatInt(p.UserID, 10)
	if s.logins.take(key) > 0 {
		return &httpError{http.StatusTooManyRequests, "too many failed attempts; try again later"}
	}
	u, err := s.Store.User(r.Context(), p.UserID)
	if err != nil {
		return err
	}
	if ok, _ := auth.VerifyPassword(u.PasswordHash, in.Current); !ok {
		return bad("the current password is wrong")
	}
	s.logins.reset(key)
	if err := auth.CheckPassword(in.New); err != nil {
		return bad("%s", err.Error())
	}
	hash, err := auth.HashPassword(in.New)
	if err != nil {
		return err
	}
	// Every other session of the user ends.
	if err := s.Store.SetPassword(r.Context(), u.ID, hash, p.sessionHash); err != nil {
		return err
	}
	s.audit(r, p, "password.change", "user:"+u.Username, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

// confirmPassword checks the password of the signed-in user before a change
// to how they sign in, with the limit of the password change.
func (s *Server) confirmPassword(r *http.Request, p *principal, password string) (store.User, error) {
	if p.viaToken {
		return store.User{}, bad("API tokens have no second factor")
	}
	key := "pw:" + strconv.FormatInt(p.UserID, 10)
	if s.logins.take(key) > 0 {
		return store.User{}, &httpError{http.StatusTooManyRequests, "too many failed attempts; try again later"}
	}
	u, err := s.Store.User(r.Context(), p.UserID)
	if err != nil {
		return store.User{}, err
	}
	if ok, _ := auth.VerifyPassword(u.PasswordHash, password); !ok {
		return store.User{}, bad("the password is wrong")
	}
	s.logins.reset(key)
	return u, nil
}

// startTOTP makes the secret of a second factor and shows it once. It counts
// for the sign-in only after confirmTOTP saw a code made from it.
func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	u, err := s.confirmPassword(r, p, in.Password)
	if err != nil {
		return err
	}
	if u.SecondFactor {
		return bad("the second factor is on already; turn it off first")
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return err
	}
	sealed, err := s.Svc.Box.Seal(secret, totpContext(u.ID))
	if err != nil {
		return err
	}
	if err := s.Store.SetTOTP(r.Context(), u.ID, sealed, false); err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]string{
		"secret": auth.TOTPText(secret), "link": auth.TOTPLink(secret, u.Username)})
	return nil
}

func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if p.viaToken {
		return bad("API tokens have no second factor")
	}
	key := "pw:" + strconv.FormatInt(p.UserID, 10)
	if s.logins.take(key) > 0 {
		return &httpError{http.StatusTooManyRequests, "too many failed attempts; try again later"}
	}
	u, err := s.Store.User(r.Context(), p.UserID)
	if err != nil {
		return err
	}
	if u.TOTP == nil || u.SecondFactor {
		return bad("there is no second factor waiting for its first code")
	}
	ok, err := s.secondFactor(r, u, in.Code)
	if err != nil {
		return err
	}
	if !ok {
		return bad("wrong code; check the clock of your phone and try the next one")
	}
	s.logins.reset(key)
	// A session somebody else holds was opened with the password alone.
	if err := s.Store.EndOtherSessions(r.Context(), u.ID, p.sessionHash); err != nil {
		return err
	}
	s.audit(r, p, "second_factor.on", "user:"+u.Username, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) removeTOTP(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	u, err := s.confirmPassword(r, p, in.Password)
	if err != nil {
		return err
	}
	if err := s.Store.SetTOTP(r.Context(), u.ID, nil, false); err != nil {
		return err
	}
	s.audit(r, p, "second_factor.off", "user:"+u.Username, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ *principal) error {
	users, err := s.Store.Users(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, users)
	return nil
}

func validRole(role string) bool { return role == store.RoleAdmin || role == store.RoleViewer }

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		credentials
		Role string `json:"role"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if !usernameRe.MatchString(in.Username) {
		return bad("the user name may contain letters, digits, dot, dash and underscore (2 to 64 characters)")
	}
	if !validRole(in.Role) {
		return bad("unknown role")
	}
	if err := auth.CheckPassword(in.Password); err != nil {
		return bad("%s", err.Error())
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	u, err := s.Store.CreateUser(r.Context(), in.Username, hash, in.Role)
	if err != nil {
		return err
	}
	s.audit(r, p, "user.create", "user:"+u.Username, "role "+u.Role)
	s.writeJSON(w, http.StatusCreated, u)
	return nil
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Role     string `json:"role"`
		Disabled bool   `json:"disabled"`
		Password string `json:"password"`
		// DropSecondFactor is for a user who lost the phone.
		DropSecondFactor bool `json:"drop_second_factor"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if !validRole(in.Role) {
		return bad("unknown role")
	}
	u, err := s.Store.User(r.Context(), id)
	if err != nil {
		return err
	}
	if in.Password != "" {
		if err := auth.CheckPassword(in.Password); err != nil {
			return bad("%s", err.Error())
		}
	}
	if err := s.Store.UpdateUser(r.Context(), id, in.Role, in.Disabled); err != nil {
		return err
	}
	detail := "role " + in.Role
	if in.Disabled {
		detail += ", disabled"
	}
	if in.Password != "" {
		hash, err := auth.HashPassword(in.Password)
		if err != nil {
			return err
		}
		var keep []byte
		if id == p.UserID {
			keep = p.sessionHash
		}
		if err := s.Store.SetPassword(r.Context(), id, hash, keep); err != nil {
			return err
		}
		detail += ", password reset"
	}
	if in.DropSecondFactor {
		if err := s.Store.SetTOTP(r.Context(), id, nil, false); err != nil {
			return err
		}
		detail += ", second factor removed"
	}
	s.audit(r, p, "user.update", "user:"+u.Username, detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if id == p.UserID {
		return bad("you cannot delete your own account")
	}
	u, err := s.Store.User(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteUser(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "user.delete", "user:"+u.Username, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, _ *principal) error {
	tokens, err := s.Store.APITokens(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, tokens)
	return nil
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return bad("a name of up to 64 characters is required")
	}
	if !validRole(in.Role) {
		return bad("unknown role")
	}
	if p.viaToken {
		// A token ends with the account that made it, and this one has none.
		return &httpError{http.StatusForbidden, "a token cannot create another one; sign in to do it"}
	}
	token, err := auth.NewToken(tokenPrefix)
	if err != nil {
		return err
	}
	t, err := s.Store.CreateAPIToken(r.Context(), in.Name, auth.HashToken(token), in.Role, p.UserID)
	if err != nil {
		return err
	}
	s.audit(r, p, "token.create", "token:"+t.Name, "role "+t.Role)
	// The token itself is shown once and never stored.
	s.writeJSON(w, http.StatusCreated, struct {
		store.APIToken
		Token string `json:"token"`
	}{t, token})
	return nil
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteAPIToken(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "token.delete", "token:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request, _ *principal) error {
	entries, err := s.Store.AuditLog(r.Context(), page(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, entries)
	return nil
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Store.CountUsers(r.Context()); err != nil {
		s.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"})
		return nil
	}
	// The virus scanner of compose.yaml reads its switch here.
	clam := "off"
	if on, err := s.Svc.ClamOn(r.Context()); err == nil && on {
		clam = "on"
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "uptime_sec": int(time.Since(s.started).Seconds()), "clamav": clam})
	return nil
}
