package store

import (
	"context"
	"database/sql"
	"time"
)

// Roles.
const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"
)

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	Disabled     bool      `json:"disabled"`
	CreatedAt    time.Time `json:"created_at"`
	// TOTP is the sealed secret of the second factor. It counts for the
	// sign-in once SecondFactor is set.
	TOTP         []byte `json:"-"`
	TOTPStep     int64  `json:"-"`
	SecondFactor bool   `json:"second_factor"`
}

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var created int64
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &created, &u.TOTP, &u.TOTPStep, &u.SecondFactor)
	u.CreatedAt = unix(created)
	return u, mapErr(err)
}

const userCols = `id, username, password_hash, role, disabled, created_at, totp, totp_step, totp_on`

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, hash, role string) (User, error) {
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)`,
		username, hash, role, now())
	if err != nil {
		return User{}, mapErr(err)
	}
	id, _ := res.LastInsertId()
	return s.User(ctx, id)
}

// CreateFirstUser creates the initial administrator and fails with
// ErrConflict when any user already exists. The check and the insert share
// one transaction, so two concurrent setup requests cannot both succeed.
func (s *Store) CreateFirstUser(ctx context.Context, username, hash string) (User, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)`,
			username, hash, now())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return User{}, mapErr(err)
	}
	return s.User(ctx, id)
}

func (s *Store) User(ctx context.Context, id int64) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ?`, name))
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUser changes role and disabled state. It refuses to leave the
// installation without an enabled administrator.
func (s *Store) UpdateUser(ctx context.Context, id int64, role string, disabled bool) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, disabled = ? WHERE id = ?`,
			role, b2i(disabled), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
				return err
			}
		}
		return requireAdmin(ctx, tx)
	}))
}

func (s *Store) SetPassword(ctx context.Context, id int64, hash string, keepSession []byte) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM sessions WHERE user_id = ? AND (? OR token_hash <> ?)`, id, keepSession == nil, keepSession)
		return err
	}))
}

// SetTOTP stores the sealed secret of a user's second factor, and whether it
// counts for the sign-in already. A nil secret removes the second factor.
func (s *Store) SetTOTP(ctx context.Context, id int64, sealed []byte, on bool) error {
	res, err := s.w.ExecContext(ctx, `UPDATE users SET totp = ?, totp_on = ?, totp_step = 0 WHERE id = ?`,
		sealed, b2i(on && sealed != nil), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTOTPStep records that a code of this period was taken, and turns the
// second factor on. It reports false if a code of this period or a later one
// was taken before.
func (s *Store) UseTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	res, err := s.w.ExecContext(ctx,
		`UPDATE users SET totp_step = ?, totp_on = 1 WHERE id = ? AND totp IS NOT NULL AND totp_step < ?`, step, id, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// EndOtherSessions signs a user out everywhere but in the session given.
func (s *Store) EndOtherSessions(ctx context.Context, id int64, keep []byte) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?`, id, keep)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return mapErr(s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return requireAdmin(ctx, tx)
	}))
}

// ErrLastAdmin is returned when a change would remove the last enabled
// administrator.
var ErrLastAdmin = errorString("at least one enabled administrator is required")

type errorString string

func (e errorString) Error() string { return string(e) }

func requireAdmin(ctx context.Context, tx *sql.Tx) error {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

type Session struct {
	UserID    int64
	CSRF      string
	ExpiresAt time.Time
	LastSeen  time.Time
}

func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID int64, csrf string, ttl time.Duration, ip, ua string) error {
	n := now()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at, last_seen, ip, user_agent)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tokenHash, userID, csrf, n, n+int64(ttl.Seconds()), n, ip, ua)
	return err
}

// SessionUser resolves a session token hash to its user. Expired sessions
// and sessions of disabled users do not resolve.
func (s *Store) SessionUser(ctx context.Context, tokenHash []byte) (Session, User, error) {
	var se Session
	var u User
	var exp, seen, created int64
	err := s.r.QueryRowContext(ctx,
		`SELECT s.user_id, s.csrf, s.expires_at, s.last_seen,
		        u.id, u.username, u.password_hash, u.role, u.disabled, u.created_at, u.totp_on
		 FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0`,
		tokenHash, now()).Scan(&se.UserID, &se.CSRF, &exp, &seen,
		&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &created, &u.SecondFactor)
	if err != nil {
		return se, u, mapErr(err)
	}
	se.ExpiresAt, se.LastSeen, u.CreatedAt = unix(exp), unix(seen), unix(created)
	return se, u, nil
}

func (s *Store) TouchSession(ctx context.Context, tokenHash []byte) error {
	return s.note(ctx, `UPDATE sessions SET last_seen = ? WHERE token_hash = ?`, now(), tokenHash)
}

// note writes down that a session or a token was used. Taking in a scan of
// millions of files keeps the database for minutes; a request must not wait for
// that, and the next one tries again.
func (s *Store) note(ctx context.Context, query string, args ...any) error {
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	_, err := s.w.ExecContext(short, query, args...)
	if short.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now())
	return err
}

type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (s *Store) CreateAPIToken(ctx context.Context, name string, hash []byte, role string, by int64) (APIToken, error) {
	n := now()
	res, err := s.w.ExecContext(ctx,
		`INSERT INTO api_tokens (name, token_hash, role, created_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, hash, role, by, n)
	if err != nil {
		return APIToken{}, mapErr(err)
	}
	id, _ := res.LastInsertId()
	return APIToken{ID: id, Name: name, Role: role, CreatedAt: unix(n)}, nil
}

func (s *Store) APITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT t.id, t.name, t.role, u.username, t.created_at, t.last_used_at
		 FROM api_tokens t JOIN users u ON u.id = t.created_by ORDER BY t.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Name, &t.Role, &t.CreatedBy, &created, &used); err != nil {
			return nil, err
		}
		t.CreatedAt, t.LastUsedAt = unix(created), nullUnix(used)
		out = append(out, t)
	}
	return out, rows.Err()
}

// APITokenByHash resolves a token and records its use at most once a minute.
// A token has no more rights than its creator has now.
func (s *Store) APITokenByHash(ctx context.Context, hash []byte) (APIToken, error) {
	var t APIToken
	var created int64
	var used sql.NullInt64
	err := s.r.QueryRowContext(ctx,
		`SELECT t.id, t.name, CASE WHEN u.role = 'admin' THEN t.role ELSE u.role END, u.username, t.created_at, t.last_used_at
		 FROM api_tokens t JOIN users u ON u.id = t.created_by AND u.disabled = 0 WHERE t.token_hash = ?`, hash).
		Scan(&t.ID, &t.Name, &t.Role, &t.CreatedBy, &created, &used)
	if err != nil {
		return t, mapErr(err)
	}
	t.CreatedAt, t.LastUsedAt = unix(created), nullUnix(used)
	if n := now(); !used.Valid || n-used.Int64 > 60 {
		_ = s.note(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, n, t.ID)
	}
	return t, nil
}

func (s *Store) DeleteAPIToken(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type AuditEntry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
	IP     string    `json:"ip"`
}

func (s *Store) Audit(ctx context.Context, actor, action, target, detail, ip string) error {
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO audit (at, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		now(), actor, action, target, detail, ip)
	return err
}

func (s *Store) AuditLog(ctx context.Context, p Page) ([]AuditEntry, error) {
	limit, offset := p.norm(100, 500)
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, at, actor, action, target, detail, ip FROM audit ORDER BY id DESC LIMIT ? OFFSET ?`,
		limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.At = unix(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Setting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// Settings returns the settings whose key starts with prefix.
func (s *Store) Settings(ctx context.Context, prefix string) (map[string]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT key, value FROM settings WHERE substr(key, 1, length(?1)) = ?1`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.w.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}
