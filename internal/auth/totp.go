package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 as authenticator apps implement it
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriod = 30

var totpText = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns the shared secret of a second factor.
func NewTOTPSecret() ([]byte, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// TOTPText is the secret as it is typed into an authenticator app.
func TOTPText(secret []byte) string { return totpText.EncodeToString(secret) }

// TOTPLink is the address an authenticator app opens to add the account.
func TOTPLink(secret []byte, account string) string {
	q := url.Values{"secret": {TOTPText(secret)}, "issuer": {"Snaphound"}}
	return "otpauth://totp/" + url.PathEscape("Snaphound:"+account) + "?" + q.Encode()
}

// TOTPCode is the code an authenticator app shows at this time.
func TOTPCode(secret []byte, at time.Time) string { return totpCode(secret, at.Unix()/totpPeriod) }

// totpCode is the six-digit code of RFC 6238 for one period of 30 seconds.
func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[at:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

// TOTPStep returns the period that code belongs to, or 0 if it is not a code
// of now. The period before and the one after count too, for clocks that
// differ and codes typed slowly. A period at or before after is refused: a
// code works once.
func TOTPStep(secret []byte, code string, now time.Time, after int64) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0
	}
	current := now.Unix() / totpPeriod
	var found int64
	for step := current - 1; step <= current+1; step++ {
		// Every candidate is compared, so that the time says nothing.
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 && step > after {
			found = step
		}
	}
	return found
}
