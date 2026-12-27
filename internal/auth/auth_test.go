package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("unexpected format: %s", h)
	}
	if ok, err := VerifyPassword(h, "correct horse battery"); err != nil || !ok {
		t.Fatalf("right password rejected: %v %v", ok, err)
	}
	if ok, _ := VerifyPassword(h, "correct horse batterz"); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("two hashes of the same password are identical")
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	for _, h := range []string{
		"", "plain", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=999999999,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=0$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=0,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$",
	} {
		if ok, err := VerifyPassword(h, "whatever-password"); ok || err == nil {
			t.Errorf("%q: ok=%v err=%v", h, ok, err)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if CheckPassword("short") == nil {
		t.Error("short password accepted")
	}
	if CheckPassword(strings.Repeat("a", MaxPasswordLen+1)) == nil {
		t.Error("oversized password accepted")
	}
	if err := CheckPassword("long enough pw"); err != nil {
		t.Error(err)
	}
}

func TestTokens(t *testing.T) {
	a, _ := NewToken("shd_")
	b, _ := NewToken("shd_")
	if a == b || !strings.HasPrefix(a, "shd_") || len(a) < 40 {
		t.Fatalf("bad tokens: %s %s", a, b)
	}
	if string(HashToken(a)) == string(HashToken(b)) {
		t.Fatal("token hashes collide")
	}
}

func TestTOTP(t *testing.T) {
	// The test vectors of RFC 6238 for SHA-1, cut to six digits.
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := totpCode(secret, at/30); got != want {
			t.Errorf("code at %d: %s, want %s", at, got, want)
		}
	}
	now := time.Unix(1111111109, 0)
	step := now.Unix() / 30
	if got := TOTPStep(secret, " 081 804 ", now, 0); got != step {
		t.Errorf("the code of now: step %d, want %d", got, step)
	}
	if got := TOTPStep(secret, "081804", now.Add(30*time.Second), 0); got != step {
		t.Errorf("the code of the period before: %d", got)
	}
	if got := TOTPStep(secret, "081804", now.Add(90*time.Second), 0); got != 0 {
		t.Errorf("an old code was taken: %d", got)
	}
	if got := TOTPStep(secret, "081804", now, step); got != 0 {
		t.Errorf("a code was taken twice: %d", got)
	}
	for _, code := range []string{"", "081805", "81804", "0818040", "abcdef"} {
		if got := TOTPStep(secret, code, now, 0); got != 0 {
			t.Errorf("%q was taken", code)
		}
	}
	s, err := NewTOTPSecret()
	if err != nil || len(s) != 20 || len(TOTPText(s)) != 32 {
		t.Fatalf("secret: %v %v", s, err)
	}
	if link := TOTPLink(secret, "ad min"); link != "otpauth://totp/Snaphound:ad%20min?issuer=Snaphound&secret="+TOTPText(secret) {
		t.Errorf("link: %s", link)
	}
}
