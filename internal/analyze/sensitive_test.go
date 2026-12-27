package analyze

import (
	"maps"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

// plainSensitive applies every expression to the whole text. FindSensitive
// must count the same.
func plainSensitive(text []byte) map[string]int {
	out := map[string]int{}
	for k, re := range map[string]*regexp.Regexp{SensPrivateKey: rePrivateKey, SensAWSKey: reAWSKey,
		SensGitHub: reGitHub, SensSlack: reSlack} {
		out[k] = len(re.FindAllIndex(text, -1))
	}
	for _, m := range regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`).FindAll(text, -1) {
		if validIBAN(string(m)) {
			out[SensIBAN]++
		}
	}
	for _, m := range regexp.MustCompile(`\b(?:[0-9][ -]?){12,18}[0-9]\b`).FindAll(text, -1) {
		if validCard(m) {
			out[SensCard]++
		}
	}
	maps.DeleteFunc(out, func(_ string, n int) bool { return n == 0 })
	return out
}

var sensitiveParts = []string{
	"DE89370400440532013000", "DE89 3704 0044 0532 0130 00", "GB82WEST12345698765432", "NO9386011117947", "DE00", "AT",
	"4111111111111111", "4111 1111 1111 1111", "5500-0000-0000-0004", "340000000000009", "1", "42", "-", " ", "  ", "\n", "_", "x", "\u00e4",
	"\xff", "AKIAIOSFODNN7EXAMPLE", "ASIA", "ghp_" + strings.Repeat("a", 36), "github_pat_" + strings.Repeat("b", 60),
	"xoxb-1234567890-abc", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "ABCD", "0",
	strings.Repeat("Qk", 16), "Comment: x", `\n`,
}

func FuzzSensitive(f *testing.F) {
	for seed := range 300 {
		rnd := rand.New(rand.NewPCG(uint64(seed), 0))
		var b strings.Builder
		for range 1 + rnd.IntN(30) {
			b.WriteString(sensitiveParts[rnd.IntN(len(sensitiveParts))])
		}
		f.Add([]byte(b.String()))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		got, want := FindSensitive(text), plainSensitive(text)
		if !maps.Equal(got, want) {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	})
}

func BenchmarkSensitive(b *testing.B) {
	text := []byte(strings.Repeat("2026-12-24 23:41:04 INFO request id=8f3a91c2 took 184 ms, user 1042 from 192.168.1.20\n", 3000))
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		FindSensitive(text)
	}
}

func BenchmarkSensitivePlain(b *testing.B) {
	text := []byte(strings.Repeat("2026-12-24 23:41:04 INFO request id=8f3a91c2 took 184 ms, user 1042 from 192.168.1.20\n", 3000))
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		plainSensitive(text)
	}
}

func TestExcerptShowsThePlaceAndNotTheValue(t *testing.T) {
	secret := "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"
	body := strings.Repeat("Qk", 20) // stands for the lines of a key, which the check for secrets would take for one
	for _, c := range []struct {
		category, text, want string
		gone                 []string
	}{
		{SensCard, "name;card\nJane Roe;4111 1111 1111 1111;5500005555555559;exp 12/29\nnext line",
			"Jane Roe;•••• •••• •••• 1111;••••••••••••••••;exp ••/••", []string{"4111 1111", "5500005555555559"}},
		{SensCard, "var a=[1,2,3],e=4111111111111111,t=function(n){return n*2}",
			"var a=[•,•,•],e=••••••••••••1111,t=function(n){return n*•}", []string{"411111111111"}},
		{SensIBAN, "Please pay to DE89 3704 0044 0532 0130 00 by Friday, ref 20261226",
			"Please pay to DE89 •••• •••• •••• ••30 00 by Friday, ref ••••••••", []string{"3704 0044"}},
		{SensAWSKey, "id,secret\nAKIAIOSFODNN7EXAMPLE," + secret + "\n", "AKIA…,wJal…", []string{"IOSFODNN7", secret[4:]}},
		{SensGitHub, "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789 # ci", "token: ghp_… # ci", []string{"abcdefgh"}},
		{SensPrivateKey, `{"key":"-----BEGIN PRIVATE KEY-----\\n` + body + `"}`,
			`{"key":"-----BEGIN PRIVATE KEY-----\\nQkQ…"}`, []string{body[:8]}},
		{SensCard, "nothing here", "", nil},
		{"unknown", "4111 1111 1111 1111", "", nil},
	} {
		got := Excerpt([]byte(c.text), c.category)
		if got != c.want {
			t.Errorf("%s in %q:\n got %q\nwant %q", c.category, c.text, got, c.want)
		}
		for _, part := range c.gone {
			if strings.Contains(got, part) {
				t.Errorf("%s: the excerpt %q still holds %q", c.category, got, part)
			}
		}
	}
	// Neither side is longer than what is kept of a line.
	long := strings.Repeat("word ", 100)
	if got := Excerpt([]byte(long+"4111 1111 1111 1111 "+long), SensCard); len([]rune(got)) > 2*excerptAround+19 {
		t.Errorf("the excerpt has %d characters", len([]rune(got)))
	}
}
