package analyze

import (
	"bytes"
	"math/big"
	"regexp"
	"strings"
)

// Sensitive data categories. Only counts are ever reported; matched text is
// never retained.
const (
	SensPrivateKey = "private_key"
	SensAWSKey     = "aws_access_key"
	SensGitHub     = "github_token"
	SensSlack      = "slack_token"
	SensIBAN       = "iban"
	SensCard       = "payment_card"
)

var (
	rePrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
	reAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHub     = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`)
	reSlack      = regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)
	reIBAN       = regexp.MustCompile(`^[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)
	reCard       = regexp.MustCompile(`^(?:[0-9][ -]?){12,18}[0-9]\b`)
)

// The longest matches of reIBAN and reCard, and one byte for the word boundary.
const (
	maxIBAN = 4 + 7*5 + 5 + 1
	maxCard = 18*2 + 1 + 1
)

// FindSensitive counts sensitive-data hits per category in text. It runs over
// the start of every text file, so the expressions are applied only where the
// text allows a match at all.
func FindSensitive(text []byte) map[string]int {
	out := map[string]int{}
	add := func(k string, n int) {
		if n > 0 {
			out[k] = n
		}
	}
	count := func(k string, re *regexp.Regexp, needs ...string) {
		for _, s := range needs {
			if bytes.Contains(text, []byte(s)) {
				add(k, len(re.FindAllIndex(text, -1)))
				return
			}
		}
	}
	count(SensPrivateKey, rePrivateKey, "PRIVATE KEY")
	count(SensAWSKey, reAWSKey, "AKIA", "ASIA")
	count(SensGitHub, reGitHub, "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
	count(SensSlack, reSlack, "xox")

	ibans, cards := 0, 0
	eachMatch(text, reIBAN, maxIBAN, startsIBAN, func(m []byte) {
		if validIBAN(string(m)) {
			ibans++
		}
	})
	eachMatch(text, reCard, maxCard, startsCard, func(m []byte) {
		if validCard(m) {
			cards++
		}
	})
	add(SensIBAN, ibans)
	add(SensCard, cards)

	if len(out) == 0 {
		return nil
	}
	return out
}

// eachMatch calls fn for every match of an anchored expression that begins at
// a word boundary. Matches do not overlap and are at most limit-1 bytes long.
// starts rules out most positions cheaply.
func eachMatch(text []byte, re *regexp.Regexp, limit int, starts func([]byte) bool, fn func([]byte)) {
	for i := 0; i < len(text); i++ {
		if i > 0 && isWord(text[i-1]) || !starts(text[i:]) {
			continue
		}
		if m := re.Find(text[i:min(i+limit, len(text))]); m != nil {
			fn(m)
			i += len(m) - 1
		}
	}
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func startsIBAN(b []byte) bool {
	return len(b) >= 12 && b[0] >= 'A' && b[0] <= 'Z' && b[1] >= 'A' && b[1] <= 'Z' && isDigit(b[2]) && isDigit(b[3])
}

// startsCard tells whether 13 digits follow with at most one separator
// between them.
func startsCard(b []byte) bool {
	digits := 0
	for i := 0; i < len(b) && isDigit(b[i]); i++ {
		if digits++; digits == 13 {
			return true
		}
		if i+1 < len(b) && (b[i+1] == ' ' || b[i+1] == '-') {
			i++
		}
	}
	return false
}

var ibanLen = map[string]int{
	"AT": 20, "BE": 16, "CH": 21, "CZ": 24, "DE": 22, "DK": 18, "ES": 24, "FI": 18,
	"FR": 27, "GB": 22, "IE": 22, "IT": 27, "LI": 21, "LU": 20, "NL": 18, "NO": 15,
	"PL": 28, "PT": 25, "SE": 24,
}

func validIBAN(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	want, ok := ibanLen[s[:2]]
	if !ok || len(s) != want {
		return false
	}
	var digits strings.Builder
	for _, c := range s[4:] + s[:4] {
		switch {
		case c >= '0' && c <= '9':
			digits.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			digits.WriteString(big.NewInt(int64(c - 'A' + 10)).String())
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(digits.String(), 10)
	if !ok {
		return false
	}
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func validCard(m []byte) bool {
	var d []byte
	for _, c := range m {
		if c >= '0' && c <= '9' {
			d = append(d, c-'0')
		}
	}
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	// Restrict to major issuer prefixes; Luhn alone accepts one in ten
	// arbitrary digit runs.
	switch {
	case d[0] == 4:
	case d[0] == 5 && d[1] >= 1 && d[1] <= 5:
	case d[0] == 2 && d[1] >= 2 && d[1] <= 7:
	case d[0] == 3 && (d[1] == 4 || d[1] == 7):
	case d[0] == 6 && (d[1] == 0 || d[1] == 5):
	default:
		return false
	}
	same := true
	for _, x := range d {
		if x != d[0] {
			same = false
			break
		}
	}
	if same {
		return false
	}
	sum := 0
	double := false
	for i := len(d) - 1; i >= 0; i-- {
		v := int(d[i])
		if double {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
		double = !double
	}
	return sum%10 == 0
}
