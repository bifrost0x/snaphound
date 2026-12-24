package analyze

import (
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
	reIBAN       = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)
	reCard       = regexp.MustCompile(`\b(?:[0-9][ -]?){12,18}[0-9]\b`)
)

// FindSensitive counts sensitive-data hits per category in text.
func FindSensitive(text []byte) map[string]int {
	out := map[string]int{}
	add := func(k string, n int) {
		if n > 0 {
			out[k] = n
		}
	}
	add(SensPrivateKey, len(rePrivateKey.FindAllIndex(text, -1)))
	add(SensAWSKey, len(reAWSKey.FindAllIndex(text, -1)))
	add(SensGitHub, len(reGitHub.FindAllIndex(text, -1)))
	add(SensSlack, len(reSlack.FindAllIndex(text, -1)))

	n := 0
	for _, m := range reIBAN.FindAll(text, -1) {
		if validIBAN(string(m)) {
			n++
		}
	}
	add(SensIBAN, n)

	n = 0
	for _, m := range reCard.FindAll(text, -1) {
		if validCard(m) {
			n++
		}
	}
	add(SensCard, n)

	if len(out) == 0 {
		return nil
	}
	return out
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
