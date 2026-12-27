package analyze

import (
	"bytes"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strings"
)

// Sensitive data categories. Counts are reported, and for the first hit of a
// category a short excerpt that shows where it stands. The value itself is
// never retained: Excerpt masks it and everything near it that could be one.
const (
	SensPrivateKey = "private_key"
	SensAWSKey     = "aws_access_key"
	SensGitHub     = "github_token"
	SensSlack      = "slack_token"
	SensIBAN       = "iban"
	SensCard       = "payment_card"
)

var (
	// The line that announces a key counts only with a key behind it. The line
	// alone also stands in lists of file types and in manuals. The line break
	// may be a written one, as in a key inside JSON.
	rePrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----` +
		`(?:\r?\n|\\+n)(?:[A-Za-z-]+: [^\n\\]*(?:\r?\n|\\+n))*(?:\r?\n|\\+n)?[A-Za-z0-9+/=]{32,}`)
	reAWSKey = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHub = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`)
	reSlack  = regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)
	reIBAN   = regexp.MustCompile(`^[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)
	reCard   = regexp.MustCompile(`^(?:[0-9][ -]?){12,18}[0-9]\b`)
)

// The longest matches of reIBAN and reCard, and one byte for the word boundary.
const (
	maxIBAN = 4 + 7*5 + 5 + 1
	maxCard = 18*2 + 1 + 1
)

// The files people write and edit by hand: notes, tables, configuration, data
// and scripts. Sensitive data is looked for in these alone. Everything else
// that happens to be text, such as fonts, drawings, logs and the resources of
// programs, holds long runs of digits that pass for card numbers.
var sensitiveExts = extSet(
	"txt text md markdown rst adoc org rtf tex csv tsv eml vcf html htm " +
		"docx docm dotx dotm xlsx xlsm xltx pptx pptm ppsx potx odt ods odp pdf doc xls ppt " +
		"json jsonc json5 yaml yml toml ini cfg conf cnf config properties env xml plist tf tfvars tfstate sql ldif reg " +
		"pem key ppk asc p8 pk8 ovpn netrc npmrc pypirc pgpass " +
		"sh bash zsh fish ps1 psm1 bat cmd py rb pl php js mjs cjs ts jsx tsx go java kt cs c h cpp rs swift lua r groovy gradle")

func extSet(list string) map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Fields(list) {
		out[e] = true
	}
	return out
}

// SensitiveIn tells what is looked for in a file of that name: keys and
// tokens, and numbers of accounts and cards. A file without an extension, or
// one whose name begins with a dot, is where keys and tokens are kept:
// id_ed25519, .env, .netrc. Numbers are looked for only where the extension
// says that people write the file.
func SensitiveIn(name string) (secrets, numbers bool) {
	base := name[strings.LastIndexAny(name, "/\\")+1:]
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 {
		return true, false
	}
	if sensitiveExts[strings.ToLower(base[dot+1:])] {
		return true, true
	}
	// .env.local, .npmrc.bak
	return base[0] == '.', false
}

// TopCategory names the category with the most hits, by which a finding is
// called.
func TopCategory(counts map[string]int) string {
	top := ""
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		if top == "" || counts[k] > counts[top] {
			top = k
		}
	}
	return top
}

// StillSensitive tells which of the categories found earlier in a file would
// still be reported, without reading the file again: by its name, and for a
// private key by the excerpt, which shows whether a key followed the line that
// announces one.
func StillSensitive(name string, counts map[string]int, excerpt string) map[string]int {
	secrets, numbers := SensitiveIn(name)
	out := map[string]int{}
	for category, n := range counts {
		switch category {
		case SensIBAN, SensCard:
			if numbers {
				out[category] = n
			}
		default:
			if secrets {
				out[category] = n
			}
		}
	}
	if _, rest, ok := strings.Cut(excerpt, "PRIVATE KEY"); ok {
		if _, rest, ok = strings.Cut(rest, "-----"); ok {
			// Behind a key the line ends, or a written line break follows.
			if rest = strings.TrimSpace(rest); rest != "" && rest[0] != '\\' {
				delete(out, SensPrivateKey)
			}
		}
	}
	return out
}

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
	eachMatch(text, reIBAN, maxIBAN, startsIBAN, func(_ int, m []byte) bool {
		if validIBAN(string(m)) {
			ibans++
		}
		return true
	})
	eachMatch(text, reCard, maxCard, startsCard, func(_ int, m []byte) bool {
		if validCard(m) {
			cards++
		}
		return true
	})
	add(SensIBAN, ibans)
	add(SensCard, cards)

	if len(out) == 0 {
		return nil
	}
	return out
}

// eachMatch calls fn with the position of every match of an anchored
// expression that begins at a word boundary, until fn returns false. Matches
// do not overlap and are at most limit-1 bytes long. starts rules out most
// positions cheaply.
func eachMatch(text []byte, re *regexp.Regexp, limit int, starts func([]byte) bool, fn func(at int, m []byte) bool) {
	for i := 0; i < len(text); i++ {
		if i > 0 && isWord(text[i-1]) || !starts(text[i:]) {
			continue
		}
		if m := re.Find(text[i:min(i+limit, len(text))]); m != nil {
			if !fn(i, m) {
				return
			}
			i += len(m) - 1
		}
	}
}

// excerptAround is how much of the line is kept on each side of a hit.
const excerptAround = 48

// Excerpt shows where the first hit of a category stands in text, so that a
// reader can tell a card number in a letter from a constant in a script. Of
// the hit only the ends are left that say nothing: the last four digits of a
// card, country and last four characters of an IBAN, the first four
// characters of a token. Around it all digits are masked and every long run of
// characters a secret could be made of is cut, because the neighbours of a
// number in a list are numbers of the same kind.
func Excerpt(text []byte, category string) string {
	from, to := -1, -1
	first := func(valid func([]byte) bool) func(int, []byte) bool {
		return func(at int, m []byte) bool {
			if !valid(m) {
				return true
			}
			from, to = at, at+len(m)
			return false
		}
	}
	keep := func(m []byte) string { return string(m[:min(4, len(m))]) + "…" }
	switch category {
	case SensIBAN:
		eachMatch(text, reIBAN, maxIBAN, startsIBAN, first(func(m []byte) bool { return validIBAN(string(m)) }))
		keep = func(m []byte) string { return maskMiddle(m, 4, 4) }
	case SensCard:
		eachMatch(text, reCard, maxCard, startsCard, first(validCard))
		keep = func(m []byte) string { return maskMiddle(m, 0, 4) }
	default:
		re := map[string]*regexp.Regexp{SensPrivateKey: rePrivateKey, SensAWSKey: reAWSKey, SensGitHub: reGitHub, SensSlack: reSlack}[category]
		if re == nil {
			return ""
		}
		if loc := re.FindIndex(text); loc != nil {
			from, to = loc[0], loc[1]
		}
		if category == SensPrivateKey && from >= 0 {
			// The line that announces a key is not one; the key behind it is
			// masked like everything else near the hit.
			to = from + 5 + bytes.Index(text[from+5:to], []byte("-----")) + 5
			keep = func(m []byte) string { return string(m) }
		}
	}
	if from < 0 {
		return ""
	}
	before, after := text[max(0, from-excerptAround):from], text[to:min(len(text), to+excerptAround)]
	if i := bytes.LastIndexAny(before, "\r\n"); i >= 0 {
		before = before[i+1:]
	}
	if i := bytes.IndexAny(after, "\r\n"); i >= 0 {
		after = after[:i]
	}
	return strings.TrimSpace(maskNear(before) + keep(text[from:to]) + maskNear(after))
}

// maskMiddle keeps the first head and the last tail letters and digits of a
// value and its separators.
func maskMiddle(m []byte, head, tail int) string {
	total := 0
	for _, c := range m {
		if isWord(c) {
			total++
		}
	}
	var b strings.Builder
	seen := 0
	for _, c := range m {
		switch {
		case !isWord(c):
			b.WriteByte(c)
		case seen < head || seen >= total-tail:
			b.WriteByte(c)
			seen++
		default:
			b.WriteRune('•')
			seen++
		}
	}
	return b.String()
}

// maskNear makes the surroundings of a hit harmless: no digit stays, a run of
// more than 16 characters from the alphabet of keys and tokens is cut after
// four, and what is not printable text is dropped.
func maskNear(b []byte) string {
	text := []rune(strings.ToValidUTF8(string(b), ""))
	token := func(r rune) bool { return r < 128 && (isWord(byte(r)) || strings.ContainsRune("+/=-", r)) }
	var out strings.Builder
	for i := 0; i < len(text); {
		end := i
		for end < len(text) && token(text[end]) {
			end++
		}
		shown := max(end, i+1) // one character that belongs to no run
		if end-i > 16 {
			shown = i + 4
		}
		for _, r := range text[i:shown] {
			switch {
			case r >= '0' && r <= '9':
				out.WriteRune('•')
			case r == '\t':
				out.WriteByte(' ')
			case r < 32 || r == 127:
			default:
				out.WriteRune(r)
			}
		}
		if end-i > 16 {
			out.WriteRune('…')
		}
		i = max(end, i+1)
	}
	return out.String()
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
