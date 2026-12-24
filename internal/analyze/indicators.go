package analyze

import (
	"path"
	"regexp"
	"strings"
)

// ransomExts are extensions appended by ransomware families. Extensions that
// are also used by legitimate software (.enc, .djvu, .java, .lock) are left
// out on purpose: a hit here should be worth a human's attention.
var ransomExts = map[string]struct{}{}

func init() {
	for _, e := range strings.Fields(`
		lockbit locked locky zepto odin osiris thor aesir zzzzz cerber cerber2 cerber3
		crypt crypted cryp1 crypz cryptolocker cryptowall crypto encrypted enc1 encrypt
		wncry wnry wcry wncryt wncrypt ryk ryuk conti akira blackcat alphv hive phobos
		dharma wallet arena makop medusa babuk royal play blackbasta basta clop cl0p
		revil sodinokibi maze egregor netwalker ragnar ragnarok darkside blackmatter
		avoslocker cuba quantum lorenz rhysida trigona cactus bianlian nokoyawa
		stop puma pumax pumas tro rumba tfude djvuq djvur djvut
		globe purge xtbl cesar cezar onion fucked rdm rrk micro mp3enc vvv ccc
		ecc ezz exx xxx ttt abc aaa zzz xyz_locked nm4 kraken darkness payms p5tkjw
		8base faust eking elbie devos harma bip combo gamma adobe_enc btc_locked
		herbst pay2key fonix mallox malox xollam fargo target777 bozon elpaco
		lock64 atomsilo lilith snatch mount_locker cryptomix azov rorschach
	`) {
		ransomExts[e] = struct{}{}
	}
}

// IsRansomExt reports whether the file name ends in an extension known to be
// appended by ransomware.
func IsRansomExt(name string) bool {
	_, ok := ransomExts[Ext(name)]
	return ok
}

var ransomNote = regexp.MustCompile(`(?i)^(` +
	`(how[ _-]?to[ _-]?)?(decrypt|recover|restore|unlock|back)[ _-]?(your[ _-]?)?(my[ _-]?)?(files?|data)?[ _-]?(instructions?|info|help|readme)?` +
	`|!*_*read[ _-]?me[ _-]?(now|please|for[ _-]?decrypt|to[ _-]?restore|[ _-]?!+)` +
	`|_readme|!readme!|readme_for_decrypt|read_it|read_me_now` +
	`|restore[ _-]?(my[ _-]?)?files.*` +
	`|help[ _-]?(decrypt|restore|recover).*` +
	`|.*decrypt[ _-]?instructions?.*` +
	`|.*ransom(e)?[ _-]?note.*` +
	`|your[ _-]?files[ _-]?are[ _-]?(encrypted|locked).*` +
	`|@please_read_me@|@wanadecryptor@|!!!.*recover.*!!!` +
	`|[a-z0-9]{5,9}-readme` +
	`)\.(txt|html?|hta|rtf|url)$`)

// IsRansomNote reports whether the base name matches a known ransom note
// naming pattern.
func IsRansomNote(name string) bool {
	base := path.Base(name)
	switch strings.ToLower(strings.TrimSuffix(base, path.Ext(base))) {
	case "decrypt", "restore", "recover", "unlock", "back":
		return false // too generic to be a signal on their own
	}
	return ransomNote.MatchString(base)
}

// AppendedExt reports whether newPath is oldPath with one extra extension
// appended ("report.docx" -> "report.docx.akira") and returns that extension.
func AppendedExt(oldPath, newPath string) (string, bool) {
	if len(newPath) <= len(oldPath)+1 || !strings.HasPrefix(newPath, oldPath) {
		return "", false
	}
	rest := newPath[len(oldPath):]
	if rest[0] != '.' || strings.ContainsAny(rest[1:], "/") {
		return "", false
	}
	return strings.ToLower(rest[1:]), true
}
