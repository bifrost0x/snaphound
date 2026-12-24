package analyze

import (
	"bytes"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

const sniffLen = 512

// Class groups file types by what their entropy is expected to look like.
type Class uint8

const (
	ClassUnknown    Class = iota // no recognisable structure
	ClassText                    // plain text, markup, source
	ClassStructured              // binary with low to medium entropy
	ClassCompressed              // archives and compressed media: high entropy is normal
	ClassEncrypted               // declared encryption containers: high entropy is normal
)

func (c Class) String() string {
	switch c {
	case ClassText:
		return "text"
	case ClassStructured:
		return "structured"
	case ClassCompressed:
		return "compressed"
	case ClassEncrypted:
		return "encrypted"
	}
	return "unknown"
}

// Type is a detected content type.
type Type struct {
	Name  string
	Class Class
}

// ExpectsHighEntropy reports whether high entropy is normal for this type.
func (t Type) ExpectsHighEntropy() bool {
	return t.Class == ClassCompressed || t.Class == ClassEncrypted
}

type signature struct {
	offset int
	magic  []byte
	typ    Type
}

var signatures = []signature{
	{0, []byte("PK\x03\x04"), Type{"zip", ClassCompressed}},
	{0, []byte("PK\x05\x06"), Type{"zip", ClassCompressed}},
	{0, []byte("\x1f\x8b"), Type{"gzip", ClassCompressed}},
	{0, []byte("BZh"), Type{"bzip2", ClassCompressed}},
	{0, []byte("\xfd7zXZ\x00"), Type{"xz", ClassCompressed}},
	{0, []byte("\x28\xb5\x2f\xfd"), Type{"zstd", ClassCompressed}},
	{0, []byte("7z\xbc\xaf\x27\x1c"), Type{"7z", ClassCompressed}},
	{0, []byte("Rar!\x1a\x07"), Type{"rar", ClassCompressed}},
	{0, []byte("\x04\x22\x4d\x18"), Type{"lz4", ClassCompressed}},
	{0, []byte("\x89PNG\r\n\x1a\n"), Type{"png", ClassCompressed}},
	{0, []byte("\xff\xd8\xff"), Type{"jpeg", ClassCompressed}},
	{0, []byte("GIF87a"), Type{"gif", ClassCompressed}},
	{0, []byte("GIF89a"), Type{"gif", ClassCompressed}},
	{8, []byte("WEBP"), Type{"webp", ClassCompressed}},
	{4, []byte("ftyp"), Type{"mp4", ClassCompressed}},
	{0, []byte("\x1a\x45\xdf\xa3"), Type{"matroska", ClassCompressed}},
	{0, []byte("ID3"), Type{"mp3", ClassCompressed}},
	{0, []byte("\xff\xfb"), Type{"mp3", ClassCompressed}},
	{0, []byte("OggS"), Type{"ogg", ClassCompressed}},
	{0, []byte("fLaC"), Type{"flac", ClassCompressed}},
	{0, []byte("%PDF-"), Type{"pdf", ClassCompressed}},
	{0, []byte("wOFF"), Type{"woff", ClassCompressed}},
	{0, []byte("wOF2"), Type{"woff2", ClassCompressed}},
	{0, []byte("QFI\xfb"), Type{"qcow2", ClassStructured}},
	{0, []byte("\x7fELF"), Type{"elf", ClassStructured}},
	{0, []byte("MZ"), Type{"pe", ClassStructured}},
	{0, []byte("\xcf\xfa\xed\xfe"), Type{"macho", ClassStructured}},
	{0, []byte("\xca\xfe\xba\xbe"), Type{"java-class", ClassStructured}},
	{0, []byte("SQLite format 3\x00"), Type{"sqlite", ClassStructured}},
	{0, []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), Type{"ole2", ClassStructured}},
	{0, []byte("RIFF"), Type{"riff", ClassStructured}},
	{0, []byte("BM"), Type{"bmp", ClassStructured}},
	{0, []byte("II*\x00"), Type{"tiff", ClassStructured}},
	{0, []byte("MM\x00*"), Type{"tiff", ClassStructured}},
	{257, []byte("ustar"), Type{"tar", ClassStructured}},
	{0, []byte("LUKS\xba\xbe"), Type{"luks", ClassEncrypted}},
	{0, []byte("age-encryption.org/v1"), Type{"age", ClassEncrypted}},
	{0, []byte("-----BEGIN PGP MESSAGE"), Type{"pgp", ClassEncrypted}},
	{0, []byte("Salted__"), Type{"openssl-enc", ClassEncrypted}},
	{0, []byte("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"), Type{"keepass", ClassEncrypted}},
	{0, []byte("$ANSIBLE_VAULT;"), Type{"ansible-vault", ClassEncrypted}},
}

// Detect classifies content from its leading bytes.
func Detect(head []byte) Type {
	if len(head) == 0 {
		return Type{"empty", ClassStructured}
	}
	for _, s := range signatures {
		end := s.offset + len(s.magic)
		if len(head) >= end && bytes.Equal(head[s.offset:end], s.magic) {
			return s.typ
		}
	}
	sniff := head
	if len(sniff) > sniffLen {
		sniff = sniff[:sniffLen]
	}
	if looksTextual(sniff) {
		return Type{"text", ClassText}
	}
	return Type{"data", ClassUnknown}
}

func looksTextual(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if bytes.HasPrefix(b, []byte("\xff\xfe")) || bytes.HasPrefix(b, []byte("\xfe\xff")) {
		return true // UTF-16 with byte order mark
	}
	// A multi-byte rune may be cut at the sniff boundary; tolerate that.
	for i := 0; i < 3 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x09 || (c > 0x0d && c < 0x20 && c != 0x1b) {
			return false
		}
	}
	return true
}

// expectedByExt maps extensions to the detected type names a healthy file of
// that extension has. A file that carries one of these extensions but shows
// none of the listed types has lost its structure.
var expectedByExt = map[string][]string{
	"docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "odt": {"zip"}, "ods": {"zip"},
	"odp": {"zip"}, "zip": {"zip"}, "jar": {"zip"}, "apk": {"zip"}, "epub": {"zip"},
	"doc": {"ole2"}, "xls": {"ole2"}, "ppt": {"ole2"}, "msg": {"ole2"},
	"pdf": {"pdf"}, "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"},
	"webp": {"webp"}, "bmp": {"bmp"}, "tif": {"tiff"}, "tiff": {"tiff"},
	"mp4": {"mp4"}, "mov": {"mp4"}, "m4a": {"mp4"}, "m4v": {"mp4"}, "heic": {"mp4"},
	"mkv": {"matroska"}, "webm": {"matroska"}, "mp3": {"mp3"}, "ogg": {"ogg"}, "flac": {"flac"},
	"gz": {"gzip"}, "tgz": {"gzip"}, "bz2": {"bzip2"}, "xz": {"xz"}, "zst": {"zstd"},
	"7z": {"7z"}, "rar": {"rar"}, "tar": {"tar"},
	"exe": {"pe"}, "dll": {"pe"}, "sqlite": {"sqlite"}, "sqlite3": {"sqlite"}, "db": {"sqlite", "data", "text"},
	"qcow2": {"qcow2"}, "kdbx": {"keepass"},
	"txt": {"text", "empty"}, "md": {"text", "empty"}, "csv": {"text", "empty"}, "json": {"text", "empty"},
	"xml": {"text", "empty"}, "html": {"text", "empty"}, "htm": {"text", "empty"}, "yaml": {"text", "empty"},
	"yml": {"text", "empty"}, "ini": {"text", "empty"}, "conf": {"text", "empty"}, "log": {"text", "empty"},
	"sql": {"text", "empty"}, "py": {"text", "empty"}, "go": {"text", "empty"}, "js": {"text", "empty"},
	"ts": {"text", "empty"}, "sh": {"text", "empty"}, "php": {"text", "empty"}, "css": {"text", "empty"},
	"svg": {"text", "empty"}, "tex": {"text", "empty"}, "rtf": {"text", "empty"},
}

// Ext returns the lower-case extension of name without the dot.
func Ext(name string) string {
	e := path.Ext(name)
	if e == "" {
		return ""
	}
	return strings.ToLower(e[1:])
}

// Compressed reports whether typ, a detected type name, is the compressed format
// that the extension ext promises.
func Compressed(ext, typ string) bool {
	switch ext {
	case "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "zip":
		return slices.Contains(expectedByExt[ext], typ)
	}
	return ext == "lz4" && typ == "lz4"
}

// TypeMismatch reports whether content of the given type contradicts the
// file's extension. Unknown extensions never mismatch.
func TypeMismatch(name string, t Type) bool {
	want, ok := expectedByExt[Ext(name)]
	if !ok {
		return false
	}
	for _, w := range want {
		if w == t.Name {
			return false
		}
	}
	return true
}
