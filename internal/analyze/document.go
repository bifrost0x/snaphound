package analyze

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"html"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

// Documents are compressed, so their text is not in the bytes that pass by.
// A document is kept whole while it is read, up to docLimit, and its text is
// taken out at the end. Larger ones are not looked into.
const docLimit = 16 << 20

// DocLimit is the size up to which a document is read for its text.
const DocLimit = docLimit

var docExts = extSet("docx docm dotx dotm xlsx xlsm xltx pptx pptm ppsx potx odt ods odp pdf doc xls ppt")

func extOf(name string) string {
	base := name[strings.LastIndexAny(name, `/\`)+1:]
	if dot := strings.LastIndexByte(base, '.'); dot > 0 {
		return strings.ToLower(base[dot+1:])
	}
	return ""
}

// IsDocument tells whether a file of that name is an office document or a
// PDF whose text is read for sensitive data.
func IsDocument(name string) bool { return docExts[extOf(name)] }

// DocumentText returns up to a mebibyte of the text of a document. What
// cannot be read gives no text: an encrypted file, a scan without text, a
// PDF that names its letters by number.
func DocumentText(name string, data []byte) []byte {
	switch extOf(name) {
	case "pdf":
		return pdfText(data)
	case "doc", "xls", "ppt":
		return legacyText(data)
	}
	return officeText(data)
}

// The parts of an office document that hold what was typed.
var officePart = regexp.MustCompile(`^(?:word/(?:document|footnotes|endnotes|header\d*|footer\d*)\.xml|xl/sharedStrings\.xml|` +
	`xl/worksheets/sheet\d+\.xml|ppt/slides/slide\d+\.xml|content\.xml)$`)

var (
	// Where a line ends: paragraphs, cells, rows, breaks and tabs.
	xmlBreak = regexp.MustCompile(`</(?:w:p|a:p|text:p|text:h|si|c|row|table:table-cell)>|<(?:w:br|w:tab|text:line-break|text:tab)\b[^>]*>`)
	xmlTag   = regexp.MustCompile(`<[^>]*>`)
)

func officeText(data []byte) []byte {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []byte
	// Parts without text add nothing to out, and an archive can name one
	// packed part any number of times.
	unpacked := 0
	for _, f := range zr.File {
		if len(out) >= headSize || unpacked >= 16*headSize {
			break
		}
		if !officePart.MatchString(f.Name) {
			continue
		}
		r, err := f.Open()
		if err != nil {
			continue
		}
		// The limit is on what comes out, whatever the archive says its size is.
		part, _ := io.ReadAll(io.LimitReader(r, 4*headSize))
		r.Close()
		unpacked += len(part)
		part = xmlTag.ReplaceAll(xmlBreak.ReplaceAll(part, []byte("\n")), nil)
		out = append(out, html.UnescapeString(string(part))...)
		out = append(out, '\n')
	}
	return out[:min(len(out), headSize)]
}

// pdfMaxObjects bounds the work a PDF can ask for.
const pdfMaxObjects = 50000

type pdfObject struct {
	dict   []byte
	stream []byte // unpacked; nil if it is none or cannot be read
}

// pdfCodes says which characters the codes of a font stand for.
type pdfCodes struct {
	width int // bytes per code
	text  map[uint32]string
}

var (
	pdfObjHead  = regexp.MustCompile(`(\d{1,9})\s+\d+\s+obj\b`)
	pdfToUni    = regexp.MustCompile(`/ToUnicode\s+(\d{1,9})\s+\d+\s+R`)
	pdfNamedRef = regexp.MustCompile(`/([A-Za-z0-9_.+-]+)\s+(\d{1,9})\s+\d+\s+R`)
	pdfPage     = regexp.MustCompile(`/Type\s*/Page\b`)
	pdfContents = regexp.MustCompile(`/Contents\s*(\[[^\]]*\]|\d{1,9}\s+\d+\s+R)`)
	pdfRef      = regexp.MustCompile(`(\d{1,9})\s+\d+\s+R`)
	pdfCount    = regexp.MustCompile(`/N\s+(\d{1,7})`)
	pdfFirst    = regexp.MustCompile(`/First\s+(\d{1,9})`)
	pdfHex      = regexp.MustCompile(`<([0-9A-Fa-f\s]*)>`)
	pdfMapBlock = regexp.MustCompile(`(?s)begin(bfchar|bfrange)(.*?)endbf`)
)

// pdfText reads the text that the pages of a PDF draw. Most programs write
// the letters as numbers of a font and add a table that says which letter a
// number is; the strings of the pages are read through those tables.
func pdfText(data []byte) []byte {
	objs := pdfObjects(data)
	codes := map[int]*pdfCodes{}
	fonts := map[int]*pdfCodes{}
	for id, o := range objs {
		if m := pdfToUni.FindSubmatch(o.dict); m != nil {
			ref := atoi(m[1])
			if codes[ref] == nil {
				codes[ref] = pdfCodeTable(objs[ref].stream)
			}
			fonts[id] = codes[ref]
		}
	}
	// The names by which a dictionary calls fonts, its own and those of the
	// dictionaries it refers to for them.
	// A file may name one large dictionary on every page; the work on names
	// ends where a real document never gets.
	budget := 4 * docLimit
	var namesIn func(dict []byte, depth int, into map[string]*pdfCodes)
	namesIn = func(dict []byte, depth int, into map[string]*pdfCodes) {
		if budget -= len(dict); budget < 0 {
			return
		}
		for _, m := range pdfNamedRef.FindAllSubmatch(dict, -1) {
			ref := atoi(m[2])
			if f := fonts[ref]; f != nil {
				into[string(m[1])] = f
			} else if key := string(m[1]); depth < 2 && (key == "Resources" || key == "Font") {
				namesIn(objs[ref].dict, depth+1, into)
			}
		}
	}
	// In the order of the file, which is the order of the pages for most.
	ids := make([]int, 0, len(objs))
	for id := range objs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []byte
	done := map[int]bool{}
	read := func(id int, names map[string]*pdfCodes) {
		if s := objs[id].stream; !done[id] && len(out) < headSize && bytes.Contains(s, []byte("BT")) {
			out = appendPDFStrings(out, s, names)
		}
		done[id] = true
	}
	// A page says which streams draw it and what its fonts are called. Two
	// pages may use one name for different fonts.
	for _, id := range ids {
		dict := objs[id].dict
		if !pdfPage.Match(dict) {
			continue
		}
		names := map[string]*pdfCodes{}
		namesIn(dict, 0, names)
		if m := pdfContents.FindSubmatch(dict); m != nil {
			for _, ref := range pdfRef.FindAllSubmatch(m[1], 1000) {
				read(atoi(ref[1]), names)
			}
		}
	}
	// What no page names: forms and pages of a file that is not whole.
	all := map[string]*pdfCodes{}
	for _, id := range ids {
		namesIn(objs[id].dict, 2, all)
	}
	for _, id := range ids {
		read(id, all)
	}
	return out[:min(len(out), headSize)]
}

// atoi reads a number of up to nine digits; anything else is -1.
func atoi(b []byte) int {
	if len(b) == 0 || len(b) > 9 {
		return -1
	}
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// pdfObjects splits a PDF into its objects, the ones packed into object
// streams included.
func pdfObjects(data []byte) map[int]pdfObject {
	objs := map[int]pdfObject{}
	unpacked, next := 0, 0
	for _, m := range pdfObjHead.FindAllSubmatchIndex(data, pdfMaxObjects) {
		// What looks like an object inside another one is its content. Left
		// out, the file is gone through once however many there are.
		if m[0] < next {
			continue
		}
		id, body := atoi(data[m[2]:m[3]]), data[m[1]:]
		end := bytes.Index(body, []byte("endobj"))
		if end < 0 {
			break
		}
		next = m[1] + end
		// Looked for up to there only, so that a file of many objects
		// without a stream is not searched to its end for each of them.
		at := bytes.Index(body[:end], []byte("stream"))
		if at < 0 {
			objs[id] = pdfObject{dict: body[:end]}
			continue
		}
		o := pdfObject{dict: body[:at]}
		raw := body[at+len("stream"):]
		// A line break follows the keyword.
		if bytes.HasPrefix(raw, []byte("\r\n")) {
			raw = raw[2:]
		} else if len(raw) > 0 && (raw[0] == '\n' || raw[0] == '\r') {
			raw = raw[1:]
		}
		if stop := bytes.Index(raw, []byte("endstream")); stop >= 0 && unpacked < 16*headSize {
			packed := raw[:stop]
			if bytes.Contains(o.dict, []byte("ASCII85Decode")) {
				// Text around the packed data, which ends at ~>.
				packed, _, _ = bytes.Cut(packed, []byte("~>"))
				plain := make([]byte, len(packed))
				n, _, _ := ascii85.Decode(plain, packed, true)
				packed = plain[:n]
			}
			switch {
			case bytes.Contains(o.dict, []byte("FlateDecode")):
				if zr, err := zlib.NewReader(bytes.NewReader(packed)); err == nil {
					o.stream, _ = io.ReadAll(io.LimitReader(zr, 4*headSize))
					zr.Close()
				}
			case !bytes.Contains(o.dict, []byte("/Filter")) || bytes.Contains(o.dict, []byte("ASCII85Decode")) &&
				!bytes.Contains(o.dict, []byte("DCTDecode")) && !bytes.Contains(o.dict, []byte("LZWDecode")):
				o.stream = packed
			}
			unpacked += len(o.stream)
		}
		objs[id] = o
	}
	for _, o := range objs {
		if !bytes.Contains(o.dict, []byte("/ObjStm")) || o.stream == nil {
			continue
		}
		n, first := pdfCount.FindSubmatch(o.dict), pdfFirst.FindSubmatch(o.dict)
		if n == nil || first == nil || atoi(first[1]) < 0 || atoi(first[1]) > len(o.stream) {
			continue
		}
		// The head lists the number and the place of every object.
		head := bytes.Fields(o.stream[:atoi(first[1])])
		rest := o.stream[atoi(first[1]):]
		for i := 0; i+1 < len(head) && i/2 < atoi(n[1]) && len(objs) < pdfMaxObjects; i += 2 {
			from, to := atoi(head[i+1]), len(rest)
			if i+3 < len(head) {
				to = atoi(head[i+3])
			}
			if id := atoi(head[i]); id >= 0 && from >= 0 && from <= to && to <= len(rest) {
				if _, known := objs[id]; !known {
					objs[id] = pdfObject{dict: rest[from:to]}
				}
			}
		}
	}
	return objs
}

func unhex(b []byte) []byte {
	out := make([]byte, 0, len(b)/2)
	hi, have := byte(0), false
	for _, c := range b {
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			continue
		}
		if have {
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		have = !have
	}
	if have {
		out = append(out, hi<<4)
	}
	return out
}

func code(b []byte) uint32 {
	var n uint32
	for _, c := range b {
		n = n<<8 | uint32(c)
	}
	return n
}

// utf16Text reads the characters a code stands for, which a table gives in
// UTF-16.
func utf16Text(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}

// pdfCodeTable reads the table of a font from its ToUnicode stream.
func pdfCodeTable(s []byte) *pdfCodes {
	t := &pdfCodes{width: 1, text: map[uint32]string{}}
	// More codes than any font has, however often a table names them.
	left := 1 << 17
	for _, block := range pdfMapBlock.FindAllSubmatch(s, -1) {
		var hex [][]byte
		for _, m := range pdfHex.FindAllSubmatch(block[2], -1) {
			hex = append(hex, unhex(m[1]))
		}
		if len(hex) > 0 && len(hex[0]) > 0 && len(hex[0]) <= 4 {
			t.width = len(hex[0])
		}
		if string(block[1]) == "bfchar" {
			for i := 0; i+1 < len(hex) && left > 0; i += 2 {
				t.text[code(hex[i])] = utf16Text(hex[i+1])
				left--
			}
			continue
		}
		// A range names its first and last code and the character of the
		// first; the others follow in order. Ranges that list every
		// character are rare and are left out.
		for i := 0; i+2 < len(hex) && left > 0; i += 3 {
			from, to := code(hex[i]), code(hex[i+1])
			first := []rune(utf16Text(hex[i+2]))
			if len(first) == 0 || to < from || to-from > 0xffff {
				continue
			}
			for c := from; c <= to && left > 0; c++ {
				left--
				last := first[len(first)-1] + rune(c-from)
				t.text[c] = string(first[:len(first)-1]) + string(last)
			}
		}
	}
	return t
}

// appendPDFStrings adds the strings of the text objects in a content stream.
// The parts of one line of text are joined, lines are kept apart.
func appendPDFStrings(out, s []byte, fonts map[string]*pdfCodes) []byte {
	in := false // between BT and ET
	var font *pdfCodes
	name := ""
	show := func(raw []byte) {
		if font == nil {
			out = append(out, raw...)
			return
		}
		for i := 0; i+font.width <= len(raw) && len(out) < headSize; i += font.width {
			out = append(out, font.text[code(raw[i:i+font.width])]...)
		}
	}
	for i := 0; i < len(s) && len(out) < headSize; i++ {
		switch c := s[i]; {
		case c == '/':
			end := i + 1
			for end < len(s) && !bytes.ContainsRune([]byte(" \t\r\n/<>[]()"), rune(s[end])) {
				end++
			}
			name = string(s[i+1 : end])
			i = end - 1
		case c == 'T' && word(s, i, "Tf"):
			font = fonts[name]
			i++
		case c == '<' && i+1 < len(s) && s[i+1] == '<':
			i++
		case c == '<' && in:
			end := bytes.IndexByte(s[i:], '>')
			if end < 0 {
				return out
			}
			show(unhex(s[i+1 : i+end]))
			i += end
		case c == '(' && in:
			var raw []byte
			depth := 1
			for i++; i < len(s) && depth > 0; i++ {
				switch c := s[i]; {
				case c == '\\' && i+1 < len(s):
					i++
					switch e := s[i]; {
					case e == 'n':
						raw = append(raw, '\n')
					case e == 't':
						raw = append(raw, '\t')
					case e == 'r', e == 'b', e == 'f', e == '\n', e == '\r':
					case e >= '0' && e <= '7':
						v := 0
						for n := 0; n < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7'; n++ {
							v = v*8 + int(s[i]-'0')
							i++
						}
						i--
						raw = append(raw, byte(v))
					default:
						raw = append(raw, e)
					}
				case c == '(':
					depth++
					raw = append(raw, c)
				case c == ')':
					if depth--; depth > 0 {
						raw = append(raw, c)
					}
				default:
					raw = append(raw, c)
				}
			}
			i--
			show(raw)
		case c == 'B' && word(s, i, "BT"):
			in = true
			i++
		case c == 'E' && word(s, i, "ET"):
			in = false
			out = append(out, '\n')
			i++
		case in && c == 'T' && i+1 < len(s) && (s[i+1] == 'd' || s[i+1] == 'D' || s[i+1] == '*' || s[i+1] == 'm'):
			// The text moves on. A move along the line is spacing between
			// letters; anything else begins a new line.
			if s[i+1] == '*' || s[i+1] == 'm' || !alongLine(s[:i]) {
				out = append(out, '\n')
			}
			i++
		case in && (c == '\'' || c == '"'):
			out = append(out, '\n')
		}
	}
	return out
}

// alongLine tells whether the number before a move, its distance down the
// page, is zero.
func alongLine(before []byte) bool {
	// A number is short; the stream before it is not gone through again.
	before = bytes.TrimRight(before[max(0, len(before)-64):], " \t\r\n")
	from := bytes.LastIndexAny(before, " \t\r\n") + 1
	last := before[from:]
	return len(last) > 0 && len(bytes.Trim(last, "0.+-")) == 0
}

// word tells whether s has the operator op at i, with nothing joined to it.
func word(s []byte, i int, op string) bool {
	if !bytes.HasPrefix(s[i:], []byte(op)) {
		return false
	}
	before := i == 0 || !isWord(s[i-1])
	after := i+len(op) >= len(s) || !isWord(s[i+len(op)])
	return before && after
}

// legacyText reads the older formats of Word, Excel and PowerPoint, which
// keep what was typed uncompressed, in one byte or two per character. Every
// run of printable characters is taken; what is no text finds no pattern.
func legacyText(data []byte) []byte {
	var out []byte
	printable := func(c byte) bool { return c >= 32 && c < 127 || c == '\t' }
	flush := func(run []byte) {
		if len(run) >= 4 {
			out = append(append(out, run...), '\n')
		}
	}
	var one, two []byte
	for i := 0; i < len(data) && len(out) < headSize; i++ {
		if printable(data[i]) {
			one = append(one, data[i])
		} else {
			flush(one)
			one = one[:0]
		}
		if i%2 == 0 && i+1 < len(data) {
			if printable(data[i]) && data[i+1] == 0 {
				two = append(two, data[i])
			} else {
				flush(two)
				two = two[:0]
			}
		}
	}
	flush(one)
	flush(two)
	return out[:min(len(out), headSize)]
}
