package analyze

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	testCard = "4111 1111 1111 1111"
	testIBAN = "DE89 3704 0044 0532 0130 00"
)

func zipOf(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Parts that hold nothing but markup never fill the text, so only what was
// unpacked can end the work.
func TestOfficeFilesWithoutTextAreGivenUp(t *testing.T) {
	blank := []byte(strings.Repeat("<a/>", headSize))
	for parts, want := range map[int]string{2: "late", 5: ""} {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for i := range parts + 1 {
			w, err := zw.Create(fmt.Sprintf("word/header%d.xml", i))
			if err != nil {
				t.Fatal(err)
			}
			if i == parts {
				_, _ = w.Write([]byte("<a>late</a>"))
			} else {
				_, _ = w.Write(blank)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(DocumentText("a.docx", b.Bytes()))); got != want {
			t.Errorf("%d parts without text: got %q, want %q", parts, got, want)
		}
	}
}

// pdfOf writes a PDF the way most programs do: the letters of the page are
// numbers of a font, and a table says which letter each number is.
func pdfOf(text string) []byte {
	packed := func(s string) string {
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		_, _ = zw.Write([]byte(s))
		_ = zw.Close()
		return b.String()
	}
	var page, table strings.Builder
	page.WriteString("BT /F1 12 Tf 72 720 Td <")
	fmt.Fprintf(&table, "%d beginbfchar\n", len(text))
	for i, r := range text {
		fmt.Fprintf(&page, "%04X", i+1)
		fmt.Fprintf(&table, "<%04X> <%04X>\n", i+1, r)
	}
	page.WriteString("> Tj ET")
	table.WriteString("endbfchar")
	stream := func(id int, s string) string {
		p := packed(s)
		return fmt.Sprintf("%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream\nendobj\n", id, len(p), p)
	}
	return []byte("%PDF-1.4\n" +
		"1 0 obj\n<< /Type /Page /Contents 2 0 R /Resources << /Font << /F1 3 0 R >> >> >>\nendobj\n" +
		stream(2, page.String()) +
		"3 0 obj\n<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 4 0 R >>\nendobj\n" +
		stream(4, table.String()) + "%%EOF\n")
}

func utf16le(s string) []byte {
	var out []byte
	for _, c := range []byte(s) {
		out = append(out, c, 0)
	}
	return out
}

func TestDocumentsAreReadForSensitiveData(t *testing.T) {
	line := "Card on file: " + testCard + ", pay to " + testIBAN
	for name, data := range map[string][]byte{
		"letter.docx": zipOf(t, map[string]string{"word/document.xml": `<w:document><w:body><w:p><w:r><w:t>Card on file: 4111 1111 </w:t></w:r>` +
			`<w:r><w:t>1111 1111, pay to ` + testIBAN + `</w:t></w:r></w:p><w:p><w:r><w:t>Regards</w:t></w:r></w:p></w:body></w:document>`}),
		"list.xlsx": zipOf(t, map[string]string{"xl/sharedStrings.xml": `<sst><si><t>` + testCard + `</t></si><si><t>` + testIBAN + `</t></si></sst>`,
			"xl/worksheets/sheet1.xml": `<worksheet><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row></worksheet>`}),
		"talk.pptx":   zipOf(t, map[string]string{"ppt/slides/slide1.xml": `<p:sld><a:p><a:r><a:t>` + line + `</a:t></a:r></a:p></p:sld>`}),
		"letter.odt":  zipOf(t, map[string]string{"content.xml": `<office:text><text:p>` + line + `</text:p></office:text>`}),
		"letter.pdf":  pdfOf(line),
		"letter.doc":  append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00"), utf16le(line)...),
		"list.xls":    append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x01"), []byte(line+"\x00\x01")...),
		"Letter.DOCX": zipOf(t, map[string]string{"word/document.xml": `<w:p><w:r><w:t>` + line + `</w:t></w:r></w:p>`}),
	} {
		got := run(t, "/home/a/"+name, data, 1000)
		if got.Sensitive[SensCard] != 1 || got.Sensitive[SensIBAN] != 1 {
			t.Errorf("%s: %v", name, got.Sensitive)
		}
		if e := got.Excerpts[SensCard]; strings.Contains(e, "4111") || !strings.Contains(e, "1111") {
			t.Errorf("%s: the excerpt is %q", name, e)
		}
	}
	// Numbers in neighbouring cells and paragraphs are not one number.
	apart := zipOf(t, map[string]string{"word/document.xml": `<w:p><w:r><w:t>4111 1111</w:t></w:r></w:p><w:p><w:r><w:t>1111 1111</w:t></w:r></w:p>`})
	if got := run(t, "/a/b.docx", apart, 1000).Sensitive; len(got) != 0 {
		t.Errorf("two paragraphs read as one number: %v", got)
	}
	// Only the name says that a file is a document, and one that is too large is left alone.
	if got := run(t, "/a/archive.zip", zipOf(t, map[string]string{"word/document.xml": line}), 1000).Sensitive; len(got) != 0 {
		t.Errorf("an archive: %v", got)
	}
	a := New(true)
	a.Named("/a/big.pdf")
	_, _ = a.Write(pdfOf(line))
	_, _ = a.Write(make([]byte, docLimit))
	if got := a.Finish("/a/big.pdf").Sensitive; len(got) != 0 || a.doc != nil {
		t.Errorf("a document over the limit: %v, %d bytes kept", got, len(a.doc))
	}
	// A file that claims more than it holds gives no more text than the limit.
	bomb := zipOf(t, map[string]string{"word/document.xml": strings.Repeat("<w:t>a</w:t>", 2<<20)})
	if n := len(DocumentText("x.docx", bomb)); n > headSize {
		t.Errorf("%d bytes of text", n)
	}
}

func FuzzDocumentText(f *testing.F) {
	line := "Card on file: " + testCard
	f.Add("a.pdf", pdfOf(line))
	f.Add("a.pdf", []byte("1 0 obj << /ObjStm /N 2 /First 8 >> stream\n1 0 2 5 <</A 1>> endstream endobj 2 0 obj stream\nBT (a\\101\\) <4 Tj"))
	f.Add("a.docx", zipOf(f, map[string]string{"word/document.xml": "<w:p>" + line + "</w:p>"}))
	f.Add("a.doc", utf16le(line))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if n := len(DocumentText(name, data)); n > headSize {
			t.Errorf("%d bytes of text", n)
		}
	})
}

// A backup holds whatever an attacker put there. A PDF made to cost time or
// memory is read in the time of an ordinary one, and none stops the scan.
func TestHostilePDFsAreReadQuickly(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	ranges := "beginbfrange\n" + strings.Repeat("<0000> <FFFF> <0041>\n", 30000) + "endbfrange"
	pages := ""
	for i := 10; i < 20010; i++ {
		pages += fmt.Sprintf("%d 0 obj\n<< /Type /Page /Resources 2 0 R >>\nendobj\n", i)
	}
	cases := map[string]string{
		"objects inside one object": strings.Repeat("1 0 obj\n", 40000) + strings.Repeat(" ", 8<<20) + "endobj",
		"moves without a space":     "1 0 obj\n<< >>\nstream\nBT" + strings.Repeat("Td", 1<<20) + "ET\nendstream\nendobj",
		"ranges named again":        "1 0 obj\n<< /ToUnicode 2 0 R >>\nendobj\n2 0 obj\n<< >>\nstream\n" + ranges + "\nendstream\nendobj",
		"long text for one code": "1 0 obj\n<< /ToUnicode 2 0 R >>\nendobj\n2 0 obj\n<< >>\nstream\nbeginbfchar\n<41> <" +
			strings.Repeat("0041", 1<<16) + ">\nendbfchar\nendstream\nendobj\n" +
			"3 0 obj\n<< /Type /Page /Contents 4 0 R /F1 1 0 R >>\nendobj\n4 0 obj\n<< >>\nstream\nBT /F1 1 Tf (" +
			strings.Repeat("A", 1<<20) + ") Tj ET\nendstream\nendobj",
		"one dictionary on every page": "2 0 obj\n<< /Font 3 0 R /X (" + big + ") >>\nendobj\n" + pages,
		"numbers too long to be places": "1 0 obj\n<< /Type /ObjStm /N 2 /First 60 >>\nstream\n" +
			"5 99999999999999999999 6 18446744073709551615                  rest of it\nendstream\nendobj",
	}
	for name, pdf := range cases {
		start := time.Now()
		out := DocumentText("a.pdf", []byte("%PDF-1.7\n"+pdf))
		// Without its limits each of these takes minutes or does not end;
		// the bound leaves room for a slow machine under the race detector.
		if d := time.Since(start); d > time.Minute {
			t.Errorf("%s: took %s", name, d)
		}
		if len(out) > headSize {
			t.Errorf("%s: %d bytes of text", name, len(out))
		}
	}
}
