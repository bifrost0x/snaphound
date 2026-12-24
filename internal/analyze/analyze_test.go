package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math/rand"
	"strings"
	"testing"
)

func run(t *testing.T, name string, data []byte, chunk int) Result {
	t.Helper()
	a := New(true)
	for len(data) > 0 {
		n := min(chunk, len(data))
		if _, err := a.Write(data[:n]); err != nil {
			t.Fatal(err)
		}
		data = data[n:]
	}
	return a.Finish(name)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.New(rand.NewSource(1)), b)
	return b
}

func TestResultDoesNotDependOnWriteSizes(t *testing.T) {
	data := append([]byte(strings.Repeat("plain text line\n", 9000)), random(200_000)...)
	want := run(t, "f", data, len(data))
	sum := sha256.Sum256(data)
	if want.SHA256 != hex.EncodeToString(sum[:]) || want.Size != int64(len(data)) {
		t.Fatalf("digest or size: %+v", want)
	}
	for _, chunk := range []int{1000, 4096, 65536, 65537} {
		got := run(t, "f", data, chunk)
		if got.SHA256 != want.SHA256 || got.Entropy != want.Entropy || got.HighFraction != want.HighFraction {
			t.Errorf("chunk %d: %+v, want %+v", chunk, got, want)
		}
	}
}

func TestEntropySeparatesTextFromCiphertext(t *testing.T) {
	text := run(t, "a.txt", []byte(strings.Repeat("ordinary words in ordinary order\n", 8000)), 32<<10)
	if text.Entropy > 5 || text.HighFraction != 0 {
		t.Errorf("text: %+v", text)
	}
	cipher := run(t, "a.txt", random(300_000), 32<<10)
	if cipher.Entropy < HighEntropy || cipher.HighFraction < 0.99 {
		t.Errorf("random data: %+v", cipher)
	}
	if cipher.Type.Name != "data" {
		t.Errorf("random data detected as %q", cipher.Type.Name)
	}
	// Partial encryption leaves some blocks intact.
	mixed := append([]byte(strings.Repeat("x", 64<<10)), random(64<<10)...)
	if got := run(t, "a", mixed, 10_000).HighFraction; got < 0.4 || got > 0.6 {
		t.Errorf("half encrypted file: high fraction %v", got)
	}
	if got := run(t, "empty", nil, 1); got.Size != 0 || got.Entropy != 0 {
		t.Errorf("empty file: %+v", got)
	}
}

func TestDetectAndMismatch(t *testing.T) {
	pdf := Detect([]byte("%PDF-1.7\n..."))
	if pdf.Name != "pdf" || TypeMismatch("a.pdf", pdf) {
		t.Errorf("pdf: %+v mismatch=%v", pdf, TypeMismatch("a.pdf", pdf))
	}
	if !TypeMismatch("a.pdf", Detect(random(512))) {
		t.Error("random data named .pdf is not a mismatch")
	}
	if TypeMismatch("a.unknownext", Detect(random(512))) {
		t.Error("an unknown extension cannot mismatch")
	}
}

func TestRansomNames(t *testing.T) {
	for name, want := range map[string]bool{
		"/docs/HOW_TO_DECRYPT.txt": true, "/a/Restore-My-Files.txt": true, "/_readme.txt": true,
		"/x/YOUR_FILES_ARE_ENCRYPTED.html": true, "/x/HELP_DECRYPT.HTML": true, "/x/@Please_Read_Me@.txt": true,
		"/src/README.md": false, "/src/readme.txt": false, "/www/restore.html": false, "/www/Back.HTML": false,
		"/docs/backup-instructions.md": false, "/docs/report.txt": false,
	} {
		if got := IsRansomNote(name); got != want {
			t.Errorf("IsRansomNote(%q) = %v", name, got)
		}
	}
	if !IsRansomExt("/a/b.docx.LockBit") || IsRansomExt("/a/b.docx") {
		t.Error("ransom extension detection")
	}
	if ext, ok := AppendedExt("/a/b.docx", "/a/b.docx.Akira"); !ok || ext != "akira" {
		t.Errorf("appended extension: %q %v", ext, ok)
	}
	for _, p := range []string{"/a/b.docx", "/a/c.docx.akira", "/a/b.docx2", "/a/b.docx./x"} {
		if ext, ok := AppendedExt("/a/b.docx", p); ok {
			t.Errorf("%q counted as renamed with %q", p, ext)
		}
	}
}

func TestSensitiveDataCountsOnlyValidValues(t *testing.T) {
	got := FindSensitive([]byte("iban DE89 3704 0044 0532 0130 00 and DE89370400440532013000\n" +
		"broken DE00370400440532013000\ncard 4111 1111 1111 1111, not a card 4111 1111 1111 1112\n" +
		"-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	if got["iban"] < 1 || got["payment_card"] != 1 || got["private_key"] != 1 {
		t.Errorf("counts: %v", got)
	}
	if n := FindSensitive([]byte("DE00370400440532013000 4111111111111112")); len(n) != 0 {
		t.Errorf("invalid values counted: %v", n)
	}
}
