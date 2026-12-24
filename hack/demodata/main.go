// Command demodata writes a tree of snapshot directories that exercises
// every part of the interface: steady history, a ransomware event, a file
// known by hash and files with sensitive-looking content. It is meant for
// development and screenshots.
//
//	go run ./hack/demodata <target directory>
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var rng = rand.New(rand.NewSource(7))

func write(root, snap, name string, data []byte) {
	p := filepath.Join(root, snap, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		panic(err)
	}
}

func clone(root, from, to string) {
	src := filepath.Join(root, from)
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		dst := filepath.Join(root, to, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
		return os.Chtimes(dst, info.ModTime(), info.ModTime())
	})
	if err != nil {
		panic(err)
	}
}

func prose(lines int, seed string) []byte {
	words := strings.Fields("backup snapshot invoice quarterly report meeting notes budget project plan review draft final customer order delivery")
	var b strings.Builder
	b.WriteString(seed + "\n")
	for i := 0; i < lines; i++ {
		for j := 0; j < 12; j++ {
			b.WriteString(words[rng.Intn(len(words))] + " ")
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func noise(n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

func withMagic(magic string, n int) []byte { return append([]byte(magic), noise(n)...) }

func snapName(start time.Time, day int) string {
	return "daily-" + start.AddDate(0, 0, day).Format("2006-01-02")
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: demodata <target directory>")
		os.Exit(2)
	}
	target := os.Args[1]
	start := time.Now().UTC().AddDate(0, 0, -16)

	// A file server that is hit by ransomware on day 13.
	docs := filepath.Join(target, "fileserver")
	first := snapName(start, 0)
	for i := 0; i < 90; i++ {
		write(docs, first, fmt.Sprintf("projects/2026/report-%03d.txt", i), prose(120, fmt.Sprint("report ", i)))
		write(docs, first, fmt.Sprintf("accounting/invoice-%04d.pdf", 1000+i), append([]byte("%PDF-1.7\n"), prose(90, fmt.Sprint("invoice ", i))...))
	}
	for i := 0; i < 30; i++ {
		write(docs, first, fmt.Sprintf("photos/office-%02d.jpg", i), withMagic("\xff\xd8\xff\xe0", 24000))
	}
	write(docs, first, "hr/payroll-2026.csv", []byte("name,iban\nErika Mustermann,DE89370400440532013000\nMax Mustermann,GB82WEST12345698765432\n"))
	write(docs, first, "it/deploy.env", []byte("AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE\nREGION=eu-central-1\n"))
	for d := 1; d <= 15; d++ {
		prev, cur := snapName(start, d-1), snapName(start, d)
		clone(docs, prev, cur)
		switch {
		case d < 13:
			for i := 0; i < 2+rng.Intn(4); i++ {
				n := rng.Intn(90)
				write(docs, cur, fmt.Sprintf("projects/2026/report-%03d.txt", n), prose(120, fmt.Sprint("report ", n, " rev ", d)))
			}
			write(docs, cur, fmt.Sprintf("projects/2026/minutes-%02d.txt", d), prose(40, "minutes"))
		case d == 13:
			for _, dir := range []string{"projects/2026", "accounting", "photos", "hr"} {
				entries, _ := os.ReadDir(filepath.Join(docs, cur, filepath.FromSlash(dir)))
				for _, e := range entries {
					p := filepath.Join(docs, cur, filepath.FromSlash(dir), e.Name())
					info, _ := e.Info()
					os.Remove(p)
					os.WriteFile(p+".lockbit", noise(int(info.Size())), 0o644)
				}
				write(docs, cur, dir+"/Restore-My-Files.txt", prose(6, "Your files are encrypted."))
			}
		default:
			write(docs, cur, fmt.Sprintf("projects/2026/minutes-%02d.txt", d), prose(40, "minutes"))
		}
	}

	// A media server with large additions that are harmless.
	media := filepath.Join(target, "mediaserver")
	first = snapName(start, 0)
	for i := 0; i < 40; i++ {
		write(media, first, fmt.Sprintf("music/album-%02d/track.flac", i), withMagic("fLaC", 30000))
	}
	for d := 1; d <= 15; d++ {
		clone(media, snapName(start, d-1), snapName(start, d))
		for i := 0; i < rng.Intn(3); i++ {
			write(media, snapName(start, d), fmt.Sprintf("video/import-%02d-%d.mkv", d, i), withMagic("\x1a\x45\xdf\xa3", 60000))
		}
		if d == 9 {
			for i := 0; i < 70; i++ {
				write(media, snapName(start, d), fmt.Sprintf("photos/holiday/img-%03d.jpg", i), withMagic("\xff\xd8\xff\xe0", 20000))
			}
		}
	}

	// A workstation that carried a dropper for four days.
	ws := filepath.Join(target, "workstation")
	first = snapName(start, 0)
	for i := 0; i < 50; i++ {
		write(ws, first, fmt.Sprintf("home/anna/Documents/letter-%02d.txt", i), prose(60, fmt.Sprint("letter ", i)))
	}
	write(ws, first, "home/anna/.ssh/id_ed25519", []byte("-----BEGIN OPENSSH "+"PRIVATE KEY-----\nZGVtbyBrZXkgbWF0ZXJpYWwsIG5vdCBhIHJlYWwga2V5\n-----END OPENSSH PRIVATE KEY-----\n"))
	dropper := append([]byte("MZ"), []byte(strings.Repeat("demo payload, harmless ", 400))...)
	for d := 1; d <= 15; d++ {
		clone(ws, snapName(start, d-1), snapName(start, d))
		write(ws, snapName(start, d), fmt.Sprintf("home/anna/Documents/diary-%02d.txt", d), prose(30, "diary"))
		if d == 6 {
			write(ws, snapName(start, d), "home/anna/Downloads/invoice_viewer.exe", dropper)
		}
		if d == 10 {
			os.Remove(filepath.Join(ws, snapName(start, d), "home", "anna", "Downloads", "invoice_viewer.exe"))
		}
	}
	sum := sha256.Sum256(dropper)
	list := "# Demo indicator list\n" + hex.EncodeToString(sum[:]) + "  invoice_viewer.exe demo dropper\n"
	if err := os.WriteFile(filepath.Join(target, "demo-indicators.txt"), []byte(list), 0o644); err != nil {
		panic(err)
	}
	fmt.Println("wrote demo snapshots for fileserver, mediaserver and workstation to", target)
	fmt.Println("add each directory as a \"Snapshot directories\" source; demo-indicators.txt is a hash list for the Rules page")
}
