package main

import (
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	refs = regexp.MustCompile(`(?:href|src)="([^"]+)"`)
	ids  = regexp.MustCompile(`id="([^"]+)"`)
)

// Every link inside the site leads to a file and, if it names one, a heading;
// every link into the repository leads to a file there.
func TestLinks(t *testing.T) {
	const repo = "../.."
	out := filepath.Join(t.TempDir(), "site")
	if err := build(repo, out); err != nil {
		t.Fatal(err)
	}
	site := os.DirFS(out)
	pages := map[string]string{}
	err := fs.WalkDir(site, ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil || path.Ext(name) != ".html" {
			return err
		}
		b, err := fs.ReadFile(site, name)
		pages[name] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 10 {
		t.Fatalf("only %d pages", len(pages))
	}
	for name, html := range pages {
		if strings.Contains(html, " style=") {
			t.Errorf("%s: the content security policy blocks inline styles", name)
		}
		for _, m := range refs.FindAllStringSubmatch(html, -1) {
			u, err := url.Parse(m[1])
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if file, ok := strings.CutPrefix(m[1], source); ok {
				file, _, _ = strings.Cut(file, "#")
				if _, err := os.Stat(filepath.Join(repo, file)); err != nil {
					t.Errorf("%s: %s is not in the repository", name, m[1])
				}
				continue
			}
			if u.IsAbs() {
				continue
			}
			target := name
			if u.Path != "" {
				target = path.Join(path.Dir(name), u.Path)
				if strings.HasSuffix(u.Path, "/") {
					target = path.Join(target, "index.html")
				}
			}
			if _, err := fs.Stat(site, target); err != nil {
				t.Errorf("%s: %s leads nowhere", name, m[1])
				continue
			}
			if u.Fragment != "" && !hasID(pages[target], u.Fragment) {
				t.Errorf("%s: %s has no such heading", name, m[1])
			}
		}
	}
}

func hasID(html, id string) bool {
	for _, m := range ids.FindAllStringSubmatch(html, -1) {
		if m[1] == id {
			return true
		}
	}
	return false
}
