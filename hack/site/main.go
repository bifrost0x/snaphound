// Command site builds the product site: the files in site as they are, and
// the Markdown in docs and site/guides as pages.
//
//	go run . REPOSITORY OUTPUT
package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

const (
	base   = "https://bifrost0x.github.io/snaphound/"
	source = "https://github.com/bifrost0x/snaphound/blob/main/"
)

//go:embed page.html
var pageHTML string

var (
	page     = template.Must(template.New("page").Parse(pageHTML))
	markdown = goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
)

type entry struct{ Title, Description, File string }

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: site REPOSITORY OUTPUT")
		os.Exit(2)
	}
	if err := build(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
}

// build refuses an output directory that exists, so nothing stale is published.
func build(repo, out string) error {
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s exists already", out)
	}
	if err := os.CopyFS(out, os.DirFS(filepath.Join(repo, "site"))); err != nil {
		return err
	}
	if err := os.CopyFS(filepath.Join(out, "docs/screenshots"), os.DirFS(filepath.Join(repo, "docs/screenshots"))); err != nil {
		return err
	}
	urls := []string{base}
	for _, section := range []struct{ from, to, title, intro string }{
		{"site/guides", "guides", "Guides", "How to find out whether a backup is still good, with the tools you have."},
		{"docs", "docs", "Documentation", "How to install and set up Snaphound, what it detects and what it cannot see."},
	} {
		files, err := filepath.Glob(filepath.Join(repo, section.from, "*.md"))
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("no pages in %s", section.from)
		}
		var entries []entry
		for _, file := range files {
			src, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			name := strings.TrimSuffix(filepath.Base(file), ".md") + ".html"
			e, body, err := render(src, section.from)
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			e.File = name
			entries = append(entries, e)
			if err := write(out, section.to, e, body); err != nil {
				return err
			}
			urls = append(urls, base+section.to+"/"+name)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Title < entries[j].Title })
		var list bytes.Buffer
		if err := index.Execute(&list, map[string]any{"Title": section.title, "Intro": section.intro, "Entries": entries}); err != nil {
			return err
		}
		e := entry{Title: section.title, Description: section.intro, File: "index.html"}
		if err := write(out, section.to, e, list.Bytes()); err != nil {
			return err
		}
		urls = append(urls, base+section.to+"/")
	}
	if err := removeMarkdown(filepath.Join(out, "guides")); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "sitemap.txt"), []byte(strings.Join(urls, "\n")+"\n"), 0o644)
}

var index = template.Must(template.New("index").Parse(`<h1>{{.Title}}</h1>
<p>{{.Intro}}</p>
<ul class="pages">
{{range .Entries}}<li><a href="{{.File}}">{{.Title}}</a><p>{{.Description}}</p></li>
{{end}}</ul>`))

func write(out, dir string, e entry, body []byte) error {
	url := base + dir + "/" + strings.TrimSuffix(e.File, "index.html")
	var b bytes.Buffer
	err := page.Execute(&b, map[string]any{
		"Title": e.Title, "Description": e.Description, "Base": base, "URL": url,
		"Body": template.HTML(body), //nolint:gosec // rendered from files of this repository
	})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, dir, e.File), b.Bytes(), 0o644)
}

func removeMarkdown(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.md"))
	for _, f := range files {
		err = errors.Join(err, os.Remove(f))
	}
	return err
}

// render turns one file into a page. Its first heading is the title and its
// first paragraph the description.
func render(src []byte, dir string) (entry, []byte, error) {
	doc := markdown.Parser().Parse(text.NewReader(src))
	var e entry
	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			if n.Level == 1 && e.Title == "" {
				e.Title = plain(n, src)
			}
		case *ast.Paragraph:
			if e.Description == "" {
				e.Description = shorten(plain(n, src), 160)
			}
		case *ast.Link:
			n.Destination = []byte(link(string(n.Destination), dir))
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return e, nil, err
	}
	if e.Title == "" || e.Description == "" {
		return e, nil, errors.New("needs a heading of the first level and a paragraph")
	}
	var b bytes.Buffer
	err = markdown.Renderer().Render(&b, src, doc)
	return e, b.Bytes(), err
}

// link points pages at pages and everything else in the repository at GitHub.
func link(dest, dir string) string {
	if strings.Contains(dest, "://") || strings.HasPrefix(dest, "#") {
		return dest
	}
	file, anchor, found := strings.Cut(dest, "#")
	if found {
		anchor = "#" + anchor
	}
	full := path.Join(dir, file)
	if name, ok := strings.CutSuffix(path.Base(full), ".md"); ok {
		switch path.Dir(full) {
		case dir:
			return name + ".html" + anchor
		case "docs":
			return "../docs/" + name + ".html" + anchor
		}
	}
	return source + full + anchor
}

func plain(n ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if t, ok := n.(*ast.Text); ok && entering {
			b.Write(t.Segment.Value(src))
			if t.SoftLineBreak() {
				b.WriteByte(' ')
			}
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

func shorten(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.TrimRight(s[:strings.LastIndexByte(s[:limit], ' ')], ",;:. ") + " …"
}
