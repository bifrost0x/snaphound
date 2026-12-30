package service

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/execx"
	"github.com/bifrost0x/snaphound/internal/store"
)

func rulePackage(rules int, marker string) []byte {
	var text strings.Builder
	text.WriteString("/*\n * Creation Date: 2026-12-20\n */\n")
	for i := range rules {
		fmt.Fprintf(&text, "rule r%d { strings: $a = \"%s-%d\" condition: $a }\n", i, marker, i)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	w, _ := zw.Create("packages/core/yara-rules-core.yar")
	w.Write([]byte(text.String()))
	zw.Close()
	return out.Bytes()
}

func TestUnpackFeed(t *testing.T) {
	good := rulePackage(minFeedRules, "x")
	body, err := unpackFeed(good)
	if err != nil || feedNote(body) != "500 rules, release of 2026-12-20" {
		t.Errorf("%v %q", err, feedNote(body))
	}
	for name, raw := range map[string][]byte{"few rules": rulePackage(3, "x"), "cut off": good[:len(good)/2], "a web page": []byte("<html>")} {
		if _, err := unpackFeed(raw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestFeedIsUsedAndABadUpdateIsNot(t *testing.T) {
	if !execx.Available("yr") {
		t.Skip("YARA-X is not installed")
	}
	svc, _, _ := setup(t)
	ctx := context.Background()
	answer := rulePackage(minFeedRules, "marker")
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Write(answer)
	}))
	defer srv.Close()
	svc.feedURL = srv.URL
	if due, err := svc.Store.FeedDue(ctx, YaraForge, 0, 0); due || err != nil {
		t.Fatalf("rules are downloaded without anybody asking: %v", err)
	}
	// A rule of the user may have the same name as one in the feed.
	if _, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleYara, Name: "own", Enabled: true,
		Body: `rule r1 { strings: $a = "own-text" condition: $a }`}); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateFeed(ctx); err != nil {
		t.Fatal(err)
	}
	hits := func() int {
		t.Helper()
		set, err := svc.Engines.Ready()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "a"), []byte("marker-7;"), 0o600)
		os.WriteFile(filepath.Join(dir, "b"), []byte("own-text"), 0o600)
		res, err := set.ScanDir(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Matches)
	}
	if n := hits(); n != 2 {
		t.Fatalf("%d of 2 files matched", n)
	}
	answer = answer[:len(answer)-10] // the directory at the end is damaged
	if err := svc.UpdateFeed(ctx); err == nil {
		t.Fatal("a damaged package was accepted")
	}
	rule, err := svc.FeedRule(ctx)
	if err != nil || rule.FeedError == "" || hits() != 2 || requests != 2 {
		t.Errorf("after a bad update: %v, error %q, %d requests", err, rule.FeedError, requests)
	}
}
