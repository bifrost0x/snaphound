package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestCheckHashFeed(t *testing.T) {
	for _, c := range []struct {
		address, header string
		ok              bool
	}{
		{"https://lists.example/sha256.txt", "", true},
		{"https://lists.example/sha256.txt", "Auth-Key: abc123", true},
		{"http://lists.example/sha256.txt", "", false},
		{"file:///etc/passwd", "", false},
		{"https://user:secret@lists.example/", "", false},
		{"https://", "", false},
		{"https://lists.example/", "no colon", false},
		{"https://lists.example/", "Host: other.example", false},
		{"https://lists.example/", "X-Key: a\r\nX-Other: b", false},
	} {
		if err := CheckHashFeed(c.address, c.header); (err == nil) != c.ok {
			t.Errorf("%q with %q: %v", c.address, c.header, err)
		}
	}
}

func TestAHashListIsLoadedFromItsAddressAndABadAnswerChangesNothing(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.txt"), "dropper")
	run(t, svc)
	sum := sha256.Sum256([]byte("dropper"))
	answer := "# a public list\n" + hex.EncodeToString(sum[:]) + " Dropper.A\n"
	sent := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			http.Redirect(w, r, "https://other.invalid/list", http.StatusFound)
			return
		}
		sent = r.Header.Get("Auth-Key")
		w.Write([]byte(answer))
	}))
	defer srv.Close()
	old := feedClient
	feedClient = srv.Client()
	defer func() { feedClient = old }()

	id, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "list", FeedURL: srv.URL + "/list", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := svc.SealFeedKey(id, "Auth-Key: k-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetFeedKey(ctx, id, sealed); err != nil {
		t.Fatal(err)
	}
	if due, err := svc.Store.HashFeedsDue(ctx, hashFeedEvery, hashFeedRetry); err != nil || len(due) != 1 {
		t.Fatalf("a new list is not due: %v %v", due, err)
	}
	added, err := svc.UpdateHashFeed(ctx, id)
	if err != nil || added != 1 || sent != "k-123" {
		t.Fatalf("%d matches, header %q: %v", added, sent, err)
	}
	if list, err := svc.Store.WorkloadSummaries(ctx, 0); err != nil || list[0].Verdict != store.VerdictInfected {
		t.Errorf("the history was not checked against the list: %+v %v", list, err)
	}
	if due, err := svc.Store.HashFeedsDue(ctx, hashFeedEvery, hashFeedRetry); err != nil || len(due) != 0 {
		t.Errorf("a list loaded just now is due again: %v %v", due, err)
	}

	for name, body := range map[string]string{"a web page": "<html>sign in</html>", "nothing": "# empty\n"} {
		answer = body
		if _, err := svc.UpdateHashFeed(ctx, id); err == nil {
			t.Errorf("%s was accepted", name)
		}
		rule, err := svc.Store.Rule(ctx, id)
		if err != nil || rule.Entries != 1 || rule.FeedError == "" {
			t.Errorf("after %s: %d hashes, error %q, %v", name, rule.Entries, rule.FeedError, err)
		}
	}

	// The key goes to the server it was entered for and to no other.
	if _, err := svc.Store.SaveRule(ctx, store.Rule{ID: id, Kind: store.RuleHashes, Name: "list", FeedURL: srv.URL + "/elsewhere?token=t-456", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetFeedKey(ctx, id, sealed); err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpdateHashFeed(ctx, id)
	if err == nil || !strings.Contains(err.Error(), "another server") || strings.Contains(err.Error(), "t-456") {
		t.Errorf("a redirect to another server: %v", err)
	}
}
