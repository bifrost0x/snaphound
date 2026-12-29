package service

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestTheAddressForMessages(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	if got := svc.Link("/x"); got != "" {
		t.Errorf("a link without an address: %q", got)
	}
	for _, bad := range []string{"javascript:alert(1)", "ftp://a", "https://", "https://u:p@a.example", "https://a.example/?q=1", "a.example", "https://a.example/#x"} {
		if svc.SetLink(ctx, bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := svc.SetLink(ctx, "http://snaphound.lan:8484/"); err != nil {
		t.Fatal(err)
	}
	if got := svc.Link("/workloads/1"); got != "http://snaphound.lan:8484/workloads/1" {
		t.Errorf("link %q", got)
	}
	svc.cfg.PublicURL = "https://fixed.example"
	if got := svc.Link("/"); got != "https://fixed.example/" {
		t.Errorf("the environment does not win: %q", got)
	}
	if svc.SetLink(ctx, "https://other.example") == nil {
		t.Error("the address of the environment was changed")
	}
}

func TestMessagesUseTheZoneOfTheReaderWhereTheServerHasNone(t *testing.T) {
	svc, _, _ := setup(t)
	old := time.Local
	defer func() { time.Local = old }()
	at := time.Date(2026, 1, 31, 23, 30, 0, 0, time.UTC)
	time.Local = time.UTC
	if got := svc.stamp(at); got != "2026-01-31 23:30 UTC" {
		t.Errorf("without a zone: %s", got)
	}
	if svc.SetZone(context.Background(), "../etc/passwd") == nil || svc.SetZone(context.Background(), "") == nil {
		t.Error("accepted a zone that is none")
	}
	if err := svc.SetZone(context.Background(), "Europe/Berlin"); err != nil {
		t.Fatal(err)
	}
	if got := svc.stamp(at); got != "2026-02-01 00:30 CET" {
		t.Errorf("zone of the reader: %s", got)
	}
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	time.Local = ny
	if got := svc.stamp(at); got != "2026-01-31 18:30 EST" {
		t.Errorf("the zone of the server does not win: %s", got)
	}
}

// The file has to be one that a person can judge, from a backup that is clean.
func TestAPracticeRestoreTakesAFileOneCanOpen(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	if f, err := svc.PickPractice(ctx); err != nil || f != nil {
		t.Fatalf("without a backup: %+v %v", f, err)
	}
	day := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	put(t, filepath.Join(snaps, day, "lib/tool.so"), strings.Repeat("binary ", 100))
	put(t, filepath.Join(snaps, day, "home/.cache/page.txt"), strings.Repeat("cache ", 100))
	put(t, filepath.Join(snaps, day, "docs/empty.txt"), "")
	put(t, filepath.Join(snaps, day, "docs/letter.txt"), strings.Repeat("Dear all, ", 100))
	for i := range 9 { // no link can name them
		put(t, filepath.Join(snaps, day, fmt.Sprintf("docs/\xff%d.txt", i)), strings.Repeat("odd name ", 100))
	}
	run(t, svc)
	f, err := svc.PickPractice(ctx)
	if err != nil || f == nil || !strings.HasSuffix(f.Path, "docs/letter.txt") || f.Name != "nas" {
		t.Fatalf("picked %+v %v", f, err)
	}
	if err := svc.SavePractice(ctx, Practice{Workload: f.Name, Path: f.Path, OK: true}); err != nil {
		t.Fatal(err)
	}
	if g, err := svc.Guide(ctx); err != nil || g.Practice == nil || !g.Practice.OK || time.Since(g.Practice.At) > time.Minute {
		t.Errorf("guide %+v %v", g, err)
	}
}

// Whoever reads the alert on a phone needs the next step and the way there.
func TestAnAlertSaysWhatToDo(t *testing.T) {
	svc, h, snaps := setup(t)
	if err := svc.SetLink(context.Background(), "http://snaphound.lan"); err != nil {
		t.Fatal(err)
	}
	for d := 2; d >= 1; d-- {
		day := time.Now().AddDate(0, 0, -d).Format("2006-01-02")
		n := 60
		if d == 1 {
			n = 2
		}
		for i := range n {
			put(t, filepath.Join(snaps, day, fmt.Sprintf("d/%02d.txt", i)), strings.Repeat(fmt.Sprint("report ", i), 100))
		}
	}
	run(t, svc)
	list, err := svc.Store.WorkloadSummaries(context.Background(), 0)
	if err != nil || len(list) != 1 || list[0].Verdict != store.VerdictSuspicious {
		t.Fatalf("%+v %v", list, err)
	}
	if err := pump(svc); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	text := strings.Join(h.texts, "\n")
	for _, want := range []string{"Do not let your backup program delete old backups", "the last clean one was taken " + svc.stamp(*list[0].LastCleanAt)} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %s", want, text)
		}
	}
	if want := fmt.Sprintf("http://snaphound.lan/workloads/%d", list[0].ID); !strings.Contains(strings.Join(h.links, " "), want) {
		t.Errorf("links %v, want %s", h.links, want)
	}
}

func TestTheGuideNamesMachinesWithoutABackup(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	if err := svc.SetExpected(ctx, []string{"nas"}); err != nil {
		t.Fatal(err)
	}
	g, err := svc.Guide(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g.Expected != 1 || len(g.Missing) != 1 || g.Missing[0] != "nas" {
		t.Errorf("expected %d, missing %v", g.Expected, g.Missing)
	}
}
