package service

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/store"
)

// fakeClamd answers like clamd and calls content with the word in bad malware.
func fakeClamd(t *testing.T, version, bad *atomic.Value) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				cmd, _ := r.ReadString(0)
				if cmd == "zVERSION\x00" {
					_, _ = io.WriteString(conn, version.Load().(string)+"\x00")
				}
				if cmd != "zINSTREAM\x00" {
					return
				}
				var data strings.Builder
				for {
					var n uint32
					if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 {
						break
					}
					_, _ = io.CopyN(&data, r, int64(n))
				}
				reply := "stream: OK\x00"
				if strings.Contains(data.String(), bad.Load().(string)) {
					reply = "stream: Test.Sig FOUND\x00"
				}
				_, _ = io.WriteString(conn, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestAFindingIsReadAgainWithTheRulesOfToday(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "tool.bin"), "a dropper, says the first signature")
	put(t, filepath.Join(snaps, "2026-11-01", "notes.txt"), "nothing")
	run(t, svc)

	expect := func(when, status, by, verdict string, readAgain bool) {
		t.Helper()
		list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: findings %v %v", when, list, err)
		}
		f := list[0]
		if f.Status != status || f.StatusBy != by {
			t.Errorf("%s: the finding is %s by %q, want %s by %q", when, f.Status, f.StatusBy, status, by)
		}
		if f.Evidence == nil || (f.Evidence.ReadAgain != nil) != readAgain || f.Evidence.Confirmed {
			t.Errorf("%s: evidence %+v", when, f.Evidence)
		}
		sn, err := svc.Store.Snapshots(ctx, f.WorkloadID, store.Page{})
		if err != nil || len(sn) != 1 || sn[0].Verdict != verdict {
			t.Errorf("%s: snapshots %+v %v, want %s", when, sn, err, verdict)
		}
	}
	signatures := func(v, word string) {
		t.Helper()
		version.Store(v)
		bad.Store(word)
		if err := svc.ReloadRules(ctx); err != nil {
			t.Fatal(err)
		}
		if err := svc.RecheckFindings(ctx); err != nil {
			t.Fatal(err)
		}
	}
	expect("scanned", store.StatusOpen, "", "infected", false)

	signatures("v1", "dropper")
	expect("read again, same signatures", store.StatusOpen, "", "infected", true)

	// The signature that matched was withdrawn.
	signatures("v2", "something else")
	expect("signature gone", store.StatusFalsePositive, store.NoMatchBy, "clean", true)

	// It is read again with the next rule set.
	due, err := svc.Store.RecheckDue(ctx, "any other set", 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("a finding that was ruled out is not read again: %v %v", due, err)
	}

	signatures("v3", "dropper")
	expect("signature back", store.StatusOpen, "", "infected", true)

	// A decision of a person outlasts the signatures.
	list, _, _ := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err := svc.Store.SetFindingStatus(ctx, list[0].ID, store.StatusAcknowledged, "admin", false); err != nil {
		t.Fatal(err)
	}
	signatures("v4", "something else")
	expect("acknowledged", store.StatusAcknowledged, "admin", "infected", true)
	if err := svc.Store.SetFindingStatus(ctx, list[0].ID, store.StatusOpen, "", false); err != nil {
		t.Fatal(err)
	}

	// A machine that keeps malware on purpose.
	signatures("v5", "dropper")
	if err := svc.Store.SetHoldsMalware(ctx, list[0].WorkloadID, true); err != nil {
		t.Fatal(err)
	}
	expect("held on purpose", store.StatusFalsePositive, store.HeldBy, "clean", true)
	put(t, filepath.Join(snaps, "2026-11-02", "tool.bin"), "a dropper, says the first signature")
	put(t, filepath.Join(snaps, "2026-11-02", "more.bin"), "another dropper")
	run(t, svc)
	all, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || len(all) < 2 {
		t.Fatalf("findings of the second backup: %v %v", all, err)
	}
	for _, f := range all {
		if f.Status != store.StatusFalsePositive || f.StatusBy != store.HeldBy {
			t.Errorf("%s on a machine that holds malware is %s by %q", f.Path, f.Status, f.StatusBy)
		}
	}
	if err := svc.Store.SetHoldsMalware(ctx, list[0].WorkloadID, false); err != nil {
		t.Fatal(err)
	}
	all, _, _ = svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware, Status: store.StatusOpen}, store.Page{})
	if len(all) < 2 {
		t.Errorf("without the mark %d findings are open", len(all))
	}
	if err := svc.Store.SetHoldsMalware(ctx, 999, true); err == nil {
		t.Error("a machine that does not exist was marked")
	}
}

func TestAFindingTakesTheRankItsRuleHasToday(t *testing.T) {
	weak := func(rule string) bool { return rule == "SUSP_Thing" || rule == "HKTL_socat" }
	yara := func(rules ...string) []engine.Match {
		var out []engine.Match
		for _, r := range rules {
			out = append(out, engine.Match{Engine: "yara", Rule: r})
		}
		return out
	}
	clam := []engine.Match{{Engine: "clamav", Rule: "Win.Trojan.X"}}
	loose := []engine.Match{{Engine: "yara", Rule: "Family_A", Weak: true}}
	for name, c := range map[string]struct {
		engine, rule string
		matches      []engine.Match
		want         int
	}{
		"nothing matches":                      {"yara", "Family_A", nil, store.RecheckGone},
		"its rule matches":                     {"yara", "Family_A", yara("Family_A"), store.RecheckStrong},
		"its rule is weak today":               {"yara", "SUSP_Thing", yara("SUSP_Thing"), store.RecheckWeak},
		"a weak rule that counts in full now":  {"yara", "Was_Weak", yara("Was_Weak"), store.RecheckStrong},
		"its rule matches loosely":             {"yara", "Family_A", loose, store.RecheckWeak},
		"only a loose match of another rule":   {"yara", "Family_B", loose, store.RecheckGone},
		"only a weak rule is left":             {"yara", "Family_A", yara("HKTL_socat"), store.RecheckGone},
		"another rule calls it malware":        {"yara", "Family_A", yara("HKTL_socat", "Family_B"), store.RecheckMatched},
		"the other engine calls it malware":    {"yara", "Family_A", clam, store.RecheckMatched},
		"a signature of ClamAV matches":        {"clamav", "Win.Trojan.X", clam, store.RecheckMatched},
		"ClamAV is silent, a weak rule is not": {"clamav", "Win.Trojan.X", yara("SUSP_Thing"), store.RecheckGone},
	} {
		if got := judgeAgain(store.RecheckItem{Engine: c.engine, Rule: c.rule}, c.matches, weak); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

func TestMalwareFoundLaterInAnOldBackupIsReported(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a"), "one")
	put(t, filepath.Join(snaps, "2026-11-02", "a"), "one")
	run(t, svc)
	if err := pump(svc); err != nil || strings.Contains(h.got(), "Malware") {
		t.Fatalf("clean backups: %q %v", h.got(), err)
	}
	// The hash becomes known after the backups were scanned.
	const one = "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed"
	id, err := svc.Store.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "later", Enabled: true, Body: one + "\n"})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := svc.MatchHashList(ctx, id); err != nil || n == 0 {
		t.Fatalf("match the list: %d %v", n, err)
	}
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 1 {
		t.Errorf("malware in backups scanned before: %q %v", h.got(), err)
	}
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 1 {
		t.Errorf("reported twice: %q %v", h.got(), err)
	}
}

func TestAFindingIsCheckedAgainOnRequest(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "tool.bin"), "a dropper, says the first signature")
	run(t, svc)
	list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || len(list) != 1 {
		t.Fatalf("findings %v %v", list, err)
	}
	id := list[0].ID

	// The same signature still matches: the finding stays and says so.
	got, _, err := svc.RecheckNow(ctx, []int64{id, 9999})
	if err != nil || got[id] != store.RecheckMatched || got[9999] != RecheckNoFile {
		t.Fatalf("checked again with the same signatures: %v %v", got, err)
	}
	f, _ := svc.Store.Finding(ctx, id)
	if f.Status != store.StatusOpen || f.Evidence == nil || f.Evidence.ReadAgain == nil || f.Evidence.Confirmed {
		t.Errorf("a finding that matched again: %s, evidence %+v", f.Status, f.Evidence)
	}

	// The signature was withdrawn; nobody waits for the next round.
	version.Store("v2")
	bad.Store("something else")
	if err := svc.ReloadRules(ctx); err != nil {
		t.Fatal(err)
	}
	got, _, err = svc.RecheckNow(ctx, []int64{id})
	if err != nil || got[id] != store.RecheckGone {
		t.Fatalf("checked again without the signature: %v %v", got, err)
	}
	f, _ = svc.Store.Finding(ctx, id)
	if f.Status != store.StatusFalsePositive || f.StatusBy != store.NoMatchBy {
		t.Errorf("a finding no rule matches is %s by %q", f.Status, f.StatusBy)
	}

	// A finding somebody marked as seen is read, and left as it is.
	version.Store("v3")
	bad.Store("dropper")
	if err := svc.ReloadRules(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _, err = svc.RecheckNow(ctx, []int64{id}); err != nil || got[id] != store.RecheckMatched {
		t.Fatalf("checked again with the signature back: %v %v", got, err)
	}
	if f, _ = svc.Store.Finding(ctx, id); f.Status != store.StatusOpen {
		t.Errorf("a finding that matches again is %s", f.Status)
	}
}
