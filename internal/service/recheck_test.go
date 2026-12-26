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
				if cmd, _ := r.ReadString(0); cmd == "zVERSION\x00" {
					_, _ = io.WriteString(conn, version.Load().(string)+"\x00")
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
