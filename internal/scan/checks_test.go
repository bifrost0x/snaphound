package scan

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/execx"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Several batches are checked while the reading goes on. None may get lost.
func TestEveryBatchIsChecked(t *testing.T) {
	if !execx.Available("yr") {
		t.Skip("YARA-X is not installed")
	}
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.sc.Engines.Build(ctx, []string{`rule marked { strings: $a = "EVILMARK" condition: $a }`}); err != nil {
		t.Fatal(err)
	}
	const files = 5*spoolFiles + 7
	for i := range files {
		body := fmt.Sprintf("file %d", i)
		if i%100 == 0 {
			body += " EVILMARK"
		}
		f.write(day(1), fmt.Sprintf("d/%04d", i), []byte(body))
	}
	f.scanAll()
	_, n, err := f.st.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || n != (files+99)/100 {
		t.Errorf("%d findings, %v; want %d", n, err, (files+99)/100)
	}
	if left, _ := os.ReadDir(f.sc.Options.SpoolDir); len(left) != 0 {
		t.Errorf("%d spool directories left behind", len(left))
	}
}

// A scan whose engine fails must end with that failure, not as clean.
func TestAFailingEngineEndsTheScan(t *testing.T) {
	f := newFixture(t)
	for i := range 2 * spoolFiles {
		f.write(day(1), fmt.Sprintf("d/%04d", i), []byte(fmt.Sprint(i)))
	}
	ctx := context.Background()
	f.sc.Engines = engine.NewManager(t.TempDir(), brokenClamd(t))
	if _, err := f.sc.Engines.Build(ctx, nil); err != nil {
		t.Fatal(err)
	}
	snaps, err := f.src.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 100, []store.DiscoveredSnapshot{{WorkloadKey: snaps[0].Workload,
		WorkloadName: snaps[0].WorkloadName, WorkloadKind: snaps[0].Kind, NativeID: snaps[0].ID, TakenAt: snaps[0].Time}}); err != nil {
		t.Fatal(err)
	}
	sn, ok, err := f.st.ClaimNextScan(ctx, true)
	if err != nil || !ok {
		t.Fatalf("nothing to scan: %v", err)
	}
	wl, err := f.st.Workload(ctx, sn.WorkloadID)
	if err != nil {
		t.Fatal(err)
	}
	err = f.sc.Scan(ctx, f.src, wl, sn)
	if err == nil || !strings.Contains(err.Error(), "clamav") {
		t.Errorf("got %v, want the failure of the engine", err)
	}
	if left, _ := os.ReadDir(f.sc.Options.SpoolDir); len(left) != 0 {
		t.Errorf("%d spool directories left behind", len(left))
	}
}

// brokenClamd tells its version and hangs up on everything else.
func brokenClamd(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cmd := make([]byte, 9)
			if n, _ := c.Read(cmd); strings.HasPrefix(string(cmd[:n]), "zVERSION") {
				_, _ = c.Write([]byte("ClamAV 1/1\x00"))
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}
