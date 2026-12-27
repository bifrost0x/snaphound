package service

import (
	"context"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestAMachineOnTheListWithoutABackupAlertsOnce(t *testing.T) {
	svc, h, snaps := setup(t)
	ctx := context.Background()
	daily(t, snaps, 0)
	run(t, svc)
	src, err := svc.Store.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := []store.DiscoveredSnapshot{
		{WorkloadKey: "vm/121", WorkloadName: "vm/121 · webserver", WorkloadKind: "image", NativeID: "x", TakenAt: src[0].CreatedAt},
		{WorkloadKey: "lab\x1fct/7\x1fimages", WorkloadName: "lab: ct/7 (disk images) · proxy", WorkloadKind: "image", NativeID: "y", TakenAt: src[0].CreatedAt},
	}
	// The backups that are there stay: a machine whose backups are all gone is not covered.
	machines, err := svc.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range machines {
		have, err := svc.Store.Snapshots(ctx, w.ID, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		for _, sn := range have {
			found = append(found, store.DiscoveredSnapshot{WorkloadKey: w.Key, WorkloadName: w.Name, WorkloadKind: w.Kind,
				NativeID: sn.NativeID, TakenAt: sn.TakenAt})
		}
	}
	if _, err := svc.Store.SyncSnapshots(ctx, src[0].ID, 100, found); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetExpected(ctx, []string{" NAS ", "nas", "Webserver", "vm/121", "db01", "", "ct/7", "lab: ct/7"}); err != nil {
		t.Fatal(err)
	}
	list, err := svc.Expected(ctx)
	if err != nil || len(list) != 6 {
		t.Fatalf("%+v %v", list, err)
	}
	for _, e := range list {
		if e.Covered != (e.Name != "db01") {
			t.Errorf("%+v", e)
		}
	}
	for range 3 {
		if err := svc.announceExpected(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pump(svc); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(h.got(), "No backup of db01"); n != 1 {
		t.Errorf("%d alerts: %s", n, h.got())
	}
	if err := svc.SetExpected(ctx, []string{strings.Repeat("x", 201)}); err == nil {
		t.Error("a name of 201 characters was accepted")
	}
}
