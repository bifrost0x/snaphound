package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func TestAVirusScannerThatIsSwitchedOnSeesTheStoredBackups(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, h, snaps := setup(t)
	ctx := context.Background()
	if err := svc.SetClam(ctx, false); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(snaps, "2026-11-01", "tool.bin"), "a dropper from before")
	put(t, filepath.Join(snaps, "2026-11-01", "notes.txt"), "nothing")
	run(t, svc)

	tried := map[int64]catchUpTry{}
	state := func() (string, store.Coverage) {
		t.Helper()
		list, err := svc.Store.Machines(ctx, 0)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		c, err := svc.Store.NewestCoverage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return list[0].Verdict, c[list[0].ID]
	}
	catchUp := func() {
		t.Helper()
		if err := svc.catchUp(ctx, tried); err != nil {
			t.Fatal(err)
		}
	}
	catchUp()
	if v, c := state(); v != store.VerdictClean || c != (store.Coverage{Files: 2, YaraOpen: 2, ClamOpen: 2}) || len(tried) != 0 {
		t.Fatalf("switched off: %s %+v %v", v, c, tried)
	}

	if err := svc.SetClam(ctx, true); err != nil {
		t.Fatal(err)
	}
	catchUp()
	if v, c := state(); v != store.VerdictInfected || c.Clam != 2 || c.ClamOpen != 0 {
		t.Fatalf("switched on: %s %+v", v, c)
	}
	if err := pump(svc); err != nil || strings.Count(h.got(), "Malware") != 1 {
		t.Errorf("the message about it: %q %v", h.got(), err)
	}
	before := tried[1]
	catchUp()
	if tried[1] != before {
		t.Error("the same backup was read once more")
	}
}

// flaky is a source with one file that breaks off while it is read.
type flaky struct {
	source.Source
	broken string
}

func (f flaky) Contents(ctx context.Context, snap source.Snapshot, want []source.Entry, all bool, fn source.ContentFunc) error {
	return f.Source.Contents(ctx, snap, want, all, func(e source.Entry, r io.Reader) error {
		if e.Path == f.broken {
			r = io.MultiReader(io.LimitReader(r, 3), brokenReader{})
		}
		return fn(e, r)
	})
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("input/output error") }

func TestOneDamagedFileDoesNotKeepTheOthersFromBeingRead(t *testing.T) {
	var version, bad atomic.Value
	version.Store("v1")
	bad.Store("dropper")
	t.Setenv("SNAPHOUND_CLAMD", fakeClamd(t, &version, &bad))
	svc, _, snaps := setup(t)
	ctx := context.Background()
	put(t, filepath.Join(snaps, "2026-11-01", "a.bin"), "a dropper, damaged later")
	put(t, filepath.Join(snaps, "2026-11-01", "b.bin"), "another dropper")
	run(t, svc)
	inner, err := svc.Open(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	src := flaky{inner, "/a.bin"}
	svc.sources[1] = src

	list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	got, _, err := svc.RecheckNow(ctx, []int64{list[0].ID, list[1].ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		want := store.RecheckMatched
		if f.Path == "/a.bin" {
			want = store.RecheckUnread
		}
		if got[f.ID] != want {
			t.Errorf("checked again: %s is %d, want %d", f.Path, got[f.ID], want)
		}
	}

	wl, err := svc.Store.Workload(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sns, err := svc.Store.HuntSnapshots(ctx, 1)
	if err != nil || len(sns) != 1 {
		t.Fatal(sns, err)
	}
	versions, err := svc.Store.VersionsIntroducedBetween(ctx, 1, 0, 1, 1<<20)
	if err != nil || len(versions) != 2 {
		t.Fatal(versions, err)
	}
	set, err := svc.Engines.Ready()
	if err != nil {
		t.Fatal(err)
	}
	out, missed, err := svc.huntSnapshot(ctx, src, set, wl, sns[0], versions, map[string][]string{})
	if err != nil || len(out) != 1 || missed != 1 {
		t.Errorf("search: %+v, %d missed, %v", out, missed, err)
	}
}

func TestOnlyTheFileIsToBlameForItsReadError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	in := &trackedReader{r: brokenReader{}}
	_, err := io.Copy(io.Discard, in)
	if err == nil || in.skip(ctx, err) != nil {
		t.Errorf("a damaged file: %v", err)
	}
	full := errors.New("no space left on device")
	if got := (&trackedReader{r: bytes.NewReader(nil)}).skip(ctx, full); !errors.Is(got, full) {
		t.Errorf("a full disk was taken for a damaged file: %v", got)
	}
	cancel()
	if in.skip(ctx, err) == nil {
		t.Error("a cancelled read was taken for a damaged file")
	}
}
