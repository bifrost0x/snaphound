package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

// check checks the backup with that number, scanned or not.
func (f *fixture) check(id string, req CheckRequest) (CheckResult, error) {
	f.t.Helper()
	ctx := context.Background()
	wl, err := f.st.Workload(ctx, 1)
	if err != nil {
		f.t.Fatal(err)
	}
	list, err := f.st.Snapshots(ctx, 1, store.Page{})
	if err != nil {
		f.t.Fatal(err)
	}
	if req.Progress == nil {
		req.Progress = func(done, total int) {
			if done > total {
				f.t.Errorf("%d of %d done", done, total)
			}
		}
	}
	for _, sn := range list {
		if sn.NativeID == id {
			return f.sc.Check(ctx, f.src, wl, sn, req)
		}
	}
	f.t.Fatalf("no backup %s", id)
	return CheckResult{}, nil
}

func TestACheckReadsWhatAnEngineHasSeenAlready(t *testing.T) {
	f := newFixture(t)
	src := newMem(map[string][]byte{"/a": []byte("a dropper"), "/copy": []byte("a dropper"), "/b": []byte("fine")})
	f.use(src)
	c := f.withClamd()
	f.scanAll()
	f.expect("clean")

	// Signatures of today know the file; the version is the same on purpose,
	// so that only a new look can tell.
	c.bad.Store("dropper")
	asked := time.Now().Add(time.Second)
	res, err := f.check("s01", CheckRequest{Clam: true, Since: asked})
	if err != nil || res.Files != 3 || res.Done != 3 || res.Found != 2 || !res.Indexed {
		t.Fatalf("%+v %v", res, err)
	}
	f.expect("infected")

	// The same request does not read the same content twice, the next one does.
	reads := src.reads["/b"]
	res, err = f.check("s01", CheckRequest{Clam: true, Since: asked.Add(-time.Hour)})
	if err != nil || res.Known != 3 || res.Done != 3 || src.reads["/b"] != reads {
		t.Errorf("the same request: %+v %v", res, err)
	}
	if res, err = f.check("s01", CheckRequest{Clam: true, Since: time.Now().Add(time.Hour)}); err != nil || res.Known != 0 || src.reads["/b"] != reads+1 {
		t.Errorf("a later request: %+v %v", res, err)
	}
	f.expect("infected")
	if _, err := f.check("s01", CheckRequest{Yara: true}); err == nil {
		t.Error("a check with YARA passed without any rule")
	}
}

func TestACheckTellsWhatTheBackupLost(t *testing.T) {
	f := newFixture(t)
	src := newMem(map[string][]byte{"/a": []byte("aaaa"), "/b": []byte("bbbb"), "/c": []byte("cccc"), "/d": []byte("dddd")})
	f.use(src)
	f.scanAll()
	src.broken["/a"] = true
	src.short["/b"] = true
	src.snaps[0]["/c"] = []byte("CCCC")
	res, err := f.check("s01", CheckRequest{})
	if err != nil || res.Done != 1 || res.Unreadable != 2 || res.Changed != 1 || len(res.Bad) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	f.expect("clean") // the scan had read them; the check reports, it does not judge
}

func TestACheckCatchesUpOnWhatTheScanCouldNotRead(t *testing.T) {
	f := newFixture(t)
	src := newMem(docs(60, func(int) []byte { return text(400, "x") }, ""))
	f.use(src)
	f.withClamd()
	f.scanAll()

	next := merge(src.snaps[0], map[string][]byte{"/new.txt": text(400, "new")})
	src.broken["/new.txt"] = true
	src.snaps = append(src.snaps, next)
	f.scanAll()
	f.expect("clean", "unknown")
	if res, err := f.check("s02", CheckRequest{Clam: true}); err != nil || res.Unread != 1 || res.Recovered != 0 {
		t.Fatalf("still broken: %+v %v", res, err)
	}
	f.expect("clean", "unknown")

	src.broken = map[string]bool{}
	res, err := f.check("s02", CheckRequest{Clam: true})
	if err != nil || res.Unread != 0 || res.Recovered != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	f.expect("clean", "clean")
	if c := f.coverage(2); c.Files != 61 || c.Clam != 61 {
		t.Errorf("coverage: %+v", c)
	}
}

func TestACheckNoticesEncryptionThatTheScanCouldNotRead(t *testing.T) {
	f := newFixture(t)
	src := newMem(docs(60, func(int) []byte { return text(400, "x") }, ""))
	f.use(src)
	f.scanAll()
	src.down = true
	enc := docs(60, func(int) []byte { return random(20000) }, "")
	src.snaps = append(src.snaps, enc, enc)
	f.scanAll()
	f.expect("clean", "unknown", "unknown")
	src.down = false
	// An older backup is only compared: judging it would rewrite what came after.
	if _, err := f.check("s02", CheckRequest{}); err != nil {
		t.Fatal(err)
	}
	f.expect("clean", "unknown", "unknown")
	if res, err := f.check("s03", CheckRequest{}); err != nil || res.Recovered != 60 || res.Found != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	f.expect("clean", "unknown", "suspicious")
	// Looking again must not take the alarm back, nor raise it twice.
	if _, err := f.check("s03", CheckRequest{}); err != nil {
		t.Fatal(err)
	}
	f.expect("clean", "unknown", "suspicious")
	src.snaps = append(src.snaps, enc)
	f.scanAll()
	f.expect("clean", "unknown", "suspicious", "suspicious")
	_, n, err := f.st.Findings(context.Background(), store.FindingFilter{Kind: store.KindAnomaly}, store.Page{})
	if err != nil || n != 1 {
		t.Errorf("%d findings, %v", n, err)
	}
}

func TestABackupOutsideTheHistoryIsCheckedOnItsOwn(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	src := newMem(map[string][]byte{"/old": []byte("a dropper"), "/x": []byte("fine"), "/big": make([]byte, 100)}, map[string][]byte{"/x": []byte("fine")})
	f.use(src)
	c := f.withClamd()
	c.bad.Store("dropper")
	f.sc.Options.MaxFileSize = 50
	snaps, err := src.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found []store.DiscoveredSnapshot
	for _, s := range snaps {
		found = append(found, store.DiscoveredSnapshot{WorkloadKey: s.Workload, WorkloadName: s.WorkloadName,
			WorkloadKind: s.Kind, NativeID: s.ID, TakenAt: s.Time})
	}
	if _, err := f.st.SyncSnapshots(ctx, f.srcID, 1, found); err != nil { // the older one is left out
		t.Fatal(err)
	}
	f.scanAll()
	src.broken["/x"] = true
	res, err := f.check("s01", CheckRequest{Clam: true})
	if err != nil || res.Indexed || res.Files != 3 || res.TooLarge != 1 || res.Done != 1 || res.Unreadable != 1 || res.Found != 1 ||
		len(res.Matches) != 1 || res.Matches[0] != (CheckMatch{Path: "/old", Engine: "clamav", Rule: "Test.Sig"}) {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Serious != 1 {
		t.Errorf("%d serious matches", res.Serious)
	}

	// Nobody is alarmed about a file that is on the list of known files, until
	// a hash list names it, nor about a machine that keeps malware on purpose.
	sum := sha256.Sum256([]byte("a dropper"))
	known := []store.IOC{{SHA256: hex.EncodeToString(sum[:]), Label: "ours"}}
	if err := f.st.SetKnownFiles(ctx, known, "admin"); err != nil {
		t.Fatal(err)
	}
	if res, err = f.check("s01", CheckRequest{Clam: true}); err != nil || res.Found != 1 || res.Serious != 0 || !res.Matches[0].Expected {
		t.Errorf("a known file: %+v %v", res, err)
	}
	if err := f.st.SetKnownFiles(ctx, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetHoldsMalware(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	if res, err = f.check("s01", CheckRequest{Clam: true}); err != nil || res.Found != 1 || res.Serious != 0 {
		t.Errorf("a machine that keeps malware: %+v %v", res, err)
	}

	// What the engines do not get to see is said.
	f.sc.Options.EngineMaxSize = 5
	if res, err = f.check("s01", CheckRequest{Clam: true}); err != nil || res.TooLarge != 2 || res.Done != 0 || res.Unreadable != 1 || res.Found != 0 {
		t.Errorf("too large for the engines: %+v %v", res, err)
	}
	if got := f.verdicts(); got["s01"] != "skipped/unknown" || got["s02"] != "scanned/clean" {
		t.Errorf("the history changed: %v", got)
	}
}
