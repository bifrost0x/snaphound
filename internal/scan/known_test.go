package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestAKnownFileIsSettledByItsHashEverywhere(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	stub := []byte("dropper " + strings.Repeat("stub of an installer ", 40))
	f.withClamd().bad.Store("dropper")
	f.write(day(1), "docs/readme.txt", text(50, "readme"))
	f.write(day(1), "node_modules/pkg/vendor/Stub.exe", stub)
	f.write(day(1), "cache/store/bd/ca0e98", stub)
	f.scanAll()

	malware := func() []store.Finding {
		t.Helper()
		list, _, err := f.st.Findings(ctx, store.FindingFilter{Kind: store.KindMalware}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	check := func(when, verdict, status string, findings int) {
		t.Helper()
		for name, v := range f.verdicts() {
			if v != "scanned/"+verdict {
				t.Errorf("%s: %s is %s, want %s", when, name, v, verdict)
			}
		}
		list := malware()
		if len(list) != findings {
			t.Errorf("%s: %d findings, want %d", when, len(list), findings)
		}
		for _, m := range list {
			if m.Status != status {
				t.Errorf("%s: %s is %s, want %s", when, m.Path, m.Status, status)
			}
			if status == store.StatusFalsePositive && m.StatusBy != "known files: admin" {
				t.Errorf("%s: %s was settled by %q", when, m.Path, m.StatusBy)
			}
		}
	}
	check("before", "infected", store.StatusOpen, 2)

	if err := f.st.AddKnownFile(ctx, malware()[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	check("marked once", "clean", store.StatusFalsePositive, 2)

	// The same content in a later backup under another name is settled as it arrives.
	f.clone(day(1), day(2))
	f.write(day(2), "elsewhere/copy.bin", stub)
	f.scanAll()
	check("new path", "clean", store.StatusFalsePositive, 3)

	// Other content under the path of the known file is not.
	f.clone(day(2), day(3))
	f.write(day(3), "node_modules/pkg/vendor/Stub.exe", []byte("dropper of another kind"))
	f.scanAll()
	if v := f.verdicts()[day(3)]; v != "scanned/infected" {
		t.Errorf("other content under a known path: %s", v)
	}

	known, err := f.st.KnownFiles(ctx)
	sum := sha256.Sum256(stub)
	if err != nil || len(known) != 1 || known[0].SHA256 != hex.EncodeToString(sum[:]) || known[0].AddedBy != "admin" {
		t.Fatalf("list: %+v %v", known, err)
	}

	// Taking the hash off the list opens the findings again, putting it back settles them.
	if err := f.st.SetKnownFiles(ctx, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, m := range malware() {
		if m.SHA256 == known[0].SHA256 && m.Status != store.StatusOpen {
			t.Errorf("%s stayed %s after its hash left the list", m.Path, m.Status)
		}
	}
	if err := f.st.SetKnownFiles(ctx, []store.IOC{{SHA256: known[0].SHA256, Label: "installer stub"}}, "admin"); err != nil {
		t.Fatal(err)
	}

	// A hash list wins over the list of known files.
	id, err := f.st.SaveRule(ctx, store.Rule{Kind: store.RuleHashes, Name: "incident", Enabled: true, Body: known[0].SHA256 + "\n"})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := f.st.IOCMatches(ctx, id, 100)
	if err != nil || len(matches) == 0 {
		t.Fatalf("hash list: %d %v", len(matches), err)
	}
	if _, err := f.st.AddFindings(ctx, matches); err != nil {
		t.Fatal(err)
	}
	for _, m := range malware() {
		if m.SHA256 == known[0].SHA256 && m.Status != store.StatusOpen {
			t.Errorf("%s is %s although its hash is on a hash list", m.Path, m.Status)
		}
	}
	if v := f.verdicts()[day(1)]; v != "scanned/infected" {
		t.Errorf("content on a hash list and on the list of known files: %s", v)
	}
	for _, m := range malware() {
		if m.SHA256 == known[0].SHA256 {
			if err := f.st.AddKnownFile(ctx, m.ID, "admin"); !errors.Is(err, store.ErrNotKnowable) {
				t.Errorf("content on a hash list was accepted as known: %v", err)
			}
			break
		}
	}
}
