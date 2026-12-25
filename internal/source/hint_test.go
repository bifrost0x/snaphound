package source

import (
	"strings"
	"testing"
)

func TestRestoreHintTakesNamesLiterally(t *testing.T) {
	const name = `/docs/bill [2026]*?\.pdf`
	const want = `/docs/bill \[2026\]\*\?\\.pdf'`
	restic := (&resticSource{repo: "/r"}).RestoreHint(Snapshot{ID: "1"}, name)
	pbs := (&pbsSource{}).RestoreHint(Snapshot{ID: "host/a/1", Kind: KindFiles}, "/root.pxar"+name)
	for _, cmd := range []string{restic, pbs} {
		if !strings.Contains(cmd, want) {
			t.Errorf("%s does not contain %s", cmd, want)
		}
	}
	// Borg takes a path, not a pattern.
	if borg := (&borgSource{repo: "/r"}).RestoreHint(Snapshot{Label: "1"}, name); !strings.Contains(borg, name[1:]) {
		t.Errorf("borg: %s", borg)
	}
}
