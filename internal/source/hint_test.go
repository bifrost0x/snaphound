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

func TestPBSRestoreHintNamesTheNamespaceAndSkipsFilesInsideMachines(t *testing.T) {
	pbs := &pbsSource{server: "pbs", store: "main"}
	files := Snapshot{ID: "host/a/1", Workload: "cust/a\x1fhost/a", Kind: KindFiles}
	inside := Snapshot{ID: "vm/100/1", Workload: "cust/a\x1fvm/100" + filesSuffix, Kind: KindFiles}
	for _, cmd := range []string{pbs.RestoreHint(files, ""), pbs.RestoreHint(files, "/root.pxar/etc/hosts"), pbs.RestoreHint(inside, "")} {
		if !strings.HasSuffix(cmd, " --ns cust/a") {
			t.Errorf("no namespace: %s", cmd)
		}
	}
	files.Workload = "\x1fhost/a"
	if cmd := pbs.RestoreHint(files, ""); strings.Contains(cmd, "--ns") {
		t.Errorf("a namespace for the root: %s", cmd)
	}
	if cmd := pbs.RestoreHint(inside, "/scsi0/p2/etc/passwd"); cmd != "" {
		t.Errorf("a command that cannot work: %s", cmd)
	}
}
