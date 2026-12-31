package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// The steps of a scan go through the staged files a fixed number of times. With
// one pass for each result this test would take minutes.
func TestManyStagedFiles(t *testing.T) {
	const n = 20_000
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Every content is there twice; only the first file is read.
	var files []StagedFile
	var read []Analysed
	var failed []string
	for i := range n {
		id := fmt.Sprintf("c%07d", i*7919%n)
		files = append(files,
			StagedFile{Path: fmt.Sprintf("/a/%d.jpg", i), ContentID: id, Size: 5000},
			StagedFile{Path: fmt.Sprintf("/b/%d", i), ContentID: id, Size: 5000})
		a := Analysed{Path: files[2*i].Path, SHA256: "sha-" + id, Entropy: 7.9, HighFrac: 1, Type: "data", Flags: FlagAnalysed | FlagMismatch | FlagYara}
		read = append(read, a)
		if i%2 == 0 {
			failed = append(failed, a.SHA256)
		}
	}
	files = append(files, StagedFile{Path: "/unread", ContentID: "other", Size: 1}, StagedFile{Path: "/no-id", Size: 1})
	for _, err := range []error{
		st.StageManifest(ctx, 1, files),
		st.StageAnalysis(ctx, 1, read),
		st.StageSameContent(ctx, 1),
		st.MarkUnchecked(ctx, 1, []string{"sha-c0000000"}, failed),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	count := func(where string) (c int) {
		t.Helper()
		if err := st.r.QueryRowContext(ctx, `SELECT count(*) FROM stage_manifest WHERE `+where).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for where, want := range map[string]int{
		`path LIKE '/b/%' AND sha256 = 'sha-' || content_id AND entropy = 7.9 AND high_frac = 1 AND ftype = 'data'`: n,
		`path LIKE '/a/%' AND flags & 8 <> 0`:            n,
		`path LIKE '/b/%' AND flags & 8 <> 0`:            0, // the extension is that of another file
		`flags & 1 = 0 AND sha256 <> ''`:                 n, // half of the contents, two files each
		`flags & 257 = 257`:                              n,
		`flags & 16 <> 0`:                                2,
		`path IN ('/unread', '/no-id') AND flags = 0`:    2,
		`path IN ('/unread', '/no-id') AND sha256 <> ''`: 0,
	} {
		if got := count(where); got != want {
			t.Errorf("%s: %d, want %d", where, got, want)
		}
	}
}
