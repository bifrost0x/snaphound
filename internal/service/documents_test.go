package service

import (
	"archive/zip"
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/snaphound/internal/store"
)

func TestDocumentsOfStoredBackupsAreReadOnce(t *testing.T) {
	svc, _, snaps := setup(t)
	ctx := context.Background()
	var doc bytes.Buffer
	zw := zip.NewWriter(&doc)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<w:p><w:r><w:t>Card on file: 4111 1111 1111 1111</w:t></w:r></w:p>`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// Read by a version that did not look into documents.
	put(t, filepath.Join(snaps, "2026-11-01", "letter.docx"), doc.String())
	put(t, filepath.Join(snaps, "2026-11-01", "plain.docx"), "no document at all")
	run(t, svc)
	findings := func() []store.Finding {
		t.Helper()
		list, _, err := svc.Store.Findings(ctx, store.FindingFilter{Kind: store.KindSensitive}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if list := findings(); len(list) != 0 {
		t.Fatalf("before: %+v", list)
	}

	svc.cfg.Scan.Sensitive = true
	for range 2 {
		if err := svc.readStoredDocuments(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list := findings()
	if len(list) != 1 || list[0].Path != "/letter.docx" || list[0].Rule != "payment_card" {
		t.Fatalf("after: %+v", list)
	}
	if done, _ := svc.Store.Setting(ctx, documentsRead); done != "1" {
		t.Error("the pass is not marked as done")
	}
}
