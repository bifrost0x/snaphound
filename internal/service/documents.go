package service

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/bifrost0x/snaphound/internal/analyze"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Office documents and PDFs are read for sensitive data since a later
// version than the one that read most backups. The ones already stored are
// read once from the newest backup of each machine, so that they are not
// left out until somebody changes them.
const documentsRead = "documents_read"

// readStoredDocuments catches up on the machines that are not done. It is
// called again until every machine could be read.
func (s *Service) readStoredDocuments(ctx context.Context) error {
	if !s.cfg.Scan.Sensitive {
		return nil
	}
	if done, err := s.Store.Setting(ctx, documentsRead); err != nil || done == "1" {
		return err
	}
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return err
	}
	var errs []error
	for _, w := range list {
		if w.Kind != source.KindFiles {
			continue
		}
		key := fmt.Sprintf("%s.%d", documentsRead, w.ID)
		if done, err := s.Store.Setting(ctx, key); err != nil {
			return err
		} else if done == "1" {
			continue
		}
		n, err := s.readDocumentsOf(ctx, w.ID)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			errs = append(errs, fmt.Errorf("%s: %w", w.Name, err))
			continue
		}
		if n > 0 {
			s.Log.Info("documents of stored backups read for sensitive data", "workload", w.Name, "findings", n)
		}
		if err := s.Store.SetSetting(ctx, key, "1"); err != nil {
			return err
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return s.Store.SetSetting(ctx, documentsRead, "1")
}

// readDocumentsOf reads the documents in the newest backup of a machine and
// stores what it finds with the file versions that are known already.
func (s *Service) readDocumentsOf(ctx context.Context, workloadID int64) (int, error) {
	wl, err := s.Store.Workload(ctx, workloadID)
	if err != nil {
		return 0, err
	}
	snaps, err := s.Store.HuntSnapshots(ctx, workloadID)
	if err != nil || len(snaps) == 0 {
		return 0, err
	}
	sn := snaps[len(snaps)-1]
	type version struct {
		id, size int64
		sha      string
	}
	docs := map[string]version{}
	err = s.Store.EachVersionIn(ctx, workloadID, *sn.Seq, func(id int64, path string, size int64, sha string) error {
		if analyze.IsDocument(path) && size <= analyze.DocLimit {
			docs[path] = version{id, size, sha}
		}
		return nil
	})
	if err != nil || len(docs) == 0 {
		return 0, err
	}
	defer s.begin(WorkDocuments)()
	a, err := s.Open(ctx, wl.SourceID)
	if err != nil {
		return 0, err
	}
	snap := source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}
	var want []source.Entry
	err = a.Manifest(ctx, snap, func(e source.Entry) error {
		snap.Size += e.Size
		if v, ok := docs[e.Path]; ok && v.size == e.Size {
			want = append(want, e)
		}
		return nil
	})
	if err != nil || len(want) == 0 {
		return 0, err
	}
	var found []store.VersionFinding
	err = a.Contents(ctx, snap, want, false, func(e source.Entry, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		an := analyze.New(true)
		an.Named(e.Path)
		in := &trackedReader{r: r}
		if _, err := io.Copy(an, io.LimitReader(in, analyze.DocLimit+1)); err != nil {
			return in.skip(ctx, err)
		}
		res := an.Finish(e.Path)
		// Only the very content that is stored is what the finding is about.
		if v := docs[e.Path]; res.SHA256 == v.sha && len(res.Sensitive) > 0 {
			top := analyze.TopCategory(res.Sensitive)
			detail := map[string]any{}
			for category, n := range res.Sensitive {
				detail[category] = n
			}
			if excerpt := res.Excerpts[top]; excerpt != "" {
				detail["excerpt"] = excerpt
			}
			found = append(found, store.VersionFinding{
				FileVersionID: v.id, Kind: store.KindSensitive, Severity: "info", Engine: "patterns", Rule: top, Detail: detail,
			})
		}
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return 0, err
	}
	return s.Store.AddFindings(ctx, found)
}
