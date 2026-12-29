package api

import (
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// maxDownloads bounds how many restores run at once.
const maxDownloads = 2

// downloadStall is how long a client may take to accept more data.
const downloadStall = 5 * time.Minute

func (s *Server) requestReadTest(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if _, err := s.Store.Workload(r.Context(), id); err != nil {
		return err
	}
	if err := s.Svc.RequestReadTest(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "workload.read_test", "workload:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusAccepted, nil)
	return nil
}

// restorePath returns the path to restore as people type it, with or without
// the slash at its front.
func restorePath(r *http.Request) string {
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p != "" && !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// restorable resolves the files a download asks for.
func (s *Server) restorable(r *http.Request) (wl store.Workload, sn store.Snapshot, files []store.StoredFile, err error) {
	id, err := pathID(r)
	if err != nil {
		return wl, sn, nil, err
	}
	ctx := r.Context()
	if sn, err = s.Store.Snapshot(ctx, id); err != nil {
		return wl, sn, nil, err
	}
	if wl, err = s.Store.Workload(ctx, sn.WorkloadID); err != nil {
		return wl, sn, nil, err
	}
	switch {
	case sn.Gone:
		err = &httpError{http.StatusConflict, "this snapshot no longer exists in the source"}
	case sn.Seq == nil:
		err = &httpError{http.StatusConflict, "only scanned snapshots can be downloaded; use the restore command instead"}
	case wl.Kind != source.KindFiles:
		err = &httpError{http.StatusConflict, "disk images cannot be downloaded; use the restore command instead"}
	}
	if err != nil {
		return wl, sn, nil, err
	}
	if files, err = s.Store.SnapshotFiles(ctx, sn, restorePath(r)); err != nil {
		return wl, sn, nil, err
	}
	if len(files) == 0 {
		return wl, sn, nil, &httpError{http.StatusNotFound, "the snapshot has no file or folder with this path"}
	}
	return wl, sn, files, nil
}

func (s *Server) downloadSize(w http.ResponseWriter, r *http.Request, _ *principal) error {
	_, _, files, err := s.restorable(r)
	if err != nil {
		return err
	}
	var out struct {
		Files   int   `json:"files"`
		Bytes   int64 `json:"bytes"`
		Flagged int   `json:"flagged"`
	}
	for _, f := range files {
		if f.Flagged {
			out.Flagged++
			continue
		}
		out.Files++
		out.Bytes += f.Size
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

var fileNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// download streams files of a snapshot as a ZIP archive. It only reads the
// repository; where the files go is up to the browser.
func (s *Server) download(w http.ResponseWriter, r *http.Request, p *principal) error {
	// A link on another site must not start one.
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		return errForbidden
	}
	wl, sn, files, err := s.restorable(r)
	if err != nil {
		return err
	}
	keep := files[:0]
	for _, f := range files {
		if !f.Flagged {
			keep = append(keep, f)
		}
	}
	if len(keep) == 0 {
		return &httpError{http.StatusConflict, "all of these files are infected or encrypted"}
	}
	select {
	case s.downloads <- struct{}{}:
		defer func() { <-s.downloads }()
	default:
		return &httpError{http.StatusTooManyRequests, "two downloads are running already; wait until one is finished"}
	}
	what := r.URL.Query().Get("path")
	s.audit(r, p, "snapshot.download", "snapshot:"+strconv.FormatInt(sn.ID, 10), fmt.Sprintf("%d files, path %q", len(keep), what))

	name := wl.Name
	if base := path.Base("/" + what); base != "/" {
		name += "-" + base
	}
	name = strings.Trim(fileNameUnsafe.ReplaceAllString(name, "-"), "-.") + "-" + sn.TakenAt.Format("20060102-1504") + ".zip"
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	// Show the download at once: finding the file can take a while.
	_ = rc.Flush()
	missing, err := s.Svc.WriteZip(r.Context(), &stallWriter{w, rc}, wl, sn, keep)
	if err != nil {
		if r.Context().Err() == nil {
			s.Log.Warn("download failed", "snapshot", sn.ID, "error", err)
		}
		// Too late for an error message. Cutting the connection keeps the
		// browser from taking the archive for a complete one.
		panic(http.ErrAbortHandler)
	}
	if missing > 0 {
		s.Log.Warn("download lacks files", "snapshot", sn.ID, "missing", missing)
	}
	return nil
}

// stallWriter moves the write deadline along with the data.
type stallWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (s *stallWriter) Write(p []byte) (int, error) {
	_ = s.rc.SetWriteDeadline(time.Now().Add(downloadStall))
	return s.w.Write(p)
}
