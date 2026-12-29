package service

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	readTestEvery   = 7 * 24 * time.Hour
	readTestRetry   = 24 * time.Hour
	readTestTimeout = time.Hour
	readTestFiles   = 200
	readTestBytes   = 256 << 20
	readTestNames   = 20
)

// ReadTest tells whether a random sample of the newest backup could be read
// again and still held what the scan had seen.
type ReadTest struct {
	Snapshot int64    `json:"snapshot"`
	Files    int      `json:"files"`
	Bytes    int64    `json:"bytes"`
	Bad      int      `json:"bad"`
	BadPaths []string `json:"bad_paths"`
	// Failures counts the tests in a row that could not be finished.
	Failures int `json:"failures,omitempty"`
}

func (s *Service) sourceSnapshot(wl store.Workload, sn store.Snapshot) source.Snapshot {
	return source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name, Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt, Size: sn.Size}
}

// readBack fetches files of a snapshot and hands them to fn. Entries that the
// snapshot does not list in this size are left out.
func (s *Service) readBack(ctx context.Context, wl store.Workload, sn store.Snapshot, files []store.StoredFile, fn source.ContentFunc) error {
	a, err := s.Open(ctx, wl.SourceID)
	if err != nil {
		return err
	}
	need := make(map[string]int64, len(files))
	for _, f := range files {
		need[f.Path] = f.Size
	}
	snap := s.sourceSnapshot(wl, sn)
	want, err := find(ctx, a, snap, need, func(e source.Entry) bool { return need[e.Path] == e.Size })
	if err != nil || len(want) == 0 {
		return err
	}
	var stats struct {
		Files int `json:"files"`
	}
	_ = json.Unmarshal(sn.Stats, &stats) // without it the files are fetched one by one
	return a.Contents(ctx, snap, want, len(want) == stats.Files, fn)
}

var errFound = errors.New("all files are found")

// find returns the entries for the paths that are the keys of need, as far as
// ok accepts them. It looks no further than it has to: listing all of a large
// backup takes minutes and keeps the backup server busy.
func find[T any](ctx context.Context, a source.Source, snap source.Snapshot, need map[string]T, ok func(source.Entry) bool) ([]source.Entry, error) {
	snap.Dirs = map[string]bool{}
	for p := range need {
		for d := path.Dir(p); !snap.Dirs[d]; d = path.Dir(d) {
			snap.Dirs[d] = true
		}
	}
	var want []source.Entry
	found := map[string]bool{}
	err := a.Manifest(ctx, snap, func(e source.Entry) error {
		if _, wanted := need[e.Path]; !wanted || !ok(e) {
			return nil
		}
		want = append(want, e)
		if found[e.Path] = true; len(found) == len(need) {
			return errFound
		}
		return nil
	})
	if len(found) == len(need) && ctx.Err() == nil {
		err = nil // some tools report the early end in their own words
	}
	return want, err
}

func (s *Service) runReadTest(ctx context.Context, wl store.Workload) error {
	defer s.begin(WorkReadTest)()
	tctx, cancel := context.WithTimeout(ctx, readTestTimeout)
	defer cancel()
	before, err := s.Store.ReadTests(ctx)
	if err != nil {
		return err
	}
	var last ReadTest
	_ = json.Unmarshal(before[wl.ID].Result, &last)
	ev := &notify.Event{
		Type: "read_test", Severity: "high", Workload: wl.Name, URL: s.Link("/workloads/" + strconv.FormatInt(wl.ID, 10)),
		Title: "A backup of " + wl.Name + " cannot be read back",
	}
	res, err := s.readTest(tctx, wl)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		s.Log.Warn("read test failed", "workload", wl.Name, "error", err)
		res.Failures = last.Failures + 1
		// One failure may be a hiccup of the network.
		if res.Failures == 2 {
			ev.Message = "The test that reads random files of the newest backup failed twice in a row. Check the repository."
			ev.Reasons = []string{err.Error()}
			if err := s.queue(ctx, ev); err != nil {
				return err
			}
		}
		return s.Store.SaveReadTest(ctx, wl.ID, res, err.Error())
	}
	if res.Bad > 0 && last.Bad == 0 {
		ev.Message = fmt.Sprintf("Of %s from the newest backup, %d could not be read or no longer hold what they held during the scan. "+
			"Check the repository and its disk.", plural(res.Files, "file"), res.Bad)
		ev.Reasons = res.BadPaths
		if err := s.queue(ctx, ev); err != nil {
			return err
		}
	}
	return s.Store.SaveReadTest(ctx, wl.ID, res, "")
}

func (s *Service) readTest(ctx context.Context, wl store.Workload) (ReadTest, error) {
	res := ReadTest{BadPaths: []string{}}
	sn, err := s.Store.SnapshotBySeq(ctx, wl.ID, wl.HeadSeq)
	if err != nil {
		return res, err
	}
	res.Snapshot = sn.ID
	files, err := s.Store.SampleFiles(ctx, wl.ID, readTestBytes/4, readTestFiles)
	if err != nil {
		return res, err
	}
	left := map[string]string{}
	for i, f := range files {
		if res.Bytes+f.Size > readTestBytes {
			files = files[:i]
			break
		}
		res.Bytes += f.Size
		left[f.Path] = f.SHA256
	}
	if res.Files = len(files); res.Files == 0 {
		return res, nil
	}
	err = s.readBack(ctx, wl, sn, files, func(e source.Entry, r io.Reader) error {
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			return ctx.Err() // the file stays in the list of bad ones
		}
		if hex.EncodeToString(h.Sum(nil)) == left[e.Path] {
			delete(left, e.Path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, source.ErrNoContent) {
		return res, err
	}
	if errors.Is(err, source.ErrNoContent) {
		res.Files, res.Bytes = 0, 0
		return res, nil
	}
	for _, f := range files {
		if _, bad := left[f.Path]; bad {
			if res.Bad++; len(res.BadPaths) < readTestNames {
				res.BadPaths = append(res.BadPaths, f.Path)
			}
		}
	}
	return res, nil
}

// RequestReadTest repeats the read test of a workload soon.
func (s *Service) RequestReadTest(ctx context.Context, workloadID int64) error {
	if err := s.Store.ForgetReadTest(ctx, workloadID); err != nil {
		return err
	}
	s.ask(s.readAsked, workloadID)
	select {
	case s.drill <- struct{}{}:
	default:
	}
	return nil
}

// missingName is the file in a restored archive that names what it lacks.
const missingName = "SNAPHOUND-INCOMPLETE.txt"

// WriteZip streams files of a snapshot as a ZIP archive. Every file is
// compared with what the scan saw. An archive that lacks something says so
// in a file of its own; an error means that the archive was cut off.
func (s *Service) WriteZip(ctx context.Context, w io.Writer, wl store.Workload, sn store.Snapshot, files []store.StoredFile) (missing int, err error) {
	zw := zip.NewWriter(w)
	left := make(map[string]store.StoredFile, len(files))
	for _, f := range files {
		left[f.Path] = f
	}
	err = s.readBack(ctx, wl, sn, files, func(e source.Entry, r io.Reader) error {
		f, ok := left[e.Path]
		if !ok {
			return nil
		}
		hdr := &zip.FileHeader{Name: zipName(e.Path), Method: zip.Deflate}
		if e.MTime > 0 {
			hdr.Modified = time.Unix(0, e.MTime).UTC()
		}
		out, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		h := sha256.New()
		tr := &trackedReader{r: r}
		n, err := io.Copy(io.MultiWriter(out, h), tr)
		if err != nil && tr.err == nil {
			return err // the archive cannot be written any more
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && n == e.Size && (f.SHA256 == "" || hex.EncodeToString(h.Sum(nil)) == f.SHA256) {
			delete(left, e.Path)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(left) > 0 {
		out, err := zw.Create(missingName)
		if err != nil {
			return 0, err
		}
		if _, err := io.WriteString(out, "These files could not be read, or differ from what the scan of this backup saw.\r\n"+
			"Do not rely on their copies in this archive.\r\n\r\n"); err != nil {
			return 0, err
		}
		for _, f := range files {
			if _, bad := left[f.Path]; bad {
				if _, err := io.WriteString(out, f.Path+"\r\n"); err != nil {
					return 0, err
				}
			}
		}
	}
	return len(left), zw.Close()
}

// trackedReader tells a file of a backup that cannot be read from trouble
// with its copy.
type trackedReader struct {
	r   io.Reader
	err error
}

func (t *trackedReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF {
		t.err = err
	}
	return n, err
}

// skip returns nil if err comes from the file alone: one damaged file must
// not keep all others from being looked at.
func (t *trackedReader) skip(ctx context.Context, err error) error {
	if t.err != nil && ctx.Err() == nil {
		return nil
	}
	return err
}

// zipName makes a path from a backup safe to unpack: names in it are chosen
// by whoever wrote the files.
func zipName(p string) string {
	p = strings.Map(func(r rune) rune {
		if r == '\\' || r == ':' || r < ' ' {
			return '_'
		}
		return r
	}, p)
	if p = path.Clean("/" + p)[1:]; p == "" || p == missingName {
		return "_" + p
	}
	return p
}
