package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/bifrost0x/snaphound/internal/service"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	queueShown  = 100
	checksShown = 50
	maxPause    = 31 * 24 // hours
)

// getScans tells what is read now, what waits and when it will be.
func (s *Server) getScans(w http.ResponseWriter, r *http.Request, _ *principal) error {
	ctx := r.Context()
	control, err := s.Svc.Control(ctx)
	if err != nil {
		return err
	}
	queue, total, err := s.Store.Queue(ctx, queueShown)
	if err != nil {
		return err
	}
	checks, err := s.Store.Checks(ctx, 0, checksShown)
	if err != nil {
		return err
	}
	open, err := s.Store.ChecksOpen(ctx)
	if err != nil {
		return err
	}
	recent, err := s.Store.RecentActivity(ctx, 20)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"control": control, "queue": queue, "queue_total": total, "running": s.Svc.Scans(),
		"checks": checks, "checks_open": open, "progress": s.Svc.Checking(), "recent": recent,
		"engines": s.Svc.Engines.Status(), "working": s.Svc.Working(),
	})
	return nil
}

// setWindow limits the automatic work to certain hours; null lifts the limit.
func (s *Server) setWindow(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Window *service.Window `json:"window"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	detail := "always"
	if in.Window != nil {
		if err := in.Window.Check(); err != nil {
			return bad("%s", err)
		}
		detail = fmt.Sprintf("days %v, %s to %s %s", in.Window.Days, in.Window.From, in.Window.To, in.Window.Zone)
	}
	if err := s.Svc.SetWindow(r.Context(), in.Window); err != nil {
		return err
	}
	s.audit(r, p, "scans.window", "", detail)
	return s.writeControl(w, r)
}

// setParallel changes how many machines are read at the same time.
func (s *Server) setParallel(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		// Machines is their number, 0 leaves it to Snaphound.
		Machines int `json:"machines"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if in.Machines < 0 || in.Machines > service.MaxParallel {
		return bad("choose between 1 and %d machines, or 0 for automatic", service.MaxParallel)
	}
	if err := s.Svc.SetParallel(r.Context(), in.Machines); err != nil {
		return err
	}
	s.audit(r, p, "scans.parallel", "", strconv.Itoa(in.Machines))
	return s.writeControl(w, r)
}

func (s *Server) writeControl(w http.ResponseWriter, r *http.Request) error {
	c, err := s.Svc.Control(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, c)
	return nil
}

func (s *Server) pauseScans(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		// Hours is how long to pause, 0 until somebody resumes.
		Hours int `json:"hours"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if in.Hours < 0 || in.Hours > maxPause {
		return bad("a pause lasts between 1 and %d hours, or 0 for no end", maxPause)
	}
	var until *time.Time
	detail := "no end"
	if in.Hours > 0 {
		t := time.Now().UTC().Truncate(time.Second).Add(time.Duration(in.Hours) * time.Hour)
		until, detail = &t, "until "+t.Format(time.RFC3339)
	}
	if err := s.Svc.Pause(r.Context(), until); err != nil {
		return err
	}
	s.audit(r, p, "scans.pause", "", detail)
	return s.writeControl(w, r)
}

func (s *Server) resumeScans(w http.ResponseWriter, r *http.Request, p *principal) error {
	if err := s.Svc.Resume(r.Context()); err != nil {
		return err
	}
	s.audit(r, p, "scans.resume", "", "")
	return s.writeControl(w, r)
}

// scanAll looks for new backups everywhere and scans whatever waits.
func (s *Server) scanAll(w http.ResponseWriter, r *http.Request, p *principal) error {
	n, err := s.Svc.ScanNow(r.Context())
	if err != nil {
		return err
	}
	s.audit(r, p, "scans.now", "", "")
	s.writeJSON(w, http.StatusAccepted, map[string]int{"waiting": n})
	return nil
}

// halves returns a workload with the other half of its virtual machine.
func (s *Server) halves(ctx context.Context, id int64) ([]store.WorkloadSummary, error) {
	wl, err := s.Store.WorkloadSummary(ctx, id)
	if err != nil {
		return nil, err
	}
	out := []store.WorkloadSummary{wl}
	if wl.TwinID != nil {
		twin, err := s.Store.WorkloadSummary(ctx, *wl.TwinID)
		if err != nil {
			return nil, err
		}
		out = append(out, twin)
	}
	return out, nil
}

// scanWorkload does the same for one machine.
func (s *Server) scanWorkload(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	list, err := s.halves(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.sourceOn(r.Context(), list[0].SourceID); err != nil {
		return err
	}
	var ids []int64
	for _, wl := range list {
		ids = append(ids, wl.ID)
	}
	n, err := s.Svc.ScanNow(r.Context(), ids...)
	if err != nil {
		return err
	}
	s.audit(r, p, "workload.scan", "workload:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusAccepted, map[string]int{"waiting": n})
	return nil
}

// sourceOn refuses what would wait for good because its source is off.
func (s *Server) sourceOn(ctx context.Context, id int64) error {
	src, err := s.Store.Source(ctx, id)
	if err != nil {
		return err
	}
	if !src.Enabled {
		return &httpError{http.StatusConflict, "the source " + src.Name + " is switched off"}
	}
	return nil
}

// scanSnapshot scans one backup that waits, failed or was left out.
func (s *Server) scanSnapshot(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if _, _, err := s.readable(r.Context(), id); err != nil {
		return err
	}
	switch err := s.Store.AskSnapshot(r.Context(), id); {
	case errors.Is(err, store.ErrTooOld):
		return &httpError{http.StatusConflict, "a newer backup of this machine was scanned already, so this one can only be checked on its own; open it to do so"}
	case errors.Is(err, store.ErrNotFound):
		return &httpError{http.StatusConflict, "this backup was scanned already"}
	case err != nil:
		return err
	}
	s.audit(r, p, "snapshot.scan", "snapshot:"+strconv.FormatInt(id, 10), "")
	s.Svc.Kick()
	s.writeJSON(w, http.StatusAccepted, nil)
	return nil
}

func (s *Server) stopScan(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := s.Svc.StopScan(id, p.Name); err != nil {
		return &httpError{http.StatusConflict, err.Error()}
	}
	s.audit(r, p, "snapshot.stop", "snapshot:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusAccepted, nil)
	return nil
}

// readable returns a backup that can still be read from its source.
func (s *Server) readable(ctx context.Context, id int64) (sn store.Snapshot, wl store.Workload, err error) {
	if sn, err = s.Store.Snapshot(ctx, id); err != nil {
		return sn, wl, err
	}
	if wl, err = s.Store.Workload(ctx, sn.WorkloadID); err != nil {
		return sn, wl, err
	}
	if sn.Gone {
		return sn, wl, &httpError{http.StatusConflict, "this backup no longer exists in its source"}
	}
	return sn, wl, s.sourceOn(ctx, wl.SourceID)
}

// checkInput names the engines of a check. With neither the files are only
// read and compared.
type checkInput struct {
	Yara bool `json:"yara"`
	Clam bool `json:"clamav"`
	// All takes every backup of the machine and not only the newest.
	All bool `json:"all"`
}

func (s *Server) readCheck(w http.ResponseWriter, r *http.Request) (in checkInput, err error) {
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return in, err
	}
	if !in.Yara && !in.Clam {
		return in, nil
	}
	set, err := s.Svc.Engines.Ready()
	switch {
	case err != nil:
		return in, &httpError{http.StatusConflict, err.Error()}
	case in.Yara && !set.Runs("yara"):
		return in, &httpError{http.StatusConflict, "no malware rules are switched on; load them under Protection first"}
	case in.Clam && !set.Runs("clamav"):
		return in, &httpError{http.StatusConflict, "ClamAV is switched off; switch it on under Protection first"}
	}
	return in, nil
}

func (in checkInput) String() string {
	return fmt.Sprintf("yara %t, clamav %t, all %t", in.Yara, in.Clam, in.All)
}

func (s *Server) queueChecks(w http.ResponseWriter, r *http.Request, p *principal, target string, in checkInput, snapshots []int64) error {
	if len(snapshots) == 0 {
		return &httpError{http.StatusConflict, "there is no scanned backup whose files can be read"}
	}
	n, err := s.Svc.Check(r.Context(), snapshots, in.Yara, in.Clam, p.Name)
	if err != nil {
		return err
	}
	s.audit(r, p, "check.start", target, in.String())
	s.writeJSON(w, http.StatusAccepted, map[string]int{"queued": n})
	return nil
}

func (s *Server) checkSnapshot(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	in, err := s.readCheck(w, r)
	if err != nil {
		return err
	}
	sn, wl, err := s.readable(r.Context(), id)
	if err != nil {
		return err
	}
	switch {
	case wl.Kind != source.KindFiles:
		return &httpError{http.StatusConflict, "this backup holds disks; check the files inside them instead"}
	case sn.Seq == nil && (sn.State == store.StatePending || sn.State == store.StateScanning):
		return &httpError{http.StatusConflict, "this backup waits for its first scan, which checks it as well"}
	}
	return s.queueChecks(w, r, p, "snapshot:"+strconv.FormatInt(id, 10), in, []int64{id})
}

func (s *Server) checkWorkload(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	in, err := s.readCheck(w, r)
	if err != nil {
		return err
	}
	list, err := s.halves(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.sourceOn(r.Context(), list[0].SourceID); err != nil {
		return err
	}
	var snapshots []int64
	for _, wl := range list {
		// The engines look at files; the disks of a virtual machine are
		// compared block by block.
		if wl.Kind != source.KindFiles {
			continue
		}
		ids, err := s.Store.ScannedSnapshots(r.Context(), wl.ID)
		if err != nil {
			return err
		}
		if !in.All {
			ids = ids[:min(1, len(ids))]
		}
		snapshots = append(snapshots, ids...)
	}
	return s.queueChecks(w, r, p, "workload:"+strconv.FormatInt(id, 10), in, snapshots)
}

// checkAll checks the newest backup of every machine, or all of them.
func (s *Server) checkAll(w http.ResponseWriter, r *http.Request, p *principal) error {
	in, err := s.readCheck(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	sources, err := s.Store.Sources(ctx)
	if err != nil {
		return err
	}
	on := map[int64]bool{}
	for _, src := range sources {
		on[src.ID] = src.Enabled
	}
	list, err := s.Store.Machines(ctx, 0)
	if err != nil {
		return err
	}
	var snapshots []int64
	for _, wl := range list {
		if wl.Kind != source.KindFiles || !on[wl.SourceID] {
			continue
		}
		ids, err := s.Store.ScannedSnapshots(ctx, wl.ID)
		if err != nil {
			return err
		}
		if !in.All {
			ids = ids[:min(1, len(ids))]
		}
		snapshots = append(snapshots, ids...)
	}
	return s.queueChecks(w, r, p, "", in, snapshots)
}

// stopCheck ends one check, or all of them if the path names none.
func (s *Server) stopCheck(w http.ResponseWriter, r *http.Request, p *principal) error {
	var id int64
	target := ""
	if r.PathValue("id") != "" {
		var err error
		if id, err = pathID(r); err != nil {
			return err
		}
		target = "check:" + strconv.FormatInt(id, 10)
	}
	if err := s.Svc.StopCheck(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		return &httpError{http.StatusConflict, "this check has ended already"}
	} else if err != nil {
		return err
	}
	s.audit(r, p, "check.stop", target, "")
	s.writeJSON(w, http.StatusAccepted, nil)
	return nil
}
