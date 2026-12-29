package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	controlKey = "scan.control"
	checkPoll  = 20 * time.Second
	// pauseForgotten is how long a pause without an end goes on until the
	// signal to an outside monitor stops.
	pauseForgotten = 7 * 24 * time.Hour
)

// Window is when backups are read without anybody asking.
type Window struct {
	// Days are the days of the week it opens on, 0 for Sunday.
	Days []int `json:"days"`
	// From and To are times of day such as 22:00. A window that ends before it
	// begins lasts into the next day, one that ends when it begins all day.
	From string `json:"from"`
	To   string `json:"to"`
	// Zone is the time zone the times are in.
	Zone string `json:"zone"`
}

func minutes(clock string) (int, error) {
	t, err := time.Parse("15:04", clock)
	return t.Hour()*60 + t.Minute(), err
}

// Check says what is wrong with a window.
func (w Window) Check() error {
	if len(w.Days) == 0 {
		return errors.New("choose at least one day")
	}
	for _, d := range w.Days {
		if d < 0 || d > 6 {
			return errors.New("unknown day of the week")
		}
	}
	for _, clock := range []string{w.From, w.To} {
		if _, err := minutes(clock); err != nil {
			return errors.New("a time has to look like 22:00")
		}
	}
	if _, err := time.LoadLocation(w.Zone); err != nil || w.Zone == "" || w.Zone == "Local" {
		return errors.New("unknown time zone")
	}
	return nil
}

// span returns when the window that opens on the day of t begins and ends.
func (w Window) span(t time.Time) (from, to time.Time) {
	f, _ := minutes(w.From)
	e, _ := minutes(w.To)
	if e <= f {
		e += 24 * 60
	}
	at := func(m int) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, m, 0, 0, t.Location()) }
	return at(f), at(e)
}

// next returns when the window is open next: t itself while it is.
func (w Window) next(t time.Time) time.Time {
	loc, err := time.LoadLocation(w.Zone)
	if err != nil {
		return t // a window nobody can read must not stop the scans for good
	}
	t = t.In(loc)
	for i := -1; i <= 7; i++ {
		day := t.AddDate(0, 0, i)
		if !slices.Contains(w.Days, int(day.Weekday())) {
			continue
		}
		from, to := w.span(day)
		switch {
		case t.Before(from):
			return from
		case t.Before(to):
			return t
		}
	}
	return t
}

// control is what is stored about when to read backups.
type control struct {
	Window      *Window    `json:"window,omitempty"`
	PausedAt    *time.Time `json:"paused_at,omitempty"`
	PausedUntil *time.Time `json:"paused_until,omitempty"`
	// Parallel is how many machines are read at the same time, 0 for a number
	// that fits this server.
	Parallel int `json:"parallel,omitempty"`
	// ChangedAt is when somebody changed any of it last.
	ChangedAt time.Time `json:"changed_at,omitzero"`
}

func (c control) paused(t time.Time) bool {
	return c.PausedAt != nil && (c.PausedUntil == nil || t.Before(*c.PausedUntil))
}

// next returns when backups are read by themselves again, t itself while they
// are, or nil if somebody has to end the pause.
func (c control) next(t time.Time) *time.Time {
	if c.paused(t) {
		if c.PausedUntil == nil {
			return nil
		}
		t = *c.PausedUntil
	}
	if c.Window != nil {
		t = c.Window.next(t)
	}
	return &t
}

// Control tells when backups are read by themselves.
type Control struct {
	Window      *Window    `json:"window"`
	Paused      bool       `json:"paused"`
	PausedUntil *time.Time `json:"paused_until"`
	// Open is set while they are, Next is when they will be. Next is nil while
	// they are, and during a pause that somebody has to end.
	Open bool       `json:"open"`
	Next *time.Time `json:"next"`
	// Parallel is how many machines somebody wants read at the same time, 0 for
	// automatic, and Machines how many that means now.
	Parallel int `json:"parallel"`
	Machines int `json:"machines"`
}

// MaxParallel is the largest number of machines read at the same time.
const MaxParallel = 16

// machines returns how many machines are read at the same time. The signature
// engines keep the processor busy with one already. A second one uses the time
// in which the first waits for its storage or for its last files, but the lists
// of two machines with millions of files need more than 1 GB of memory.
func (s *Service) machines(c control) int {
	switch {
	case c.Parallel > 0:
		return c.Parallel
	case s.cfg.ScanWorkers > 1:
		return s.cfg.ScanWorkers
	case runtime.GOMAXPROCS(0) >= 4 && debug.SetMemoryLimit(-1) >= 2<<30/10*7:
		return 2
	}
	return 1
}

// SetParallel changes how many machines are read at the same time; 0 leaves it
// to Snaphound. Scans that run already are finished.
func (s *Service) SetParallel(ctx context.Context, n int) error {
	return s.changeControl(ctx, func(c *control) { c.Parallel = n })
}

// seat takes one of the places for scans, if one is free. The caller gives it
// back by lowering seated.
func (s *Service) seat(ctx context.Context) bool {
	c, err := s.loadControl(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Error("read how much to scan at the same time", "error", err)
		}
		return false
	}
	for limit := s.machines(c); ; {
		n := s.seated.Load()
		if int(n) >= limit {
			return false
		}
		if s.seated.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (s *Service) loadControl(ctx context.Context) (control, error) {
	var c control
	raw, err := s.Store.Setting(ctx, controlKey)
	if err != nil || raw == "" {
		return c, err
	}
	return c, json.Unmarshal([]byte(raw), &c)
}

func (s *Service) changeControl(ctx context.Context, change func(*control)) error {
	s.controlMu.Lock()
	defer s.controlMu.Unlock()
	c, err := s.loadControl(ctx)
	if err != nil {
		return err
	}
	change(&c)
	c.ChangedAt = time.Now().UTC().Truncate(time.Second)
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := s.Store.SetSetting(ctx, controlKey, string(raw)); err != nil {
		return err
	}
	s.kick()
	return nil
}

// Control returns when backups are read by themselves.
func (s *Service) Control(ctx context.Context) (Control, error) {
	c, err := s.loadControl(ctx)
	if err != nil {
		return Control{}, err
	}
	now := time.Now()
	out := Control{Window: c.Window, Paused: c.paused(now), Parallel: c.Parallel, Machines: s.machines(c)}
	if out.Paused {
		out.PausedUntil = c.PausedUntil
	}
	next := c.next(now)
	if out.Open = next != nil && !next.After(now); !out.Open {
		out.Next = next
	}
	return out, nil
}

// auto tells whether backups may be read without anybody asking now.
func (s *Service) auto(ctx context.Context) bool {
	c, err := s.Control(ctx)
	if err != nil && ctx.Err() == nil {
		s.Log.Error("read when to scan", "error", err)
	}
	return err == nil && c.Open
}

// SetWindow limits the automatic work to a window; nil lifts the limit.
func (s *Service) SetWindow(ctx context.Context, w *Window) error {
	return s.changeControl(ctx, func(c *control) { c.Window = w })
}

// Pause stops the automatic work until the given time, or until Resume if that
// is nil. What runs already is finished; what was asked for and waits is held
// as well, or a pause would do nothing after a request for everything.
func (s *Service) Pause(ctx context.Context, until *time.Time) error {
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.changeControl(ctx, func(c *control) { c.PausedAt, c.PausedUntil = &now, until }); err != nil {
		return err
	}
	return s.Store.ForgetAsked(ctx)
}

// Resume ends a pause.
func (s *Service) Resume(ctx context.Context) error {
	return s.changeControl(ctx, func(c *control) { c.PausedAt, c.PausedUntil = nil, nil })
}

// stalled tells since when a waiting backup shows that something is wrong. ok is
// false while waiting is what somebody wants. forgotten is a pause that nobody
// ended.
func (c control) stalled(t time.Time) (since time.Time, ok, forgotten bool) {
	if c.paused(t) {
		return t, false, c.PausedUntil == nil && t.Sub(*c.PausedAt) > pauseForgotten
	}
	since = t.Add(-scanStalled)
	if c.Window != nil {
		// Every opening should have had its chance.
		since = since.AddDate(0, 0, -(8 - len(c.Window.Days)))
	}
	// So should the time after a pause or another change.
	if c.ChangedAt.After(since) || c.PausedUntil != nil && c.PausedUntil.After(since) {
		return since, false, false
	}
	return since, true, false
}

// ScanNow has the waiting backups of the workloads scanned at once, whatever
// the schedule says, and looks for new ones in their sources, which are scanned
// as well. Without workloads it does so for all. It returns how many backups
// wait already.
func (s *Service) ScanNow(ctx context.Context, workloads ...int64) (int, error) {
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return 0, err
	}
	all := len(workloads) == 0
	sources := map[int64]bool{}
	for _, w := range list {
		if all {
			workloads = append(workloads, w.ID)
		} else if slices.Contains(workloads, w.ID) {
			sources[w.SourceID] = true
		}
	}
	if all {
		srcs, err := s.Store.Sources(ctx)
		if err != nil {
			return 0, err
		}
		for _, src := range srcs {
			sources[src.ID] = src.Enabled
		}
	}
	n, err := s.Store.AskWaiting(ctx, workloads)
	if err != nil {
		return 0, err
	}
	s.kick()
	base := s.base
	if base == nil || base.Err() != nil {
		return n, nil //nolint:nilerr // the service stops; what was asked for is stored
	}
	for id, on := range sources {
		if !on {
			continue
		}
		s.wg.Go(func() {
			if err := s.syncAndAsk(base, id, workloads, all); err != nil && base.Err() == nil {
				s.Log.Warn("look for new backups", "source", id, "error", err)
			}
		})
	}
	return n, nil
}

func (s *Service) syncAndAsk(ctx context.Context, id int64, workloads []int64, all bool) error {
	for {
		src, err := s.Store.Source(ctx, id)
		if err != nil {
			return err
		}
		if !src.Enabled {
			return nil
		}
		_, err = s.Sync(ctx, src)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrBusy) {
			return err
		}
		// The list being read may be older than the request.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if all {
		// The source may hold machines that nobody knew before.
		list, err := s.Store.WorkloadSummaries(ctx, id)
		if err != nil {
			return err
		}
		workloads = nil
		for _, w := range list {
			workloads = append(workloads, w.ID)
		}
	}
	if _, err := s.Store.AskWaiting(ctx, workloads); err != nil {
		return err
	}
	s.kick()
	return nil
}

// Running is a scan that goes on.
type Running struct {
	SnapshotID int64     `json:"snapshot_id"`
	StartedAt  time.Time `json:"started_at"`
}

// Scans lists the scans that go on.
func (s *Service) Scans() []Running {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Running{}
	for id, r := range s.scans {
		out = append(out, Running{id, r.started})
	}
	slices.SortFunc(out, func(a, b Running) int { return a.StartedAt.Compare(b.StartedAt) })
	return out
}

// ErrNotRunning means that there is nothing to stop.
var ErrNotRunning = errors.New("this backup is not being scanned any more")

// StopScan ends a scan. The backup is left without a result until somebody
// asks for it again.
func (s *Service) StopScan(id int64, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.scans[id]
	if !ok {
		return ErrNotRunning
	}
	r.stoppedBy = by
	s.scans[id] = r
	r.cancel()
	return nil
}

func (s *Service) stoppedBy(id int64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scans[id].stoppedBy
}

// Progress is how far a check has come.
type Progress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

type checking struct {
	source   int64
	cancel   context.CancelFunc
	progress Progress
}

// Checking returns how far the running checks have come, by ID.
func (s *Service) Checking() map[int64]Progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]Progress{}
	for id, c := range s.checks {
		out[id] = c.progress
	}
	return out
}

// Check has backups read again with the chosen engines, in the order given.
func (s *Service) Check(ctx context.Context, snapshots []int64, yara, clam bool, by string) (int, error) {
	engines := 0
	if yara {
		engines |= store.FlagYara
	}
	if clam {
		engines |= store.FlagClam
	}
	n, err := s.Store.QueueChecks(ctx, snapshots, engines, by)
	if n > 0 {
		s.kickChecks()
	}
	return n, err
}

// StopCheck ends a check that waits or runs; id 0 ends all.
func (s *Service) StopCheck(ctx context.Context, id int64) error {
	if err := s.Store.CancelChecks(ctx, id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for running, c := range s.checks {
		if id == 0 || running == id {
			c.cancel()
		}
	}
	return nil
}

func (s *Service) kickChecks() {
	select {
	case s.checkWake <- struct{}{}:
	default:
	}
}

// checkLoop does the checks that somebody asked for, one after the other and
// beside the scans.
func (s *Service) checkLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(checkPoll)
	defer t.Stop()
	for {
		worked := false
		for ctx.Err() == nil && s.enginesReady(ctx) {
			c, ok, err := s.Store.ClaimCheck(ctx)
			if err != nil && ctx.Err() == nil {
				s.Log.Error("claim check", "error", err)
			}
			if err != nil || !ok {
				break
			}
			worked = true
			s.runCheck(ctx, c)
		}
		if worked && ctx.Err() == nil {
			set, _ := s.Engines.Ready()
			if set.Active() {
				if err := s.Store.ForgetVerdicts(ctx, set.ID); err != nil && ctx.Err() == nil {
					s.Log.Error("tidy up after a check", "error", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.checkWake:
		}
	}
}

func (s *Service) runCheck(ctx context.Context, c store.Check) {
	defer s.begin(WorkCheck)()
	bg := context.WithoutCancel(ctx)
	cctx, cancel := context.WithTimeout(ctx, s.cfg.ScanTimeout)
	defer cancel()
	s.mu.Lock()
	s.checks[c.ID] = &checking{cancel: cancel}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.checks, c.ID)
		s.mu.Unlock()
	}()
	// It may have been stopped before there was anything to cancel.
	if now, err := s.Store.Check(ctx, c.ID); err == nil && now.State != store.CheckRunning {
		return
	}

	res, err := s.check(cctx, c)
	switch {
	case ctx.Err() != nil, errors.Is(err, engine.ErrNotReady):
		s.settle(ctx, func() error { return s.Store.ResetInterruptedChecks(bg) })
		return
	case err != nil && errors.Is(cctx.Err(), context.Canceled):
		if now, err := s.Store.Check(bg, c.ID); err == nil && now.State == store.CheckRunning {
			// Nobody stopped it, its source was changed: it starts over.
			s.settle(ctx, func() error { return s.Store.ResetInterruptedChecks(bg) })
			return
		}
		s.settle(ctx, func() error { return s.Store.FinishCheck(bg, c.ID, store.CheckFailed, res, "") }) // it keeps the state stopped
	case err != nil:
		text := err.Error()
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			text = "The check took too long"
		}
		s.Log.Warn("check failed", "workload", c.WorkloadName, "snapshot", c.SnapshotID, "error", err)
		s.settle(ctx, func() error { return s.Store.FinishCheck(bg, c.ID, store.CheckFailed, res, text) })
	default:
		s.Log.Info("backup checked", "workload", c.WorkloadName, "snapshot", c.SnapshotID, "files", res.Done, "found", res.Found)
		s.settle(ctx, func() error { return s.Store.FinishCheck(bg, c.ID, store.CheckDone, res, "") })
	}
	if res.Found > 0 {
		s.reportCheck(bg, c, res)
	}
}

func (s *Service) check(ctx context.Context, c store.Check) (scan.CheckResult, error) {
	var none scan.CheckResult
	sn, err := s.Store.Snapshot(ctx, c.SnapshotID)
	if err != nil {
		return none, err
	}
	if sn.Gone {
		return none, errors.New("the backup is no longer in its source")
	}
	wl, err := s.Store.Workload(ctx, sn.WorkloadID)
	if err != nil {
		return none, err
	}
	src, err := s.Store.Source(ctx, wl.SourceID)
	if err != nil {
		return none, err
	}
	if !src.Enabled {
		return none, errors.New("the source " + src.Name + " is switched off")
	}
	s.mu.Lock()
	if r := s.checks[c.ID]; r != nil {
		r.source = src.ID
	}
	s.mu.Unlock()
	a, err := s.Open(ctx, src.ID)
	if err != nil {
		return none, err
	}
	res, err := s.Scanner.Check(ctx, a, wl, sn, scan.CheckRequest{
		Yara: c.Yara, Clam: c.Clam, Since: c.RequestedAt,
		Progress: func(done, total int) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if r := s.checks[c.ID]; r != nil {
				r.progress = Progress{done, total}
			}
		},
	})
	if errors.Is(err, source.ErrNoContent) {
		err = errors.New("the files of this backup cannot be read")
	}
	return res, err
}

// reportCheck tells about what a check found. Findings in scanned backups have
// their own way to the channels; a backup outside the history has none.
func (s *Service) reportCheck(ctx context.Context, c store.Check, res scan.CheckResult) {
	if res.Indexed {
		s.kickAlerts()
		return
	}
	reasons := map[string]bool{}
	for _, m := range res.Matches {
		if !m.Weak && !m.Expected {
			reasons[m.Rule+": "+m.Path] = true
		}
	}
	if len(reasons) == 0 {
		return
	}
	list := slices.Sorted(maps.Keys(reasons))
	if n := len(list) - 10; n > 0 {
		list = append(list[:10], fmt.Sprintf("and %d more", n))
	}
	s.notify(ctx, notify.Event{
		Type: "verdict", Severity: "critical", Workload: c.WorkloadName, Verdict: store.VerdictInfected,
		Title:   "Malware found in a backup of " + c.WorkloadName,
		Message: "The check of the backup taken " + s.stamp(c.TakenAt) + " found files that match a signature or a list of known malware.",
		Reasons: list, URL: s.Link("/snapshots/" + strconv.FormatInt(c.SnapshotID, 10)),
	})
}

// requests is a set of workloads somebody wants tested now.
type requests map[int64]bool

func (s *Service) ask(a requests, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a[id] = true
}

func (s *Service) answered(a requests, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(a, id)
}

func (s *Service) listAsked(a requests) []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(a))
}
