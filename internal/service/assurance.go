package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	drillEvery   = 7 * 24 * time.Hour
	drillPoll    = time.Minute
	drillTimeout = time.Hour
	reportHour   = 8
	reportNames  = 8 // workloads named per line of a report
)

// drillLoop checks once a week per workload that an attack would be noticed
// and that the newest backup can be read.
func (s *Service) drillLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(drillPoll)
	defer t.Stop()
	for {
		for ctx.Err() == nil {
			wl, ok, err := s.Store.DueDrill(ctx, drillEvery, s.auto(ctx), s.listAsked(s.drillAsked))
			if err == nil && ok {
				err = s.runDrill(ctx, wl)
				if errors.Is(err, scan.ErrDrillStale) {
					break // still due, and tried again after the scans
				}
				s.answered(s.drillAsked, wl.ID)
			}
			if err != nil && ctx.Err() == nil {
				s.Log.Error("simulated attack", "error", err)
			}
			if err != nil || !ok {
				break
			}
		}
		for ctx.Err() == nil {
			wl, ok, err := s.Store.DueReadTest(ctx, readTestEvery, readTestRetry, s.auto(ctx), s.listAsked(s.readAsked))
			if err == nil && ok {
				err = s.runReadTest(ctx, wl)
				s.answered(s.readAsked, wl.ID)
			}
			if err != nil && ctx.Err() == nil {
				s.Log.Error("read test", "error", err)
			}
			if err != nil || !ok {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.drill:
		}
	}
}

func (s *Service) runDrill(ctx context.Context, wl store.Workload) error {
	defer s.begin(WorkDrill)()
	dctx, cancel := context.WithTimeout(ctx, drillTimeout)
	defer cancel()
	res, err := s.Scanner.Drill(dctx, wl)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, scan.ErrDrillStale) {
		return err
	}
	text := ""
	if err != nil {
		s.Log.Warn("simulated attack failed", "workload", wl.Name, "error", err)
		text = "The test could not be finished"
		if errors.Is(dctx.Err(), context.DeadlineExceeded) {
			text = "The test took too long"
		}
	}
	return s.Store.SaveDrill(ctx, wl.ID, res, text)
}

// RequestDrill repeats the simulated attack on a workload soon.
func (s *Service) RequestDrill(ctx context.Context, workloadID int64) error {
	if err := s.Store.ForgetDrill(ctx, workloadID); err != nil {
		return err
	}
	s.ask(s.drillAsked, workloadID)
	select {
	case s.drill <- struct{}{}:
	default:
	}
	return nil
}

// announceOverdue alerts once about each workload whose next backup did not
// arrive. Workloads of one source share a message: usually they stopped for
// the same reason.
func (s *Service) announceOverdue(ctx context.Context) error {
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return err
	}
	groups := map[int64][]store.WorkloadSummary{}
	var order []int64
	for _, w := range list {
		if !w.Overdue || w.NewestAt.Unix() == w.OverdueFor {
			continue
		}
		if groups[w.SourceID] == nil {
			order = append(order, w.SourceID)
		}
		groups[w.SourceID] = append(groups[w.SourceID], w)
	}
	if len(order) == 0 {
		return nil
	}
	channels, err := s.receivers(ctx, "high")
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		return nil // reported once somebody listens
	}
	for _, id := range order {
		group := groups[id]
		ev := notify.Event{Type: "backup_overdue", Severity: "high", Time: time.Now().UTC(), URL: s.Link("/workloads")}
		if len(group) == 1 {
			w := group[0]
			ev.Workload = w.Name
			ev.Title = "No new backup of " + w.Name
			ev.URL = s.Link("/workloads/" + strconv.FormatInt(w.ID, 10))
		} else {
			ev.Title = fmt.Sprintf("No new backups of %d machines in %s", len(group), group[0].SourceName)
		}
		ev.Message = "A backup should have arrived by now. Check that the backup job still runs."
		newest := map[int64]int64{}
		for i, w := range group {
			newest[w.ID] = w.NewestAt.Unix()
			if i < 20 {
				ev.Reasons = append(ev.Reasons, fmt.Sprintf("%s: last backup %s, usually one %s",
					w.Name, s.stamp(*w.NewestAt), every(w.EverySec)))
			}
		}
		if n := len(group) - 20; n > 0 {
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("and %d more", n))
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := s.Store.QueueOverdue(ctx, channels, string(body), newest); err != nil {
			return err
		}
	}
	return nil
}

func every(sec int64) string {
	switch h := (sec + 1800) / 3600; {
	case h <= 1:
		return "every hour"
	case h < 22:
		return fmt.Sprintf("every %d hours", h)
	case h <= 26:
		return "every day"
	default:
		return fmt.Sprintf("every %d days", (h+12)/24)
	}
}

// reportDue returns when the report on a period that began at from is sent:
// on the next Monday or first of a month, in the morning. A period of less
// than a day is not worth a report.
func reportDue(kind string, from time.Time) time.Time {
	at := time.Date(from.Year(), from.Month(), from.Day(), reportHour, 0, 0, 0, from.Location())
	for {
		at = at.AddDate(0, 0, 1)
		if at.Sub(from) < 24*time.Hour {
			continue
		}
		if kind == "weekly" && at.Weekday() == time.Monday || kind == "monthly" && at.Day() == 1 {
			return at
		}
	}
}

func (s *Service) queueReports(ctx context.Context, at time.Time) error {
	channels, err := s.Store.Channels(ctx)
	if err != nil {
		return err
	}
	for _, c := range channels {
		if !c.Enabled || c.Report == "" || at.Before(reportDue(c.Report, c.ReportFrom.In(at.Location()))) {
			continue
		}
		ev, err := s.Report(ctx, c.ReportFrom)
		if err != nil {
			return err
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := s.Store.QueueReport(ctx, c.ID, string(body), at); err != nil {
			return err
		}
	}
	return nil
}

// Report sums up what happened since a point in time. It also tells the
// reader that Snaphound itself still runs.
func (s *Service) Report(ctx context.Context, since time.Time) (notify.Event, error) {
	ev := notify.Event{Type: "report", Severity: "info", Time: time.Now().UTC(), URL: s.Link("/")}
	list, err := s.Store.Machines(ctx, 0)
	if err != nil {
		return ev, err
	}
	rec, err := s.Store.RecordSince(ctx, 0, since)
	if err != nil {
		return ev, err
	}
	sources, err := s.Store.Sources(ctx)
	if err != nil {
		return ev, err
	}
	var bad, open, waiting, late, blind, unreadable []string
	drilled, readable := 0, 0
	troubled := map[int64]bool{}
	engines := s.Engines.Status().Problem
	down := map[int64]string{}
	for _, src := range sources {
		if src.Enabled && src.LastError != "" {
			down[src.ID] = src.Name
		}
	}
	for _, w := range list {
		if w.Verdict == store.VerdictInfected || w.Verdict == store.VerdictSuspicious {
			bad = append(bad, w.Name)
			troubled[w.ID] = true
		}
		stuck := w.Pending > 0 && (rec.Checked == 0 || engines != "")
		if w.Unscanned != nil || w.LatestID == nil || w.Verdict == store.VerdictUnknown || stuck {
			open = append(open, w.Name)
			troubled[w.ID] = true
		} else if w.Pending > 0 && w.NewestAt != nil && w.NewestAt.After(*w.LatestAt) {
			// Its scan is on the way, but the verdict is that of an older one.
			waiting = append(waiting, w.Name)
		}
		if w.Overdue {
			late = append(late, w.Name)
			troubled[w.ID] = true
		}
		if down[w.SourceID] != "" {
			troubled[w.ID] = true
		}
		var rt ReadTest
		if w.ReadTest != nil && json.Unmarshal(w.ReadTest.Result, &rt) == nil && (rt.Files > 0 || rt.Failures > 1) && rt.Failures != 1 {
			if rt.Bad == 0 && rt.Failures == 0 {
				readable++
			} else {
				unreadable = append(unreadable, w.Name)
				troubled[w.ID] = true
			}
		}
		var res scan.DrillResult
		if w.Drill != nil && w.Drill.Error == "" && json.Unmarshal(w.Drill.Result, &res) == nil && len(res.Cases) > 0 {
			drilled++
			if res.Smallest == 0 {
				blind = append(blind, w.Name)
			}
		}
	}
	switch {
	case len(list) == 0:
		ev.Title = "Backup report: no backups connected"
	case len(troubled) == 0 && (len(down) > 0 || engines != ""):
		ev.Title = "Backup report: new backups cannot be checked"
	case len(troubled) == 0 && len(waiting) > 0:
		ev.Title = fmt.Sprintf("Backup report: no findings, %d of %d still waiting for a scan", len(waiting), len(list))
	case len(troubled) == 0:
		ev.Title = fmt.Sprintf("Backup report: all clean (%d)", len(list))
	default:
		ev.Title = fmt.Sprintf("Backup report: %d of %d need attention", len(troubled), len(list))
	}
	ev.Message = fmt.Sprintf("Since %s: %s checked, %d with an alarm.",
		since.Format("2006-01-02"), plural(rec.Checked, "backup"), rec.Alarms)
	line := func(what string, names []string) {
		if len(names) == 0 {
			return
		}
		more := ""
		if n := len(names) - reportNames; n > 0 {
			names, more = names[:reportNames], fmt.Sprintf(" and %d more", n)
		}
		ev.Reasons = append(ev.Reasons, what+": "+strings.Join(names, ", ")+more)
	}
	line("Infected or suspicious", bad)
	line("Newest backup not checked", open)
	line("Newest backup still waiting for its scan", waiting)
	line("No new backup", late)
	line("Backup cannot be read back", unreadable)
	line("Source unreachable", slices.Sorted(maps.Values(down)))
	if engines != "" {
		ev.Reasons = append(ev.Reasons, "Scans are waiting: "+engines)
	}
	if drilled > 0 {
		ev.Reasons = append(ev.Reasons, fmt.Sprintf("Simulated attack noticed in %d of %d machines", drilled-len(blind), drilled))
	}
	if n := readable + len(unreadable); n > 0 {
		ev.Reasons = append(ev.Reasons, fmt.Sprintf("Random files read back without errors in %d of %d machines", readable, n))
	}
	line("Too few suitable files to notice an attack", blind)
	return ev, nil
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
