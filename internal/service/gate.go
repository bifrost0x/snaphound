package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// The answers of a Gate.
const (
	GateClean   = "clean"
	GateWaiting = "waiting"
	GateBlocked = "blocked"
)

// Gate tells whether the newest backups of a source may be copied elsewhere.
type Gate struct {
	State    string        `json:"state"`
	Reason   string        `json:"reason,omitempty"`
	Machines []GateMachine `json:"machines"`
}

// GateMachine is the part of one machine.
type GateMachine struct {
	Name    string     `json:"name"`
	State   string     `json:"state"`
	Reason  string     `json:"reason,omitempty"`
	TakenAt *time.Time `json:"taken_at"`
}

// GateOptions narrows a gate or lets more through.
type GateOptions struct {
	Machines   []string // names or keys; all if empty
	Incomplete bool     // accept snapshots with files nobody could read
	Unscanned  bool     // accept machines that cannot be scanned
}

// ErrUnknownMachine is returned for a machine the source does not have.
var ErrUnknownMachine = errors.New("the source has no machine of this name")

// CheckGate reads the snapshot list of the source first: judged by an old
// list, the backup of last night would pass without having been looked at. In
// doubt the gate stays closed.
func (s *Service) CheckGate(ctx context.Context, src store.Source, opt GateOptions) (Gate, error) {
	g := Gate{State: GateBlocked, Machines: []GateMachine{}}
	if !src.Enabled {
		g.Reason = "the source is switched off"
		return g, nil
	}
	if _, err := s.Sync(ctx, src); err != nil {
		if ctx.Err() != nil {
			return g, ctx.Err()
		}
		g.State, g.Reason = GateWaiting, "the source cannot be read"
		if errors.Is(err, ErrBusy) {
			g.Reason = "the list of backups is being read"
		}
		return g, nil
	}
	list, err := s.Store.WorkloadSummaries(ctx, src.ID)
	if err != nil {
		return g, err
	}
	present, err := s.Store.PresentWorkloads(ctx, src.ID)
	if err != nil {
		return g, err
	}
	wanted := map[string]bool{}
	for _, m := range opt.Machines {
		wanted[m] = false
	}
	for _, w := range list {
		if len(wanted) > 0 && !asked(wanted, w.Name, w.Key) {
			continue
		}
		if !present[w.ID] {
			continue // nothing left to copy
		}
		g.Machines = append(g.Machines, judgeGate(w, opt))
	}
	for _, found := range wanted {
		if !found {
			return g, ErrUnknownMachine
		}
	}
	if len(g.Machines) == 0 {
		g.Reason = "there is no backup"
		return g, nil
	}
	g.State = GateClean
	for _, m := range g.Machines {
		if m.State == GateBlocked || m.State == GateWaiting && g.State == GateClean {
			g.State = m.State
		}
	}
	return g, nil
}

// asked marks the names a machine was asked for by and tells whether there
// was one. Besides its name and its key that is the name without what its
// backups carry in their notes, as it was called before that was shown.
func asked(wanted map[string]bool, name, key string) bool {
	plain, _, _ := strings.Cut(name, source.NameSep)
	found := false
	for _, n := range []string{name, plain, key} {
		if _, ok := wanted[n]; ok {
			wanted[n], found = true, true
		}
	}
	return found
}

func judgeGate(w store.WorkloadSummary, opt GateOptions) GateMachine {
	m := GateMachine{Name: w.Name, State: GateBlocked, TakenAt: w.LatestAt}
	switch {
	case w.Pending > 0:
		m.State, m.Reason = GateWaiting, "the scan is not finished"
	case (w.Unscanned != nil || w.LatestID == nil) && !opt.Unscanned:
		m.Reason = "the newest backup could not be scanned"
	case w.LatestID == nil:
		m.State = GateClean
	case w.Verdict == store.VerdictClean, w.Verdict == store.VerdictUnknown && opt.Incomplete:
		m.State = GateClean
	case w.Verdict == store.VerdictUnknown:
		m.Reason = "some files could not be read"
	case w.Verdict == store.VerdictInfected:
		m.Reason = "malware was found"
	case w.Deletion:
		m.Reason = "many files disappeared"
	case w.Told:
		m.Reason = "the machine is reported as compromised"
	case w.Canary:
		m.Reason = "a canary file was changed or is gone"
	default:
		m.Reason = "signs of encryption"
	}
	return m
}
