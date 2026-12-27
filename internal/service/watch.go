package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/store"
)

// announceFailedChecks alerts once about each backup that the backup server's
// own check found damaged, one message per source.
func (s *Service) announceFailedChecks(ctx context.Context) error {
	list, err := s.Store.FailedChecks(ctx)
	if err != nil || len(list) == 0 {
		return err
	}
	channels, err := s.receivers(ctx, "high")
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		return nil // reported once somebody listens
	}
	for len(list) > 0 {
		n := 1
		for n < len(list) && list[n].SourceID == list[0].SourceID {
			n++
		}
		group := list[:n]
		list = list[n:]
		ev := notify.Event{
			Type: "backup_damaged", Severity: "high", Time: time.Now().UTC(),
			Title:   fmt.Sprintf("%s found damaged data in %d backups", group[0].SourceName, len(group)),
			Message: "The backup server checked these backups and found data that is missing or does not match. Such a backup may not restore. Look at the verify task on the server.",
			URL:     s.Link("/workloads"),
		}
		if len(group) == 1 {
			ev.Workload = group[0].WorkloadName
			ev.Title = "A backup of " + group[0].WorkloadName + " is damaged"
			ev.URL = s.Link("/workloads/" + strconv.FormatInt(group[0].WorkloadID, 10))
		}
		keys := make([]string, 0, len(group))
		for i, f := range group {
			keys = append(keys, "verify:"+strconv.FormatInt(f.SnapshotID, 10))
			if i < 20 {
				ev.Reasons = append(ev.Reasons, f.WorkloadName+", "+s.stamp(f.TakenAt))
			}
		}
		if more := len(group) - 20; more > 0 {
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("and %d more", more))
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := s.Store.QueueOnce(ctx, channels, string(body), keys...); err != nil {
			return err
		}
	}
	return nil
}

// announceStorage alerts once when the storage of a source is nearly full or
// will be soon, and again after it had room in between.
func (s *Service) announceStorage(ctx context.Context) error {
	usage, err := s.Store.SourceUsage(ctx)
	if err != nil || len(usage) == 0 {
		return err
	}
	sources, err := s.Store.Sources(ctx)
	if err != nil {
		return err
	}
	var channels []int64
	for _, src := range sources {
		u, ok := usage[src.ID]
		if !ok {
			continue
		}
		key := "storage:" + strconv.FormatInt(src.ID, 10)
		told, err := s.Store.Announced(ctx, key)
		if err != nil {
			return err
		}
		if !u.Low {
			if told {
				if err := s.Store.Forget(ctx, key); err != nil {
					return err
				}
			}
			continue
		}
		if told {
			continue
		}
		if channels == nil {
			if channels, err = s.receivers(ctx, "high"); err != nil {
				return err
			}
			if len(channels) == 0 {
				return nil // reported once somebody listens
			}
		}
		body, err := json.Marshal(notify.Event{
			Type: "storage_full", Severity: "high", Time: time.Now().UTC(),
			Title:   "The storage of " + src.Name + " is running full",
			Message: storageText(u) + " A backup that finds no room fails or is cut short.",
			URL:     s.Link("/sources"),
		})
		if err != nil {
			return err
		}
		if err := s.Store.QueueOnce(ctx, channels, string(body), key); err != nil {
			return err
		}
	}
	return nil
}

func storageText(u store.Usage) string {
	text := fmt.Sprintf("%d %% of %s are in use.", u.Used*100/u.Total, bytesText(u.Total))
	if u.FullInDays != nil {
		text += fmt.Sprintf(" At the pace of the last two weeks it is full in about %d days.", *u.FullInDays)
	}
	return text
}

func bytesText(n int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	f, i := float64(n), 0
	for f >= 1024 && i < len(units)-1 {
		f, i = f/1024, i+1
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + units[i]
}

// announceSizes alerts once about a backup that is far smaller or larger than
// those before it. A backup of half the size is often a broken one.
func (s *Service) announceSizes(ctx context.Context) error {
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return err
	}
	for _, w := range list {
		// A backup that is suspicious already has its alert, with the reason.
		if w.Size == nil || w.Size.Unusual == "" || w.Verdict == store.VerdictSuspicious || w.Verdict == store.VerdictInfected {
			continue
		}
		key := "size:" + strconv.FormatInt(w.Size.SnapshotID, 10)
		if done, err := s.Store.Announced(ctx, key); err != nil || done {
			if err != nil {
				return err
			}
			continue
		}
		ev := notify.Event{
			Type: "backup_size", Severity: "medium", Time: time.Now().UTC(), Workload: w.Name,
			Title: fmt.Sprintf("The newest backup of %s is much larger than usual", w.Name),
			Message: fmt.Sprintf("It holds %s, the ones before it about %s. If nothing large was added on purpose, look at what changed.",
				bytesText(w.Size.Newest), bytesText(w.Size.Usual)),
			URL: s.Link("/snapshots/" + strconv.FormatInt(w.Size.SnapshotID, 10)),
		}
		if w.Size.Unusual == "smaller" {
			ev.Severity = "high"
			ev.Title = fmt.Sprintf("The newest backup of %s is much smaller than usual", w.Name)
			ev.Message = fmt.Sprintf("It holds %s, the ones before it about %s. A drive may not have been mounted, or the backup job left something out.",
				bytesText(w.Size.Newest), bytesText(w.Size.Usual))
		}
		channels, err := s.receivers(ctx, ev.Severity)
		if err != nil {
			return err
		}
		if len(channels) == 0 {
			continue // reported once somebody listens
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := s.Store.QueueOnce(ctx, channels, string(body), key); err != nil {
			return err
		}
	}
	return nil
}

// taskDays is how far back failed tasks of a backup server are shown.
const taskDays = 7

// announceServer alerts once about what a backup server tells beyond the
// backups themselves: a backup that changed owner or key, backups that wait
// for their check, and tasks that failed.
func (s *Service) announceServer(ctx context.Context) error {
	channels, err := s.receivers(ctx, "high")
	if err != nil || len(channels) == 0 {
		return err // reported once somebody listens
	}
	once := func(ev notify.Event, keys ...string) error {
		ev.Severity, ev.Time = "high", time.Now().UTC()
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		return s.Store.QueueOnce(ctx, channels, string(body), keys...)
	}

	// Older changes were there before anybody could be told.
	hands, err := s.Store.ChangedHands(ctx, time.Now().Add(-taskDays*24*time.Hour))
	if err != nil {
		return err
	}
	for _, c := range hands {
		if done, err := s.Store.Announced(ctx, c.Key()); err != nil {
			return err
		} else if done || c.What() == "" {
			continue
		}
		if err := once(notify.Event{
			Type: "backup_changed_hands", Workload: c.WorkloadName,
			Title:   "A backup of " + c.WorkloadName + " differs from the ones before it",
			Message: "In the backup of " + s.stamp(c.TakenAt) + " on " + c.SourceName + ", " + c.What() + ". If nobody changed the backup job, somebody else wrote this backup.",
			URL:     s.Link("/snapshots/" + strconv.FormatInt(c.SnapshotID, 10)),
		}, c.Key()); err != nil {
			return err
		}
	}

	sources, err := s.Store.Sources(ctx)
	if err != nil {
		return err
	}
	stale, err := s.Store.StaleChecks(ctx)
	if err != nil {
		return err
	}
	tasks, err := s.Store.SourceTasks(ctx)
	if err != nil {
		return err
	}
	for _, src := range sources {
		key := "verify-stale:" + strconv.FormatInt(src.ID, 10)
		done, err := s.Store.Announced(ctx, key)
		if err != nil {
			return err
		}
		switch n := stale[src.ID]; {
		case n == 0 && done:
			if err := s.Store.Forget(ctx, key); err != nil {
				return err
			}
		case n > 0 && !done:
			if err := once(notify.Event{
				Type:  "backup_unchecked",
				Title: fmt.Sprintf("%s has not checked %s for two weeks", src.Name, plural(n, "backup")),
				Message: "The backup server verified other backups, but these wait for their check for more than 14 days. " +
					"Look whether the verify job still runs and covers them.",
				URL: s.Link("/sources"),
			}, key); err != nil {
				return err
			}
		}

		var fresh []store.SourceTask
		var keys []string
		for _, t := range tasks[src.ID] {
			k := "task:" + t.ID
			if done, err := s.Store.Announced(ctx, k); err != nil {
				return err
			} else if !done {
				fresh, keys = append(fresh, t), append(keys, k)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		ev := notify.Event{
			Type:    "server_task_failed",
			Title:   fmt.Sprintf("%s failed on %s", plural(len(fresh), "task"), src.Name),
			Message: "The backup server reports tasks that ended with an error. A failed backup, prune, sync or garbage collection leaves backups missing or the storage filling up.",
			URL:     s.Link("/sources"),
		}
		for i, t := range fresh {
			if i == 10 {
				ev.Reasons = append(ev.Reasons, fmt.Sprintf("and %d more", len(fresh)-10))
				break
			}
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("%s %s, %s: %s", taskName(t.Kind), t.Target, s.stamp(t.At), t.Status))
		}
		if err := once(ev, keys...); err != nil {
			return err
		}
	}
	return nil
}

// announceDumps alerts once about database dumps and database files that are
// not whole, one message for each backup they were first found in.
func (s *Service) announceDumps(ctx context.Context) error {
	channels, err := s.receivers(ctx, "high")
	if err != nil || len(channels) == 0 {
		return err // reported once somebody listens
	}
	found, err := s.Store.BrokenDumps(ctx, time.Now().Add(-taskDays*24*time.Hour))
	if err != nil {
		return err
	}
	type group struct {
		workload    string
		paths, keys []string
	}
	groups := map[int64]*group{}
	var order []int64
	for _, d := range found {
		key := "dump:" + strconv.FormatInt(d.FindingID, 10)
		if done, err := s.Store.Announced(ctx, key); err != nil {
			return err
		} else if done {
			continue
		}
		g := groups[d.SnapshotID]
		if g == nil {
			g = &group{workload: d.Workload}
			groups[d.SnapshotID], order = g, append(order, d.SnapshotID)
		}
		g.paths, g.keys = append(g.paths, d.Path), append(g.keys, key)
	}
	for _, id := range order {
		g := groups[id]
		ev := notify.Event{
			Type: "dump_incomplete", Severity: "high", Time: time.Now().UTC(), Workload: g.workload,
			Title:   "A database dump in a backup of " + g.workload + " is not whole",
			Message: "A dump or database file in this backup was cut short or is damaged. It cannot be restored from this backup as it is. Look whether the dump job still finishes before the backup starts.",
			Reasons: g.paths, URL: s.Link("/snapshots/" + strconv.FormatInt(id, 10)),
		}
		if len(g.paths) > 1 {
			ev.Title = fmt.Sprintf("%d database dumps in a backup of %s are not whole", len(g.paths), g.workload)
		}
		if len(ev.Reasons) > 10 {
			ev.Reasons = append(ev.Reasons[:10:10], fmt.Sprintf("and %d more", len(g.paths)-10))
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := s.Store.QueueOnce(ctx, channels, string(body), g.keys...); err != nil {
			return err
		}
	}
	return nil
}

// taskName turns the name the backup server has for a kind of task into words.
func taskName(kind string) string {
	switch kind {
	case "backup":
		return "Backup"
	case "prunejob", "prune":
		return "Prune"
	case "syncjob", "sync":
		return "Sync"
	case "verificationjob", "verify", "verify_group", "verify_snapshot":
		return "Verify"
	case "garbage_collection":
		return "Garbage collection"
	}
	return kind
}
