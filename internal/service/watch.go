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
			URL:     s.link("/workloads"),
		}
		if len(group) == 1 {
			ev.Workload = group[0].WorkloadName
			ev.Title = "A backup of " + group[0].WorkloadName + " is damaged"
			ev.URL = s.link("/workloads/" + strconv.FormatInt(group[0].WorkloadID, 10))
		}
		keys := make([]string, 0, len(group))
		for i, f := range group {
			keys = append(keys, "verify:"+strconv.FormatInt(f.SnapshotID, 10))
			if i < 20 {
				ev.Reasons = append(ev.Reasons, f.WorkloadName+", "+stamp(f.TakenAt))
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
			URL:     s.link("/sources"),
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
			URL: s.link("/snapshots/" + strconv.FormatInt(w.Size.SnapshotID, 10)),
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
