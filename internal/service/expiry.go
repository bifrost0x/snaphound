package service

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
)

// expiryNotice is how long before the last clean snapshot of an affected
// machine is removed the alert goes out.
const expiryNotice = 3 * 24 * time.Hour

// announceExpiry alerts once about each last clean snapshot that the
// repository will soon remove while everything newer is bad.
func (s *Service) announceExpiry(ctx context.Context) error {
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return err
	}
	var told map[int64]int64
	var channels []int64
	for _, w := range list {
		if w.LastCleanUntil == nil || w.LastCleanID == nil || time.Until(*w.LastCleanUntil) > expiryNotice {
			continue
		}
		if told == nil {
			if told, err = s.Store.ExpiryAnnounced(ctx); err != nil {
				return err
			}
			if channels, err = s.receivers(ctx, "critical"); err != nil {
				return err
			}
			if len(channels) == 0 {
				return nil // reported once somebody listens
			}
		}
		if told[w.ID] == *w.LastCleanID {
			continue
		}
		body, err := json.Marshal(notify.Event{
			Type: "clean_backup_expires", Severity: "critical", Time: time.Now().UTC(), Workload: w.Name,
			Title: "The last clean backup of " + w.Name + " will soon be deleted",
			Message: "It was taken " + s.stamp(*w.LastCleanAt) + ". Going by earlier ones, your backup program deletes it around " +
				s.stamp(*w.LastCleanUntil) + ". Every newer backup has a finding. Stop the clean-up of old backups or protect this one.",
			URL: s.Link("/workloads/" + strconv.FormatInt(w.ID, 10)),
		})
		if err != nil {
			return err
		}
		if err := s.Store.QueueExpiry(ctx, channels, string(body), w.ID, *w.LastCleanID); err != nil {
			return err
		}
	}
	return nil
}

// stamp writes a time as somebody reads it off the clock. A container mostly
// runs in UTC; then the zone of whoever set up the messages counts.
func (s *Service) stamp(t time.Time) string {
	t = t.Local()
	if name, _ := t.Zone(); name == "UTC" {
		if zone := s.zone.Load(); zone != nil {
			t = t.In(zone)
		}
	}
	return t.Format("2006-01-02 15:04 MST")
}
