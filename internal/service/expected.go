package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/source"
)

const (
	expectedSetting = "expected_machines"
	// MaxExpected bounds the list of machines that should have a backup.
	MaxExpected = 500
)

// Expected is a machine somebody said should have a backup.
type Expected struct {
	Name string `json:"name"`
	// Covered is false while no connected backup holds a machine of this name.
	Covered bool `json:"covered"`
}

// SetExpected stores the names of the machines that should have a backup.
func (s *Service) SetExpected(ctx context.Context, names []string) error {
	seen := map[string]bool{}
	clean := []string{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[strings.ToLower(n)] {
			continue
		}
		if len(n) > 200 || strings.ContainsAny(n, "\x00\r\n") {
			return errors.New("a name is one line of at most 200 characters")
		}
		seen[strings.ToLower(n)] = true
		clean = append(clean, n)
	}
	if len(clean) > MaxExpected {
		return errors.New("the list takes at most 500 machines")
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, expectedSetting, string(raw))
}

func (s *Service) expectedNames(ctx context.Context) (names []string, err error) {
	raw, err := s.Store.Setting(ctx, expectedSetting)
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &names)
	}
	return names, err
}

// Expected returns the machines that should have a backup and whether a
// connected backup holds each. A name matches the whole name of a machine,
// or the ID or the name on either side of the dot Proxmox machines carry:
// "webserver" and "vm/121" both match "vm/121 · webserver".
func (s *Service) Expected(ctx context.Context) ([]Expected, error) {
	names, err := s.expectedNames(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Expected, 0, len(names))
	if len(names) == 0 {
		return out, nil
	}
	list, err := s.Store.WorkloadSummaries(ctx, 0)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, w := range list {
		// A machine whose backups are all gone is not covered.
		if w.Snapshots == 0 {
			continue
		}
		name := strings.ToLower(w.Name)
		have[name] = true
		id, guest, ok := strings.Cut(name, strings.ToLower(source.NameSep))
		if ok {
			have[id], have[guest] = true, true
		}
		// "ns: vm/100 (disk images)" is found as "vm/100" too.
		for _, suffix := range []string{" (files)", " (disk images)"} {
			id = strings.TrimSuffix(id, suffix)
		}
		have[id] = true
		if _, group, ok := strings.Cut(id, ": "); ok {
			have[group] = true
		}
	}
	for _, n := range names {
		out = append(out, Expected{Name: n, Covered: have[strings.ToLower(n)]})
	}
	return out, nil
}

// announceExpected alerts once about each machine that should have a backup
// and has none in any connected backup.
func (s *Service) announceExpected(ctx context.Context) error {
	list, err := s.Expected(ctx)
	if err != nil || len(list) == 0 {
		return err
	}
	// While a source cannot be read, its machines only seem to be missing.
	sources, err := s.Store.Sources(ctx)
	if err != nil {
		return err
	}
	for _, src := range sources {
		if src.Enabled && (src.LastError != "" || src.LastSyncAt == nil) {
			return nil
		}
	}
	channels, err := s.receivers(ctx, "high")
	if err != nil || len(channels) == 0 {
		return err // reported once somebody listens
	}
	var missing, keys []string
	for _, e := range list {
		key := "expected:" + strings.ToLower(e.Name)
		done, err := s.Store.Announced(ctx, key)
		if err != nil {
			return err
		}
		switch {
		case e.Covered && done:
			if err := s.Store.Forget(ctx, key); err != nil {
				return err
			}
		case !e.Covered && !done:
			missing, keys = append(missing, e.Name), append(keys, key)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	ev := notify.Event{
		Type: "machine_unprotected", Severity: "high", Time: time.Now().UTC(), URL: s.Link("/workloads"),
		Title:   plural(len(missing), "machine") + " on your list has no backup",
		Message: "These machines should have a backup, and no connected backup holds one under this name.",
		Reasons: missing,
	}
	if len(missing) == 1 {
		ev.Title = "No backup of " + missing[0]
		ev.Message = "This machine is on the list of those that should have a backup, and no connected backup holds one under this name."
	} else {
		ev.Title = plural(len(missing), "machine") + " on your list have no backup"
	}
	if len(ev.Reasons) > 20 {
		ev.Reasons = append(ev.Reasons[:20:20], "and more")
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.Store.QueueOnce(ctx, channels, string(body), keys...)
}
