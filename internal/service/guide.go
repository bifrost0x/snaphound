package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

// GuideSteps are the parts of the setup that may be marked as not needed.
var GuideSteps = []string{"tell", "malware", "machines", "self", "practice"}

const (
	guideSkip     = "guide.skip."
	guideArrived  = "guide.arrived."
	guidePractice = "guide.practice"
	linkSetting   = "guide.link"
	zoneSetting   = "guide.zone"
	// practiceBytes bounds the file of a practice restore: it is opened by
	// hand, maybe on a phone.
	practiceBytes = 20 << 20
)

// Practice is the last time somebody restored a file to see that they can.
type Practice struct {
	At       time.Time `json:"at"`
	Workload string    `json:"workload"`
	Path     string    `json:"path"`
	OK       bool      `json:"ok"`
}

// Guide is what the setup knows beyond what the instance shows by itself.
type Guide struct {
	Skipped []string `json:"skipped"`
	// Arrived lists the channels whose message somebody has seen arrive.
	Arrived  []int64   `json:"arrived"`
	Practice *Practice `json:"practice"`
	// Expected is the number of machines that should have a backup.
	Expected int `json:"expected"`
	// Missing names those that no connected backup holds.
	Missing []string `json:"missing"`
	// Link is the address that messages point to. A fixed one comes from the
	// environment and cannot be changed here.
	Link      string `json:"link"`
	LinkFixed bool   `json:"link_fixed"`
}

// Guide returns the state of the setup.
func (s *Service) Guide(ctx context.Context) (Guide, error) {
	g := Guide{Skipped: []string{}, Arrived: []int64{}, Missing: []string{}, Link: s.linkBase(), LinkFixed: s.cfg.PublicURL != ""}
	all, err := s.Store.Settings(ctx, "guide.")
	if err != nil {
		return g, err
	}
	for _, step := range GuideSteps {
		if all[guideSkip+step] != "" {
			g.Skipped = append(g.Skipped, step)
		}
	}
	for key, v := range all {
		if raw, ok := strings.CutPrefix(key, guideArrived); ok && v != "" {
			if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
				g.Arrived = append(g.Arrived, id)
			}
		}
	}
	slices.Sort(g.Arrived)
	if raw := all[guidePractice]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &g.Practice); err != nil {
			return g, err
		}
	}
	list, err := s.Expected(ctx)
	for _, e := range list {
		if !e.Covered {
			g.Missing = append(g.Missing, e.Name)
		}
	}
	g.Expected = len(list)
	return g, err
}

// SkipStep marks a step of the setup as not needed, or takes that back.
func (s *Service) SkipStep(ctx context.Context, step string, skip bool) error {
	if !slices.Contains(GuideSteps, step) {
		return errors.New("unknown step")
	}
	v := ""
	if skip {
		v = "1"
	}
	return s.Store.SetSetting(ctx, guideSkip+step, v)
}

// SetArrived records whether a message of the channel was seen to arrive.
func (s *Service) SetArrived(ctx context.Context, channel int64, arrived bool) error {
	v := ""
	if arrived {
		v = strconv.FormatInt(time.Now().Unix(), 10)
	}
	return s.Store.SetSetting(ctx, guideArrived+strconv.FormatInt(channel, 10), v)
}

// SetLink stores the address that messages point to. An empty one leaves the
// link out.
func (s *Service) SetLink(ctx context.Context, address string) error {
	if s.cfg.PublicURL != "" {
		return errors.New("the address is set by SNAPHOUND_PUBLIC_URL")
	}
	if address != "" {
		u, err := url.Parse(address)
		if err != nil || len(address) > 300 || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("the address has to look like https://snaphound.example.com")
		}
		address = strings.TrimRight(u.String(), "/")
	}
	if err := s.Store.SetSetting(ctx, linkSetting, address); err != nil {
		return err
	}
	s.linkTo.Store(&address)
	return nil
}

// SetZone stores the time zone of whoever sets up the messages.
func (s *Service) SetZone(ctx context.Context, name string) error {
	if !s.useZone(name) {
		return errors.New("unknown time zone")
	}
	return s.Store.SetSetting(ctx, zoneSetting, name)
}

func (s *Service) useZone(name string) bool {
	if name == "" || name == "Local" || len(name) > 60 {
		return false
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return false
	}
	s.zone.Store(loc)
	return true
}

func (s *Service) linkBase() string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	if p := s.linkTo.Load(); p != nil {
		return *p
	}
	return ""
}

// PracticeFile is a file to restore by hand.
type PracticeFile struct {
	Workload   int64     `json:"workload_id"`
	Name       string    `json:"workload_name"`
	SnapshotID int64     `json:"snapshot_id"`
	TakenAt    time.Time `json:"taken_at"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
}

// PickPractice chooses a file that a person can open and judge from the
// newest backup of a clean machine. It returns nil if there is none.
func (s *Service) PickPractice(ctx context.Context) (*PracticeFile, error) {
	list, err := s.Store.Machines(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, w := range list {
		if w.Verdict != store.VerdictClean || w.Kind != "files" || w.LatestID == nil || w.LatestAt == nil {
			continue
		}
		f, err := s.Store.PracticeFile(ctx, w.ID, practiceBytes)
		if err != nil {
			return nil, err
		}
		if f != nil {
			return &PracticeFile{Workload: w.ID, Name: w.Name, SnapshotID: *w.LatestID, TakenAt: *w.LatestAt, Path: f.Path, Size: f.Size}, nil
		}
	}
	return nil, nil
}

// SavePractice records how a practice restore ended.
func (s *Service) SavePractice(ctx context.Context, p Practice) error {
	p.At = time.Now().UTC().Truncate(time.Second)
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, guidePractice, string(raw))
}
