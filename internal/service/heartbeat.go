package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/secret"
)

const (
	heartbeatEvery = 5 * time.Minute
	heartbeatKey   = "heartbeat"
	// A pass over all sources may take a while, but not this long.
	syncStalled = 2 * time.Hour
	// Scans may take as long as the scan timeout allows; see Config.
	scanStalled      = 24 * time.Hour
	alertUndelivered = time.Hour
)

// Heartbeat is the state of the signal to an outside monitor.
type Heartbeat struct {
	On bool `json:"on"`
	// Host is where the signal goes. The rest of the address is a secret.
	Host   string     `json:"host"`
	LastAt *time.Time `json:"last_at"`
	// Error is why the last signal was not accepted, Trouble why none is sent.
	Error   string `json:"error"`
	Trouble string `json:"trouble"`
}

// heartbeatState is what is stored. The address is sealed because whoever
// knows it can send the signal, too.
type heartbeatState struct {
	URL    string    `json:"url"`
	LastAt time.Time `json:"last_at"`
	Error  string    `json:"error"`
}

func (s *Service) loadHeartbeat(ctx context.Context) (heartbeatState, error) {
	var st heartbeatState
	v, err := s.Store.Setting(ctx, heartbeatKey)
	if err != nil || v == "" {
		return st, err
	}
	sealed, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return st, err
	}
	plain, err := s.Box.Open(sealed, heartbeatKey)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(plain, &st)
}

func (s *Service) saveHeartbeat(ctx context.Context, st heartbeatState) error {
	if st.URL == "" {
		return s.Store.SetSetting(ctx, heartbeatKey, "")
	}
	plain, err := json.Marshal(st)
	if err != nil {
		return err
	}
	sealed, err := s.Box.Seal(plain, heartbeatKey)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, heartbeatKey, base64.StdEncoding.EncodeToString(sealed))
}

// Heartbeat returns the state of the signal.
func (s *Service) Heartbeat(ctx context.Context) (Heartbeat, error) {
	st, err := s.loadHeartbeat(ctx)
	if errors.Is(err, secret.ErrInvalid) {
		return Heartbeat{On: true, Trouble: "The stored address cannot be read with the present master key. Enter it again."}, nil
	}
	if err != nil || st.URL == "" {
		return Heartbeat{}, err
	}
	h := Heartbeat{On: true, Error: st.Error}
	if u, err := url.Parse(st.URL); err == nil {
		h.Host = u.Host
	}
	if !st.LastAt.IsZero() {
		h.LastAt = &st.LastAt
	}
	h.Trouble, err = s.trouble(ctx)
	return h, err
}

// SetHeartbeat sends a first signal to the address and keeps it if that is
// accepted. An empty address switches the signal off.
func (s *Service) SetHeartbeat(ctx context.Context, address string) error {
	s.beatMu.Lock()
	defer s.beatMu.Unlock()
	if address == "" {
		return s.saveHeartbeat(ctx, heartbeatState{})
	}
	if err := notify.Ping(ctx, address); err != nil {
		return err
	}
	return s.saveHeartbeat(ctx, heartbeatState{URL: address, LastAt: time.Now().UTC()})
}

// trouble returns why Snaphound does not do its work although it runs, or ""
// if it does. Problems that are sent as an alert do not count, unless the
// alert does not get through.
func (s *Service) trouble(ctx context.Context) (string, error) {
	if last := s.lastPass.Load(); last > 0 && time.Since(time.Unix(last, 0)) > syncStalled {
		return "The search for new backups does not come to an end.", nil
	}
	if p := s.Engines.Status().Problem; p != "" {
		return "Scans wait because a signature engine cannot be used.", nil
	}
	c, err := s.loadControl(ctx)
	if err != nil {
		return "", err
	}
	since, waits, forgotten := c.stalled(time.Now())
	b, err := s.Store.Backlog(ctx, time.Now().Add(-alertUndelivered), since)
	switch {
	case err != nil:
		return "", err
	case forgotten:
		return "The scans have been paused for more than a week.", nil
	case b.Undelivered:
		return "Messages have not been getting through for more than an hour.", nil
	case b.Unscanned && waits:
		return "A backup has been waiting for its scan for more than a day.", nil
	}
	return "", nil
}

func (s *Service) heartbeatLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(heartbeatEvery)
	defer t.Stop()
	for {
		if err := s.beat(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("heartbeat", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// beat sends the signal if there is no trouble. Recording it first makes sure
// that the database can still be written.
func (s *Service) beat(ctx context.Context) error {
	s.beatMu.Lock()
	defer s.beatMu.Unlock()
	st, err := s.loadHeartbeat(ctx)
	if err != nil || st.URL == "" {
		return err
	}
	why, err := s.trouble(ctx)
	if err != nil {
		return err
	}
	if why != "" {
		s.Log.Warn("no heartbeat is sent", "reason", why)
		return nil
	}
	if err := s.saveHeartbeat(ctx, st); err != nil {
		return err
	}
	if err := notify.Ping(ctx, st.URL); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.Log.Warn("heartbeat was not accepted", "error", err)
		st.Error = err.Error()
	} else {
		st.Error, st.LastAt = "", time.Now().UTC()
	}
	return s.saveHeartbeat(ctx, st)
}
