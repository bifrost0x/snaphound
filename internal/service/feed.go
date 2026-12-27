package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

// YaraForge is the only rule feed. Its rules come from many authors under
// many licenses, some without any, so they are never shipped with Snaphound:
// the user's own server fetches them once an administrator says so.
const (
	YaraForge     = "yara-forge-core"
	yaraForgeName = "YARA Forge Core"
	yaraForgeURL  = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"

	feedEvery   = 7 * 24 * time.Hour
	feedRetry   = 24 * time.Hour
	feedTimeout = 3 * time.Minute
	maxFeedZip  = 32 << 20
	maxFeedText = 48 << 20
	// A package with fewer rules is broken, and worse than last week's.
	minFeedRules = 500
)

// ErrFeedBusy means that the feed is being downloaded already.
var ErrFeedBusy = errors.New("the rules are being downloaded already")

var feedClient = &http.Client{
	Timeout: feedTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("unexpected redirect")
		}
		return nil
	},
}

// UpdateFeed downloads the rule feed and puts it to use if it compiles.
// Whatever goes wrong, the rules in use stay.
func (s *Service) UpdateFeed(ctx context.Context) error {
	if !s.feeding.TryLock() {
		return ErrFeedBusy
	}
	defer s.feeding.Unlock()
	defer s.begin(WorkRules)()
	body, err := fetchFeed(ctx, s.feedURL)
	if err == nil {
		err = s.Engines.ValidateFeed(ctx, body)
	}
	if err != nil {
		if serr := s.Store.FeedFailed(context.WithoutCancel(ctx), YaraForge, err.Error()); serr != nil {
			return serr
		}
		return err
	}
	if err := s.Store.SaveFeed(ctx, YaraForge, yaraForgeName, body, feedNote(body)); err != nil {
		return err
	}
	return s.ReloadRules(context.WithoutCancel(ctx))
}

func fetchFeed(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "snaphound")
	resp, err := feedClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download rules: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download rules: the server answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedZip+1))
	if err != nil {
		return "", fmt.Errorf("download rules: %w", err)
	}
	if len(raw) > maxFeedZip {
		return "", errors.New("the rule package is larger than expected")
	}
	return unpackFeed(raw)
}

var ruleHead = regexp.MustCompile(`(?m)^(?:private |global )*rule `)

func unpackFeed(raw []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", fmt.Errorf("the rule package is damaged: %w", err)
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".yar") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return "", fmt.Errorf("the rule package is damaged: %w", err)
		}
		defer r.Close()
		text, err := io.ReadAll(io.LimitReader(r, maxFeedText+1))
		if err != nil {
			return "", fmt.Errorf("the rule package is damaged: %w", err)
		}
		if len(text) > maxFeedText {
			return "", errors.New("the rule package is larger than expected")
		}
		if n := len(ruleHead.FindAllIndex(text, -1)); n < minFeedRules {
			return "", fmt.Errorf("the rule package holds only %d rules", n)
		}
		return string(text), nil
	}
	return "", errors.New("the rule package holds no rules")
}

var feedDate = regexp.MustCompile(`Creation Date: (\d{4}-\d\d-\d\d)`)

func feedNote(body string) string {
	note := fmt.Sprintf("%d rules", len(ruleHead.FindAllStringIndex(body, -1)))
	if m := feedDate.FindStringSubmatch(body[:min(len(body), 4096)]); m != nil {
		note += ", release of " + m[1]
	}
	return note
}

// feedLoop updates the feed once a week while it is in use.
func (s *Service) feedLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		due, err := s.Store.FeedDue(ctx, YaraForge, feedEvery, feedRetry)
		if err == nil && due {
			err = s.UpdateFeed(ctx)
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrFeedBusy) {
			s.Log.Warn("update rule feed", "error", err)
		}
		s.updateHashFeeds(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// FeedRule returns the rule that holds the feed, if there is one.
func (s *Service) FeedRule(ctx context.Context) (store.Rule, error) {
	return s.Store.FeedRule(ctx, YaraForge)
}
