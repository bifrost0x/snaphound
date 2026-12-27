package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	hashFeedEvery = 24 * time.Hour
	hashFeedRetry = 6 * time.Hour
	// A list of every hash a large public collection knows is below this.
	maxHashFeed = 256 << 20
)

var feedHeader = regexp.MustCompile(`^([A-Za-z0-9-]{1,64}):[ \t]*([\x20-\x7e]{1,1000})$`)

// CheckHashFeed tells what is wrong with the address of a hash list and the
// request header for it.
func CheckHashFeed(address, header string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("the address has to start with https:// and carry no user name")
	}
	if header != "" {
		m := feedHeader.FindStringSubmatch(header)
		if m == nil {
			return errors.New(`the request header has to look like "Name: value"`)
		}
		switch strings.ToLower(m[1]) {
		case "host", "content-length", "transfer-encoding", "connection":
			return errors.New("this request header cannot be set")
		}
	}
	return nil
}

// SealFeedKey encrypts the request header of a hash list.
func (s *Service) SealFeedKey(id int64, header string) ([]byte, error) {
	return s.Box.Seal([]byte(header), "rule:"+strconv.FormatInt(id, 10))
}

// UpdateHashFeed loads a hash list from its address, puts the hashes to use
// and matches them against the index. Whatever goes wrong, the hashes it had
// stay.
func (s *Service) UpdateHashFeed(ctx context.Context, id int64) (int, error) {
	defer s.begin(WorkRules)()
	added, err := s.updateHashFeed(ctx, id)
	if err != nil {
		if serr := s.Store.HashFeedFailed(context.WithoutCancel(ctx), id, err.Error()); serr != nil {
			return 0, serr
		}
	}
	return added, err
}

func (s *Service) updateHashFeed(ctx context.Context, id int64) (int, error) {
	rule, err := s.Store.Rule(ctx, id)
	if err != nil {
		return 0, err
	}
	header := ""
	if rule.FeedKeySet {
		sealed, err := s.Store.FeedKey(ctx, id)
		if err != nil {
			return 0, err
		}
		plain, err := s.Box.Open(sealed, "rule:"+strconv.FormatInt(id, 10))
		if err != nil {
			return 0, errors.New("the stored request header cannot be read; enter it again")
		}
		header = string(plain)
	}
	if err := CheckHashFeed(rule.FeedURL, header); err != nil {
		return 0, err
	}
	// On disk, because the list can be larger than the memory at hand, and
	// before the database is touched, because that waits for nobody.
	tmp, err := os.CreateTemp(s.cfg.DataDir, "hash-list-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := fetchHashFeed(ctx, rule.FeedURL, header, tmp); err != nil {
		return 0, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if _, err := s.Store.ReplaceFeedHashes(ctx, id, tmp); err != nil {
		return 0, err
	}
	if !rule.Enabled {
		return 0, nil
	}
	return s.MatchHashList(context.WithoutCancel(ctx), id)
}

func fetchHashFeed(ctx context.Context, address, header string, to io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "snaphound")
	if m := feedHeader.FindStringSubmatch(header); m != nil {
		req.Header.Set(m[1], m[2])
	}
	// A redirect to another host would hand the key to that host.
	client := *feedClient
	follow := feedClient.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if header != "" && next.URL.Host != via[0].URL.Host {
			return errors.New("the address leads to another server, which would get the request header")
		}
		if follow != nil {
			return follow(next, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		// The error of the client quotes the address, which may carry a key.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return fmt.Errorf("download the list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download the list: the server answered %s", resp.Status)
	}
	n, err := io.Copy(to, io.LimitReader(resp.Body, maxHashFeed+1))
	if err != nil {
		return fmt.Errorf("download the list: %w", err)
	}
	if n > maxHashFeed {
		return errors.New("the list is larger than 256 MiB")
	}
	return nil
}

// updateHashFeeds loads the hash lists that are due.
func (s *Service) updateHashFeeds(ctx context.Context) {
	due, err := s.Store.HashFeedsDue(ctx, hashFeedEvery, hashFeedRetry)
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Warn("look for hash lists to load", "error", err)
		}
		return
	}
	for _, id := range due {
		if _, err := s.UpdateHashFeed(ctx, id); err != nil && ctx.Err() == nil {
			s.Log.Warn("load hash list", "rule", id, "error", err)
		}
	}
}
