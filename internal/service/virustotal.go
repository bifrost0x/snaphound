package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/bifrost0x/snaphound/internal/store"
)

// VirusTotal is asked about a file only when an administrator stored a key
// and checks a finding again by hand. The request names the SHA-256 of the
// file and nothing else; no file is ever sent.
const (
	vtSetting = "virustotal_key"
	// vtQuiet is how long VirusTotal must have known a file, and vtScanners
	// how many scanners must have looked at it, before their silence rules a
	// finding out. Malware of the day is unknown to most of them.
	vtQuiet    = 30 * 24 * time.Hour
	vtScanners = 30
)

// Results of asking VirusTotal during a check, for the interface.
const (
	AskedNot    = ""       // no key, or no finding that needed it
	AskedOK     = "asked"  // every file in question was asked about
	AskedLimit  = "limit"  // the key's quota ended before the last file
	AskedFailed = "failed" // VirusTotal did not answer
)

var (
	vtURL    = "https://www.virustotal.com/api/v3/files/"
	vtClient = &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	vtKeyForm  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errVTLimit = errors.New("the quota of the VirusTotal key is used up")
)

// SetVirusTotalKey stores the key, or removes it when it is empty.
func (s *Service) SetVirusTotalKey(ctx context.Context, key string) error {
	if key == "" {
		return s.Store.SetSetting(ctx, vtSetting, "")
	}
	if !vtKeyForm.MatchString(key) {
		return errors.New("a VirusTotal key has 64 characters, 0-9 and a-f")
	}
	sealed, err := s.Box.Seal([]byte(key), vtSetting)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, vtSetting, base64.StdEncoding.EncodeToString(sealed))
}

// VirusTotalOn tells whether a key is stored.
func (s *Service) VirusTotalOn(ctx context.Context) (bool, error) {
	v, err := s.Store.Setting(ctx, vtSetting)
	return v != "", err
}

func (s *Service) virusTotalKey(ctx context.Context) (string, error) {
	v, err := s.Store.Setting(ctx, vtSetting)
	if err != nil || v == "" {
		return "", err
	}
	sealed, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return "", errors.New("the stored VirusTotal key cannot be read; enter it again")
	}
	key, err := s.Box.Open(sealed, vtSetting)
	if err != nil {
		return "", errors.New("the stored VirusTotal key cannot be read; enter it again")
	}
	return string(key), nil
}

func askVirusTotal(ctx context.Context, key, sha string) (store.Opinion, error) {
	var o store.Opinion
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vtURL+sha, nil)
	if err != nil {
		return o, err
	}
	req.Header.Set("User-Agent", "snaphound")
	req.Header.Set("x-apikey", key)
	resp, err := vtClient.Do(req)
	if err != nil {
		return o, errors.New("VirusTotal did not answer")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return o, nil
	case http.StatusTooManyRequests:
		return o, errVTLimit
	case http.StatusUnauthorized, http.StatusForbidden:
		return o, errors.New("VirusTotal refused the key")
	default:
		return o, errors.New("VirusTotal answered with " + resp.Status)
	}
	var body struct {
		Data struct {
			Attributes struct {
				First int64          `json:"first_submission_date"`
				Stats map[string]int `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return o, errors.New("the answer of VirusTotal cannot be read")
	}
	a := body.Data.Attributes
	o.Known, o.First = true, time.Unix(a.First, 0)
	o.Flagged = a.Stats["malicious"] + a.Stats["suspicious"]
	o.Scanners = o.Flagged + a.Stats["harmless"] + a.Stats["undetected"]
	return o, nil
}

// quiet tells whether the silence of VirusTotal rules a finding out.
func quiet(o store.Opinion, now time.Time) bool {
	return o.Known && o.Flagged == 0 && o.Scanners >= vtScanners && now.Sub(o.First) >= vtQuiet
}

// askAbout asks VirusTotal about the files of findings that still match and
// rest on one source, and notes the answers. The findings its silence rules
// out are set to gone in results.
func (s *Service) askAbout(ctx context.Context, items []store.RecheckItem, results map[int64]int) (string, error) {
	key, err := s.virusTotalKey(ctx)
	if err != nil || key == "" {
		return AskedNot, err
	}
	bySHA := map[string][]int64{}
	var order []string
	for _, it := range items {
		if r := results[it.ID]; r != store.RecheckMatched && r != store.RecheckStrong {
			continue
		}
		f, err := s.Store.Finding(ctx, it.ID)
		if err != nil {
			return AskedNot, err
		}
		if f.Status != store.StatusOpen || f.Evidence == nil || f.Evidence.Confirmed {
			continue
		}
		if _, ok := bySHA[it.SHA256]; !ok {
			order = append(order, it.SHA256)
		}
		bySHA[it.SHA256] = append(bySHA[it.SHA256], it.ID)
	}
	if len(order) == 0 {
		return AskedNot, nil
	}
	for _, sha := range order {
		o, err := askVirusTotal(ctx, key, sha)
		if errors.Is(err, errVTLimit) {
			return AskedLimit, nil
		}
		if err != nil {
			s.Log.Warn("ask VirusTotal", "error", err.Error())
			return AskedFailed, nil
		}
		out := quiet(o, time.Now())
		if err := s.Store.SetOpinion(ctx, bySHA[sha], o, out); err != nil {
			return AskedNot, err
		}
		if out {
			for _, id := range bySHA[sha] {
				results[id] = store.RecheckGone
			}
		}
	}
	return AskedOK, nil
}
