package scan

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Stats is what a scan records about a snapshot. It is stored with the
// snapshot and is the baseline material for later snapshots.
type Stats struct {
	store.ScanFacts
	Kind string `json:"kind"`
	// Churn is the share of the previous snapshot's files that were
	// modified, renamed or removed.
	Churn         float64 `json:"churn"`
	BaselineChurn float64 `json:"baseline_churn"`
	// ChurnDeviation is the robust z-score of Churn against the baseline;
	// 0 while there is too little history.
	ChurnDeviation float64  `json:"churn_deviation"`
	BaselineSize   int      `json:"baseline_size"`
	AppendedExt    string   `json:"appended_ext,omitempty"`
	AppendedCount  int64    `json:"appended_count"`
	RansomNotes    int64    `json:"ransom_notes"`
	RansomExts     int64    `json:"ransom_exts"`
	Reasons        []string `json:"reasons"`
	DurationMS     int64    `json:"duration_ms"`
	First          bool     `json:"first"`
	// Alarm is set if the scan itself raised the anomaly finding, as opposed to
	// inheriting the verdict.
	Alarm bool `json:"alarm,omitempty"`
	// Lost is set if the scan raised the finding about files that disappeared.
	Lost bool `json:"lost,omitempty"`
	// EarlierEncrypted counts files flagged in the snapshots since the last
	// alarm, EarlierDays the snapshots that had any. A slow attack stays below
	// the limits of a single day.
	EarlierEncrypted int64 `json:"earlier_encrypted,omitempty"`
	EarlierDays      int   `json:"earlier_days,omitempty"`

	// spread is the usual deviation from the baseline churn.
	spread float64
}

// deviation returns how far the churn is from the baseline, 0 while there is
// too little history.
func (s *Stats) deviation() float64 {
	if s.BaselineSize < minBaseline {
		return 0
	}
	return math.Round((s.Churn-s.BaselineChurn)/s.spread*10) / 10
}

// Thresholds of the two-stage detection. Stage one asks whether the amount
// of change is out of character for the workload. Stage two asks whether the
// changed content looks encrypted. Either a strong stage-two signal alone or
// a stage-one deviation backed by a moderate stage-two signal raises a
// snapshot to suspicious.
const (
	minBaseline        = 5
	churnDeviationHigh = 6.0
	churnAbsoluteHigh  = 0.30

	encStrongCount = 20
	encStrongRatio = 0.25
	encModerate    = 10
	massRenameMin  = 50
	ransomExtMin   = 20

	lostMin   = 20
	lostRatio = 0.30
	lostMost  = 0.90

	slowCount = 30 // over several snapshots
	slowDays  = 3

	imageMinBlocks = 64 // 256 MiB of 4 MiB blocks
	imageEncRatio  = 0.80
)

// churnAnomalous reports whether stage one fires.
func (s *Stats) churnAnomalous() bool {
	if s.First {
		return false
	}
	if s.BaselineSize >= minBaseline {
		return s.ChurnDeviation >= churnDeviationHigh && s.Churn >= 0.05
	}
	return s.Churn >= churnAbsoluteHigh
}

// baseline derives the churn from the facts and compares it with earlier
// snapshots' stats.
func (s *Stats) baseline(history []json.RawMessage) {
	if s.PrevFiles > 0 {
		s.Churn = float64(s.Modified+s.Renamed+s.Removed) / float64(s.PrevFiles)
	}
	var churns []float64
	for _, raw := range history {
		var h Stats
		if json.Unmarshal(raw, &h) != nil || h.First {
			continue
		}
		churns = append(churns, h.Churn)
	}
	s.earlier(history)
	s.BaselineSize = len(churns)
	if len(churns) == 0 {
		return
	}
	med := median(churns)
	dev := make([]float64, len(churns))
	for i, c := range churns {
		dev[i] = math.Abs(c - med)
	}
	mad := median(dev)
	s.BaselineChurn = med
	// A workload that barely changes has a MAD near zero; the floor keeps a
	// handful of edited files from looking like a hundred-sigma event.
	s.spread = math.Max(1.4826*mad, 0.01)
	s.ChurnDeviation = s.deviation()
}

// earlier adds up what the snapshots since the last alarm had flagged without
// raising one. The history starts with the newest snapshot.
func (s *Stats) earlier(history []json.RawMessage) {
	s.EarlierEncrypted, s.EarlierDays = 0, 0
	for _, raw := range history {
		var h Stats
		if json.Unmarshal(raw, &h) != nil {
			continue
		}
		if h.Alarm || h.First {
			return
		}
		if h.Encrypted > 0 {
			s.EarlierEncrypted += h.Encrypted
			s.EarlierDays++
		}
	}
}

func median(v []float64) float64 {
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	n := len(c)
	if n%2 == 1 {
		return c[n/2]
	}
	return (c[n/2-1] + c[n/2]) / 2
}

// highRatio is the share of the analysed changed blocks that are
// high-entropy.
func (s *Stats) highRatio() float64 {
	if s.Analysed == 0 {
		return 0
	}
	return float64(s.HighEntropy) / float64(s.Analysed)
}

// imageEncrypted reports whether the changes to a disk image look like
// encryption. Blocks have no file type to lose; what separates encryption
// from ordinary writes is that nearly every changed block is high-entropy at
// once, on top of an unusual amount of change.
func (s *Stats) imageEncrypted() bool {
	return s.churnAnomalous() && s.Analysed >= imageMinBlocks && s.highRatio() >= imageEncRatio
}

// LossSeverity rates how much of the files disappeared.
func (s *Stats) LossSeverity() string {
	if float64(s.PrevFiles-s.Files) >= lostMost*float64(s.PrevFiles) {
		return "critical"
	}
	return "high"
}

// deletion returns the finding for a snapshot that lost a large part of its
// files. It counts what is missing in total: an upgrade that replaces files, or
// a directory that was moved, leaves about as many as before.
func (s *Stats) deletion() *store.NewFinding {
	lost := s.PrevFiles - s.Files
	if s.First || s.Kind != source.KindFiles || lost <= 0 || s.Files > 0 &&
		(lost < lostMin || float64(lost) < lostRatio*float64(s.PrevFiles)) {
		return nil
	}
	s.Lost = true
	reason := fmt.Sprintf("%d of %d files disappeared", lost, s.PrevFiles)
	if s.Files == 0 {
		reason = fmt.Sprintf("the backup is empty, the one before was not (files: %d)", s.PrevFiles)
	}
	s.Reasons = append(s.Reasons, reason)
	return &store.NewFinding{
		Kind: store.KindAnomaly, Severity: s.LossSeverity(), Engine: "anomaly", Rule: store.RuleDeletion,
		Detail: map[string]any{"reasons": []string{reason}, "files_before": s.PrevFiles, "files_now": s.Files},
	}
}

const canaryReason = "the canary file "

// canaries returns the finding for canary files that changed or are gone.
// One such file is enough: nobody has a reason to touch it.
func (s *Stats) canaries(changed, gone []string) *store.NewFinding {
	if len(changed)+len(gone) == 0 {
		return nil
	}
	s.Alarm = true
	var reasons []string
	for _, p := range changed {
		reasons = append(reasons, canaryReason+p+" was changed")
	}
	for _, p := range gone {
		reasons = append(reasons, canaryReason+p+" is gone")
	}
	s.Reasons = append(s.Reasons, reasons...)
	return &store.NewFinding{
		Kind: store.KindAnomaly, Severity: "critical", Engine: "anomaly", Rule: store.RuleCanary,
		Detail: map[string]any{"reasons": reasons, "changed": changed, "gone": gone},
	}
}

// evaluate scores the snapshot and returns the anomaly finding, if any.
func (s *Stats) evaluate(samples []string) (score float64, finding *store.NewFinding) {
	s.Reasons = []string{}
	if s.Kind == source.KindFiles && s.Unread > 0 {
		what := "1 file or directory"
		if s.Unread > 1 {
			what = fmt.Sprintf("%d files or directories", s.Unread)
		}
		s.Reasons = append(s.Reasons, what+" could not be read or checked completely")
	}
	if s.First {
		return 0, nil
	}

	stage1 := s.churnAnomalous()
	changed := s.Modified + s.Renamed + s.Added + s.Caught
	var encRatio float64
	if changed > 0 {
		encRatio = float64(s.Encrypted) / float64(changed)
	}
	suspicious := false
	severity := "high"

	if s.Kind == source.KindImage {
		highRatio := s.highRatio()
		if stage1 {
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%.0f%% of the image changed, against a usual %.1f%%", s.Churn*100, s.BaselineChurn*100))
		}
		if s.imageEncrypted() {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%.0f%% of the changed blocks are high-entropy, as after encryption", highRatio*100))
			if highRatio >= 0.95 && s.Churn >= 0.5 {
				severity = "critical"
			}
		}
		score = math.Min(100, s.Churn*60+highRatio*40)
		if !stage1 {
			score = math.Min(score, 30)
		}
	} else {
		if stage1 {
			if s.BaselineSize >= minBaseline {
				s.Reasons = append(s.Reasons, fmt.Sprintf(
					"%.1f%% of files changed or disappeared, against a usual %.1f%%",
					s.Churn*100, s.BaselineChurn*100))
			} else {
				s.Reasons = append(s.Reasons, fmt.Sprintf(
					"%.0f%% of files changed or disappeared", s.Churn*100))
			}
		}
		if s.Encrypted >= encStrongCount && encRatio >= encStrongRatio {
			suspicious = true
			reason := fmt.Sprintf("%d changed files lost their file structure, as after encryption", s.Encrypted)
			if s.Emptied*2 >= s.Encrypted {
				reason = fmt.Sprintf("%d files are still there but empty or filled with zeros", s.Emptied)
			}
			s.Reasons = append(s.Reasons, reason)
		} else if stage1 && s.Encrypted >= encModerate {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%d changed files look encrypted while the change rate is unusual", s.Encrypted))
		} else if s.Encrypted > 0 && s.EarlierDays+1 >= slowDays && s.EarlierEncrypted+s.Encrypted >= slowCount {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%d files lost their file structure little by little in %d backups; the clean backups before this one already hold some of them",
				s.EarlierEncrypted+s.Encrypted, s.EarlierDays+1))
		}
		if s.AppendedCount >= massRenameMin {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%d files were renamed by appending .%s", s.AppendedCount, s.AppendedExt))
		}
		if s.RansomExts >= ransomExtMin {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%d new files carry an extension used by ransomware", s.RansomExts))
		}
		if s.RansomNotes > 0 && (s.Encrypted >= 5 || s.AppendedCount >= 5 || s.RansomExts >= 5) {
			suspicious = true
			s.Reasons = append(s.Reasons, fmt.Sprintf(
				"%d files are named like ransom notes", s.RansomNotes))
		}
		if s.Encrypted >= 100 || (encRatio >= 0.5 && s.Encrypted >= encStrongCount) {
			severity = "critical"
		}

		score = math.Min(60, float64(s.Encrypted)) * (0.5 + math.Min(encRatio, 0.5))
		if stage1 {
			score += 20
		}
		if s.AppendedCount >= massRenameMin || s.RansomExts >= ransomExtMin {
			score += 20
		}
		if s.RansomNotes > 0 {
			score += 10
		}
		score = math.Min(100, score)
	}
	score = math.Round(score)

	if !suspicious {
		return score, nil
	}
	if score < 50 {
		score = 50
	}
	s.Alarm = true
	return score, &store.NewFinding{
		Kind:     store.KindAnomaly,
		Severity: severity,
		Engine:   "anomaly",
		Rule:     store.RuleEncryption,
		Detail: map[string]any{
			"reasons":         s.Reasons,
			"encrypted":       s.Encrypted,
			"churn":           s.Churn,
			"baseline_churn":  s.BaselineChurn,
			"churn_deviation": s.ChurnDeviation,
			"appended_ext":    s.AppendedExt,
			"appended_count":  s.AppendedCount,
			"ransom_notes":    s.RansomNotes,
			"ransom_exts":     s.RansomExts,
			"samples":         samples,
		},
	}
}
