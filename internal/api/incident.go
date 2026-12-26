package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

const (
	reportFindings  = 500
	reportSnapshots = 60
	reportPaths     = 200
)

// incidentFile is what the report on a machine is written from.
type incidentFile struct {
	Version  string
	At       time.Time
	Workload store.WorkloadSummary
	Incident *store.Incident
	// Restore is the command for the last clean backup, or why there is none.
	Restore   string
	Findings  []store.Finding
	Total     int
	Snapshots []store.Snapshot
	Copies    []store.WorkloadSummary
}

func stampUTC(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// oneLine keeps a name from a backup from breaking the layout of the report
// or the terminal it is read in.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

func stateText(w store.WorkloadSummary) string {
	switch {
	case w.LatestID == nil:
		return "not scanned yet"
	case w.Verdict == store.VerdictInfected:
		return "infected: malware was found"
	case w.Deletion:
		return "suspicious: many files disappeared"
	case w.Told:
		return "suspicious: reported as compromised"
	case w.Canary:
		return "suspicious: a canary file was changed or is gone"
	case w.Verdict == store.VerdictSuspicious:
		return "suspicious: signs of encryption"
	case w.Verdict == store.VerdictUnknown:
		return "incomplete: parts of the newest backup could not be read"
	}
	return "clean"
}

// text writes the report as plain text, so that it can be read anywhere and
// pasted into a ticket.
func (f incidentFile) text() string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	head := func(title string) { line("\n%s\n%s", title, strings.Repeat("-", len(title))) }
	w := f.Workload

	line("Snaphound incident report\n=========================\n")
	kind := "files"
	if w.Kind == "image" {
		kind = "disk image"
	}
	line("Machine:  %s (%s), from the connected backup %q", oneLine(w.Name), kind, oneLine(w.SourceName))
	line("Written:  %s by Snaphound %s", stampUTC(f.At), f.Version)
	line("State:    %s", stateText(w))
	line("All times are in UTC.")

	head("What happened")
	if r := w.Reported; r != nil {
		line("Reported as compromised since %s by %s.", stampUTC(r.Since), oneLine(r.By))
		if r.Note != "" {
			line("Note: %s", oneLine(r.Note))
		}
	}
	if in := f.Incident; in != nil {
		line("First backup that is not clean: %s, %s", stampUTC(in.FirstAt), in.FirstVerdict)
		unit := "files"
		if w.Kind == "image" {
			unit = "blocks"
		}
		line("Affected %s in the newest backup: %d", unit, in.Affected)
		if in.Missing > 0 {
			line("Files of the last clean backup that are gone from the newest: %d", in.Missing)
			paths(&b, in.MissingPaths, in.Missing)
		}
	} else if w.Reported == nil {
		line("Nothing is wrong with the newest backup.")
	}

	head("Where to go back to")
	if w.LastCleanAt == nil {
		line("There is no clean backup among those scanned.")
	} else {
		line("Last clean backup: %s", stampUTC(*w.LastCleanAt))
		if w.LastCleanUntil != nil {
			line("Going by earlier ones, the repository deletes it around %s. Stop the clean-up of old backups.", stampUTC(*w.LastCleanUntil))
		}
		line("Restore it into an empty directory and look at it before you replace anything:\n")
		for _, l := range strings.Split(strings.TrimRight(f.Restore, "\n"), "\n") {
			line("    %s", oneLine(l))
		}
		if in := f.Incident; in != nil && in.Newer > 0 {
			line("\nFiles that are new or changed since then and not flagged. A restore does not bring them back: %d", in.Newer)
			paths(&b, in.NewerPaths, in.Newer)
		}
	}

	head(fmt.Sprintf("Findings (%d)", f.Total))
	if f.Total == 0 {
		line("None.")
	}
	for _, x := range f.Findings {
		line("%s  %s  %s  %s  %s", stampUTC(x.SnapshotTime), x.Kind, x.Severity, strings.ReplaceAll(x.Status, "_", " "), oneLine(x.Rule))
		if x.Path != "" {
			line("    %s", oneLine(x.Path))
		}
		if x.SHA256 != "" {
			line("    SHA-256 %s", x.SHA256)
		}
	}
	if more := f.Total - len(f.Findings); more > 0 {
		line("and %d more", more)
	}

	head("Backups, newest first")
	for _, sn := range f.Snapshots {
		verdict := sn.Verdict
		if sn.State != store.StateScanned {
			verdict = sn.State
		}
		mark := ""
		if w.LastCleanID != nil && sn.ID == *w.LastCleanID {
			mark = "  <- last clean"
		}
		line("%s  %-10s  %s%s", stampUTC(sn.TakenAt), verdict, oneLine(sn.Name), mark)
	}
	if more := w.Snapshots - len(f.Snapshots); more > 0 {
		line("and %d older", more)
	}

	if len(f.Copies) > 0 {
		head("Other copies of this machine")
		for _, c := range f.Copies {
			newest, clean := "no backup yet", "no clean backup"
			if c.NewestAt != nil {
				newest = "newest backup " + stampUTC(*c.NewestAt)
			}
			if c.LastCleanAt != nil {
				clean = "last clean " + stampUTC(*c.LastCleanAt)
			}
			line("%s: %s, %s, %s", oneLine(c.SourceName), stateText(c), newest, clean)
		}
	}
	return b.String()
}

func paths(b *strings.Builder, list []string, total int) {
	for _, p := range list {
		fmt.Fprintf(b, "    %s\n", oneLine(p))
	}
	if more := total - len(list); more > 0 {
		fmt.Fprintf(b, "    and %d more\n", more)
	}
}

// incidentReport writes down what is known about the trouble of a machine,
// for a ticket, an insurer or whoever restores.
func (s *Server) incidentReport(w http.ResponseWriter, r *http.Request, p *principal) error {
	// A link on another site must not start one.
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		return errForbidden
	}
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	f := incidentFile{Version: s.opt.Version, At: time.Now()}
	if f.Workload, err = s.Store.WorkloadSummary(ctx, id); err != nil {
		return err
	}
	if f.Incident, err = s.Store.Incident(ctx, f.Workload, reportPaths); err != nil {
		return err
	}
	if f.Findings, f.Total, err = s.Store.Findings(ctx, store.FindingFilter{WorkloadID: id, ExcludeSensitive: true},
		store.Page{Limit: reportFindings}); err != nil {
		return err
	}
	if f.Snapshots, err = s.Store.Snapshots(ctx, id, store.Page{Limit: reportSnapshots}); err != nil {
		return err
	}
	if clean := f.Workload.LastCleanID; clean != nil {
		f.Restore = s.restoreCommand(r, f.Workload.Workload, *clean)
	}
	named, err := s.Store.WorkloadsNamed(ctx, f.Workload.Name)
	if err != nil {
		return err
	}
	for _, other := range named {
		if other == id {
			continue
		}
		c, err := s.Store.WorkloadSummary(ctx, other)
		if err != nil {
			return err
		}
		if c.SourceID != f.Workload.SourceID {
			f.Copies = append(f.Copies, c)
		}
	}
	s.audit(r, p, "workload.report", fmt.Sprintf("workload:%d", id), "")
	name := strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '.') {
			return r
		}
		return '_'
	}, f.Workload.Name)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="snaphound-incident-%s-%s.txt"`, name, f.At.UTC().Format(time.DateOnly)))
	_, err = w.Write([]byte(f.text()))
	return err
}

// restoreCommand returns the command that restores a snapshot, or a line
// that says why it cannot be given.
func (s *Server) restoreCommand(r *http.Request, wl store.Workload, snapshot int64) string {
	sn, err := s.Store.Snapshot(r.Context(), snapshot)
	if err != nil {
		return "(the backup cannot be read: " + err.Error() + ")"
	}
	if sn.Gone {
		return "(this backup no longer exists in the source)"
	}
	a, err := s.Svc.Open(r.Context(), wl.SourceID)
	if err != nil {
		return "(the source cannot be opened: " + err.Error() + ")"
	}
	return a.RestoreHint(source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name,
		Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}, "")
}
