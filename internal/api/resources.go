package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/execx"
	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/service"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

func (s *Server) routes() {
	m := s.mux
	const v = "/api/v1"
	m.HandleFunc("GET /healthz", s.open(s.healthz))
	m.HandleFunc("GET "+v+"/setup", s.open(s.setupState))
	m.HandleFunc("POST "+v+"/setup", s.open(s.setup))
	m.HandleFunc("POST "+v+"/login", s.open(s.login))
	m.HandleFunc("POST "+v+"/logout", s.guard(anyRole, s.logout))
	m.HandleFunc("GET "+v+"/session", s.guard(anyRole, s.session))
	m.HandleFunc("POST "+v+"/account/password", s.guard(anyRole, s.changePassword))
	m.HandleFunc("POST "+v+"/account/second-factor", s.guard(anyRole, s.startTOTP))
	m.HandleFunc("PUT "+v+"/account/second-factor", s.guard(anyRole, s.confirmTOTP))
	m.HandleFunc("DELETE "+v+"/account/second-factor", s.guard(anyRole, s.removeTOTP))
	m.HandleFunc("PUT "+v+"/second-factor-policy", s.guard(admin, s.setFactorPolicy))
	// The same with POST: some proxies drop the body of a DELETE.
	m.HandleFunc("POST "+v+"/account/second-factor/off", s.guard(anyRole, s.removeTOTP))

	m.HandleFunc("GET "+v+"/overview", s.guard(anyRole, s.overview))
	m.HandleFunc("GET "+v+"/system", s.guard(anyRole, s.system))
	m.HandleFunc("GET "+v+"/metrics", s.guard(anyRole, s.metrics))
	m.HandleFunc("GET "+v+"/search", s.guard(anyRole, s.search))

	m.HandleFunc("GET "+v+"/workloads", s.guard(anyRole, s.listWorkloads))
	m.HandleFunc("GET "+v+"/workloads/{id}", s.guard(anyRole, s.getWorkload))
	m.HandleFunc("PUT "+v+"/workloads/{id}", s.guard(admin, s.updateWorkload))
	m.HandleFunc("POST "+v+"/workloads/{id}/drill", s.guard(admin, s.requestDrill))
	m.HandleFunc("GET "+v+"/workloads/{id}/canaries", s.guard(anyRole, s.listCanaries))
	m.HandleFunc("PUT "+v+"/workloads/{id}/canaries", s.guard(admin, s.setCanaries))
	m.HandleFunc("GET "+v+"/workloads/{id}/incident-report", s.guard(anyRole, s.incidentReport))
	m.HandleFunc("PUT "+v+"/workloads/{id}/holds-malware", s.guard(admin, s.setHoldsMalware))
	m.HandleFunc("PUT "+v+"/workloads/{id}/reported", s.guard(admin, s.report))
	m.HandleFunc("DELETE "+v+"/workloads/{id}/reported", s.guard(admin, s.withdrawReport))
	m.HandleFunc("POST "+v+"/reported", s.guard(admin, s.reportByName))
	m.HandleFunc("POST "+v+"/workloads/{id}/read-test", s.guard(admin, s.requestReadTest))
	m.HandleFunc("GET "+v+"/workloads/{id}/snapshots", s.guard(anyRole, s.listSnapshots))
	m.HandleFunc("GET "+v+"/snapshots/{id}", s.guard(anyRole, s.getSnapshot))
	m.HandleFunc("GET "+v+"/snapshots/{id}/changes", s.guard(anyRole, s.snapshotChanges))
	m.HandleFunc("GET "+v+"/snapshots/{id}/restore-hint", s.guard(anyRole, s.restoreHint))
	m.HandleFunc("GET "+v+"/snapshots/{id}/download-size", s.guard(admin, s.downloadSize))
	m.HandleFunc("GET "+v+"/snapshots/{id}/download", s.guard(admin, s.download))
	m.HandleFunc("POST "+v+"/snapshots/{id}/retry", s.guard(admin, s.retrySnapshot))

	m.HandleFunc("GET "+v+"/scans", s.guard(anyRole, s.getScans))
	m.HandleFunc("PUT "+v+"/scans/window", s.guard(admin, s.setWindow))
	m.HandleFunc("POST "+v+"/scans/parallel", s.guard(admin, s.setParallel))
	m.HandleFunc("POST "+v+"/scans/pause", s.guard(admin, s.pauseScans))
	m.HandleFunc("POST "+v+"/scans/resume", s.guard(admin, s.resumeScans))
	m.HandleFunc("POST "+v+"/scans/now", s.guard(admin, s.scanAll))
	m.HandleFunc("POST "+v+"/workloads/{id}/scan", s.guard(admin, s.scanWorkload))
	m.HandleFunc("POST "+v+"/workloads/{id}/check", s.guard(admin, s.checkWorkload))
	m.HandleFunc("POST "+v+"/snapshots/{id}/scan", s.guard(admin, s.scanSnapshot))
	m.HandleFunc("POST "+v+"/snapshots/{id}/stop", s.guard(admin, s.stopScan))
	m.HandleFunc("POST "+v+"/snapshots/{id}/check", s.guard(admin, s.checkSnapshot))
	m.HandleFunc("POST "+v+"/checks", s.guard(admin, s.checkAll))
	m.HandleFunc("POST "+v+"/checks/stop", s.guard(admin, s.stopCheck))
	m.HandleFunc("POST "+v+"/checks/{id}/stop", s.guard(admin, s.stopCheck))

	m.HandleFunc("GET "+v+"/findings", s.guard(anyRole, s.listFindings))
	m.HandleFunc("GET "+v+"/findings/{id}", s.guard(anyRole, s.getFinding))
	m.HandleFunc("POST "+v+"/findings/{id}/status", s.guard(admin, s.setFindingStatus))
	m.HandleFunc("POST "+v+"/findings/recheck", s.guard(admin, s.recheckFindings))
	m.HandleFunc("GET "+v+"/known-files", s.guard(anyRole, s.listKnownFiles))
	m.HandleFunc("PUT "+v+"/known-files", s.guard(admin, s.setKnownFiles))

	m.HandleFunc("GET "+v+"/source-kinds", s.guard(anyRole, s.sourceKinds))
	m.HandleFunc("GET "+v+"/sources", s.guard(anyRole, s.listSources))
	m.HandleFunc("POST "+v+"/sources", s.guard(admin, s.createSource))
	m.HandleFunc("POST "+v+"/sources/test", s.guard(admin, s.testSource))
	m.HandleFunc("GET "+v+"/sources/discover", s.guard(admin, s.discoverSources))
	m.HandleFunc("GET "+v+"/sources/browse", s.guard(admin, s.browseFolders))
	m.HandleFunc("POST "+v+"/sources/pbs/certificate", s.guard(admin, s.pbsCertificate))
	m.HandleFunc("POST "+v+"/sources/pbs/datastores", s.guard(admin, s.pbsDatastores))
	m.HandleFunc("POST "+v+"/sources/sftp/hostkey", s.guard(admin, s.sftpHostKey))
	m.HandleFunc("POST "+v+"/sources/sftp/folders", s.guard(admin, s.sftpFolders))
	m.HandleFunc("PUT "+v+"/sources/{id}", s.guard(admin, s.updateSource))
	m.HandleFunc("DELETE "+v+"/sources/{id}", s.guard(admin, s.deleteSource))
	m.HandleFunc("POST "+v+"/sources/{id}/sync", s.guard(admin, s.syncSource))
	m.HandleFunc("POST "+v+"/sources/{id}/gate", s.guard(anyRole, s.gate))

	m.HandleFunc("GET "+v+"/rules", s.guard(anyRole, s.listRules))
	m.HandleFunc("POST "+v+"/rules/feed", s.guard(admin, s.updateFeed))
	m.HandleFunc("GET "+v+"/rules/{id}", s.guard(anyRole, s.getRule))
	m.HandleFunc("POST "+v+"/rules", s.guard(admin, s.saveRule))
	m.HandleFunc("PUT "+v+"/rules/{id}", s.guard(admin, s.saveRule))
	m.HandleFunc("DELETE "+v+"/rules/{id}", s.guard(admin, s.deleteRule))

	m.HandleFunc("GET "+v+"/hunts", s.guard(anyRole, s.listHunts))
	m.HandleFunc("POST "+v+"/hunts", s.guard(admin, s.createHunt))
	m.HandleFunc("GET "+v+"/hunts/{id}", s.guard(anyRole, s.getHunt))
	m.HandleFunc("POST "+v+"/hunts/{id}/cancel", s.guard(admin, s.cancelHunt))
	m.HandleFunc("DELETE "+v+"/hunts/{id}", s.guard(admin, s.deleteHunt))

	m.HandleFunc("GET "+v+"/channel-kinds", s.guard(anyRole, s.channelKinds))
	m.HandleFunc("GET "+v+"/channels", s.guard(anyRole, s.listChannels))
	m.HandleFunc("POST "+v+"/channels", s.guard(admin, s.createChannel))
	m.HandleFunc("POST "+v+"/channels/telegram-chats", s.guard(admin, s.telegramChats))
	m.HandleFunc("POST "+v+"/channels/{id}/report", s.guard(admin, s.sendReport))
	m.HandleFunc("PUT "+v+"/channels/{id}", s.guard(admin, s.updateChannel))
	m.HandleFunc("DELETE "+v+"/channels/{id}", s.guard(admin, s.deleteChannel))
	m.HandleFunc("POST "+v+"/channels/{id}/test", s.guard(admin, s.testChannel))

	m.HandleFunc("PUT "+v+"/heartbeat", s.guard(admin, s.setHeartbeat))
	m.HandleFunc("PUT "+v+"/guide/steps/{step}", s.guard(admin, s.skipStep))
	m.HandleFunc("PUT "+v+"/guide/link", s.guard(admin, s.setLink))
	m.HandleFunc("PUT "+v+"/guide/zone", s.guard(admin, s.setZone))
	m.HandleFunc("PUT "+v+"/channels/{id}/arrived", s.guard(admin, s.setArrived))
	m.HandleFunc("GET "+v+"/practice", s.guard(admin, s.pickPractice))
	m.HandleFunc("POST "+v+"/practice", s.guard(admin, s.savePractice))
	m.HandleFunc("GET "+v+"/virustotal", s.guard(anyRole, s.getVirusTotal))
	m.HandleFunc("PUT "+v+"/virustotal", s.guard(admin, s.setVirusTotal))
	m.HandleFunc("PUT "+v+"/clamav", s.guard(admin, s.setClam))
	m.HandleFunc("GET "+v+"/expected", s.guard(anyRole, s.listExpected))
	m.HandleFunc("PUT "+v+"/expected", s.guard(admin, s.setExpected))

	m.HandleFunc("GET "+v+"/users", s.guard(admin, s.listUsers))
	m.HandleFunc("POST "+v+"/users", s.guard(admin, s.createUser))
	m.HandleFunc("PUT "+v+"/users/{id}", s.guard(admin, s.updateUser))
	m.HandleFunc("DELETE "+v+"/users/{id}", s.guard(admin, s.deleteUser))
	m.HandleFunc("GET "+v+"/tokens", s.guard(admin, s.listTokens))
	m.HandleFunc("POST "+v+"/tokens", s.guard(admin, s.createToken))
	m.HandleFunc("DELETE "+v+"/tokens/{id}", s.guard(admin, s.deleteToken))
	m.HandleFunc("GET "+v+"/audit", s.guard(admin, s.auditLog))

	m.HandleFunc("/", s.static)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, _ *principal) error {
	ctx := r.Context()
	o, err := s.Store.Overview(ctx)
	if err != nil {
		return err
	}
	control, err := s.Svc.Control(ctx)
	if err != nil {
		return err
	}
	if o.Held, err = s.Store.Held(ctx, control.Open); err != nil {
		return err
	}
	activity, err := s.Store.RecentActivity(ctx, 12)
	if err != nil {
		return err
	}
	workloads, err := s.Store.Machines(ctx, 0)
	if err != nil {
		return err
	}
	// The dashboard leads with what needs attention.
	rank := map[string]int{store.VerdictInfected: 0, store.VerdictSuspicious: 1, store.VerdictUnknown: 2, store.VerdictClean: 3}
	sort.SliceStable(workloads, func(i, j int) bool { return rank[workloads[i].Verdict] < rank[workloads[j].Verdict] })
	record, err := s.Store.RecordSince(ctx, 0, time.Now().AddDate(0, 0, -recordDays))
	if err != nil {
		return err
	}
	channels, err := s.Store.Channels(ctx)
	if err != nil {
		return err
	}
	nights, err := s.Store.Nights(ctx, 0, nightDays, zone(r))
	if err != nil {
		return err
	}
	var alerts alertState
	for _, c := range channels {
		if !c.Enabled {
			continue
		}
		if c.Report != "" {
			alerts.Reports++
		}
		// Encryption and missing backups are reported as high.
		if notify.Rank(c.MinSeverity) > notify.Rank("high") {
			alerts.Partial++
			continue
		}
		alerts.Channels++
		switch {
		case c.LastError != "":
			alerts.Failing++
		case c.LastOKAt != nil:
			alerts.Proven++
		}
	}
	beat, err := s.Svc.Heartbeat(ctx)
	if err != nil {
		return err
	}
	guide, err := s.Svc.Guide(ctx)
	if err != nil {
		return err
	}
	for _, c := range channels {
		if c.Enabled && slices.Contains(guide.Arrived, c.ID) && notify.Rank(c.MinSeverity) <= notify.Rank("high") {
			alerts.Arrived++
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"heartbeat": beat, "guide": guide, "control": control,
		"summary": o, "activity": activity, "workloads": workloads, "engines": s.Svc.Engines.Status(),
		"record": record, "alerts": alerts, "nights": nights, "working": s.Svc.Working(),
	})
	return nil
}

// recordDays is the period the interface sums up.
const recordDays = 90

// nightDays is the number of days with a backup that are shown at a glance.
const nightDays = 24

// zone reads the time zone of the reader, such as Europe/Berlin, which decides
// the day a backup belongs to. Without a known one that is UTC.
func zone(r *http.Request) *time.Location {
	loc, err := time.LoadLocation(r.URL.Query().Get("tz"))
	if err != nil {
		return time.UTC
	}
	return loc
}

// alertState tells whether anybody would hear about a finding.
type alertState struct {
	Channels int `json:"channels"` // enabled ones that take all serious alerts
	Partial  int `json:"partial"`  // enabled ones that take only critical alerts
	Proven   int `json:"proven"`   // whose last message was accepted
	Arrived  int `json:"arrived"`  // whose message somebody has seen arrive
	Failing  int `json:"failing"`
	Reports  int `json:"reports"` // enabled ones with a regular report
}

func (s *Server) system(w http.ResponseWriter, r *http.Request, _ *principal) error {
	tools := map[string]bool{}
	for _, k := range source.Kinds() {
		for _, t := range k.Tools {
			tools[t] = execx.Available(t)
		}
	}
	tools["yara"] = execx.Available("yr")
	s.writeJSON(w, http.StatusOK, map[string]any{
		"version": s.opt.Version, "engines": s.Svc.Engines.Status(), "tools": tools,
		"uptime_sec": int(time.Since(s.started).Seconds()),
	})
	return nil
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request, _ *principal) error {
	o, err := s.Store.Overview(r.Context())
	if err != nil {
		return err
	}
	var b strings.Builder
	gauge := func(name, help string, v any, labels string) {
		if help != "" {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		}
		fmt.Fprintf(&b, "%s%s %v\n", name, labels, v)
	}
	gauge("snaphound_sources", "Configured backup sources.", o.Sources, "")
	gauge("snaphound_source_errors", "Enabled sources whose last sync failed.", o.SourceErrors, "")
	gauge("snaphound_snapshots", "Snapshots by scan state.", o.Scanned, `{state="scanned"}`)
	gauge("snaphound_snapshots", "", o.Pending, `{state="pending"}`)
	gauge("snaphound_snapshots", "", o.Scanning, `{state="scanning"}`)
	gauge("snaphound_snapshots", "", o.Failed, `{state="failed"}`)
	first := true
	for _, verdict := range []string{store.VerdictClean, store.VerdictSuspicious, store.VerdictInfected, store.VerdictUnknown} {
		help := ""
		if first {
			help, first = "Workloads by the verdict of their newest scanned snapshot.", false
		}
		gauge("snaphound_workloads", help, o.Verdicts[verdict], `{verdict="`+verdict+`"}`)
	}
	first = true
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		help := ""
		if first {
			help, first = "Open findings by severity.", false
		}
		gauge("snaphound_open_findings", help, o.OpenFindings[sev], `{severity="`+sev+`"}`)
	}
	gauge("snaphound_files_indexed", "Files in the newest snapshot of every workload.", o.FilesIndexed, "")
	if o.LastScanAt != nil {
		gauge("snaphound_last_scan_timestamp_seconds", "Time the last scan finished.", o.LastScanAt.Unix(), "")
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
	return nil
}

func (s *Server) search(w http.ResponseWriter, r *http.Request, _ *principal) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 3 {
		return bad("enter at least three characters")
	}
	if len(q) > 512 {
		return bad("the search text is too long")
	}
	files, err := s.Store.SearchFiles(r.Context(), q, queryInt(r, "workload"), page(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, files)
	return nil
}

func (s *Server) listWorkloads(w http.ResponseWriter, r *http.Request, _ *principal) error {
	list, err := s.Store.Machines(r.Context(), queryInt(r, "source"))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, list)
	return nil
}

func (s *Server) getWorkload(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	wl, err := s.Store.WorkloadSummary(r.Context(), id)
	if err != nil {
		return err
	}
	incident, err := s.Store.Incident(r.Context(), wl, 200)
	if err != nil {
		return err
	}
	record, err := s.Store.RecordSince(r.Context(), id, time.Now().AddDate(0, 0, -recordDays))
	if err != nil {
		return err
	}
	nights, err := s.Store.Nights(r.Context(), id, nightDays, zone(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, struct {
		store.WorkloadSummary
		Incident *store.Incident `json:"incident"`
		Record   store.Record    `json:"record"`
		Nights   []store.Night   `json:"nights"`
	}{wl, incident, record, append([]store.Night{}, nights[id]...)})
	return nil
}

func (s *Server) updateWorkload(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Watch *bool `json:"watch"`
		// Auto decides whether new backups are read without anybody asking.
		Auto *bool `json:"auto"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if in.Watch == nil && in.Auto == nil {
		return bad("watch or auto is required")
	}
	target := "workload:" + strconv.FormatInt(id, 10)
	if in.Watch != nil {
		if err := s.Store.SetWatch(r.Context(), id, *in.Watch); err != nil {
			return err
		}
		s.audit(r, p, "workload.watch", target, strconv.FormatBool(*in.Watch))
	}
	if in.Auto != nil {
		list, err := s.halves(r.Context(), id)
		if err != nil {
			return err
		}
		for _, wl := range list {
			if err := s.Store.SetAutoScan(r.Context(), wl.ID, *in.Auto); err != nil {
				return err
			}
		}
		s.audit(r, p, "workload.auto", target, strconv.FormatBool(*in.Auto))
		s.Svc.Kick()
	}
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) listCanaries(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if _, err := s.Store.Workload(r.Context(), id); err != nil {
		return err
	}
	list, err := s.Store.Canaries(r.Context(), id)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, list)
	return nil
}

func (s *Server) setCanaries(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Paths []string `json:"paths"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	wl, err := s.Store.Workload(r.Context(), id)
	if err != nil {
		return err
	}
	if wl.Kind != source.KindFiles {
		return bad("canary files need a backup of files; this one is a disk image")
	}
	if len(in.Paths) > store.MaxCanaries {
		return bad("at most %d canary files per machine", store.MaxCanaries)
	}
	for _, path := range in.Paths {
		if !strings.HasPrefix(path, "/") || len(path) < 2 || len(path) > 4096 || strings.ContainsAny(path, "\x00\r\n") || strings.HasSuffix(path, "/") {
			return bad("a canary file is given by its full path in the backup, like /srv/share/0000-do-not-touch.docx")
		}
	}
	if err := s.Store.SetCanaries(r.Context(), id, in.Paths); err != nil {
		return err
	}
	s.audit(r, p, "workload.canaries", "workload:"+strconv.FormatInt(id, 10), strconv.Itoa(len(in.Paths)))
	return s.listCanaries(w, r, p)
}

// setHoldsMalware marks a machine that keeps malware on purpose, such as a
// honeypot, or takes the mark away.
func (s *Server) setHoldsMalware(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		On bool `json:"on"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := s.Store.SetHoldsMalware(r.Context(), id, in.On); err != nil {
		return err
	}
	s.audit(r, p, "workload.holds_malware", "workload:"+strconv.FormatInt(id, 10), strconv.FormatBool(in.On))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// reportInput is what somebody outside knows about a compromised machine.
type reportInput struct {
	// Machine is the name of the machine, where the address does not say it.
	Machine string    `json:"machine"`
	Since   time.Time `json:"since"`
	Note    string    `json:"note"`
}

func (in *reportInput) check() error {
	in.Note = strings.TrimSpace(in.Note)
	if in.Since.IsZero() {
		return bad("since is required: the time from which the machine was compromised, like 2026-01-31T22:00:00Z")
	}
	if in.Since.After(time.Now().Add(time.Hour)) {
		return bad("since lies in the future")
	}
	if len(in.Note) > 500 {
		return bad("the note is longer than 500 characters")
	}
	return nil
}

// reportResult tells the caller where to go back to.
type reportResult struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	SourceName  string     `json:"source_name"`
	LastCleanID *int64     `json:"last_clean_id"`
	LastCleanAt *time.Time `json:"last_clean_at"`
}

func (s *Server) setReported(r *http.Request, p *principal, id int64, in *reportInput) (reportResult, error) {
	var rep *store.Reported
	detail := "withdrawn"
	if in != nil {
		rep = &store.Reported{Since: in.Since, Note: in.Note, By: p.Name}
		detail = "since " + in.Since.UTC().Format(time.RFC3339)
	}
	// Half a report would leave backups clean that are not.
	ctx := context.WithoutCancel(r.Context())
	if err := s.Store.SetReported(ctx, id, rep); err != nil {
		return reportResult{}, err
	}
	s.audit(r, p, "workload.reported", "workload:"+strconv.FormatInt(id, 10), detail)
	wl, err := s.Store.WorkloadSummary(ctx, id)
	return reportResult{wl.ID, wl.Name, wl.SourceName, wl.LastCleanID, wl.LastCleanAt}, err
}

func (s *Server) report(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in reportInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	out, err := s.setReported(r, p, id, &in)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) withdrawReport(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if _, err := s.setReported(r, p, id, nil); err != nil {
		return err
	}
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

// reportByName is for programs that know a machine by its name only. The
// same machine can be backed up to more than one place.
func (s *Server) reportByName(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in reportInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	in.Machine = strings.TrimSpace(in.Machine)
	if in.Machine == "" {
		return bad("machine is required: the name of the machine as Snaphound shows it")
	}
	ids, err := s.Store.WorkloadsNamed(r.Context(), in.Machine)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return &httpError{http.StatusNotFound, "no machine has this name"}
	}
	out := make([]reportResult, 0, len(ids))
	for _, id := range ids {
		res, err := s.setReported(r, p, id, &in)
		if err != nil {
			return err
		}
		out = append(out, res)
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) requestDrill(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	wl, err := s.Store.WorkloadSummary(r.Context(), id)
	if err != nil {
		return err
	}
	if wl.Verdict != store.VerdictClean {
		return &httpError{http.StatusConflict, "the test needs a clean newest snapshot to start from"}
	}
	if err := s.Svc.RequestDrill(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "workload.drill", "workload:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusAccepted, nil)
	return nil
}

func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	wl, err := s.Store.Workload(r.Context(), id)
	if err != nil {
		return err
	}
	list, err := s.Store.Snapshots(r.Context(), id, page(r))
	if err != nil {
		return err
	}
	if err := s.addCoverage(r.Context(), wl, list); err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, list)
	return nil
}

// addCoverage tells for scanned backups whose files are read which engines
// have seen them.
func (s *Server) addCoverage(ctx context.Context, wl store.Workload, list []store.Snapshot) error {
	if wl.Kind != source.KindFiles {
		return nil
	}
	coverage, err := s.Store.SnapshotCoverage(ctx, wl.ID)
	if err != nil {
		return err
	}
	for i, sn := range list {
		if sn.Seq == nil {
			continue
		}
		if c, ok := coverage[*sn.Seq]; ok {
			list[i].Coverage = &c
		}
	}
	return nil
}

func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	sn, err := s.Store.Snapshot(ctx, id)
	if err != nil {
		return err
	}
	wl, err := s.Store.WorkloadSummary(ctx, sn.WorkloadID)
	if err != nil {
		return err
	}
	one := []store.Snapshot{sn}
	if err := s.addCoverage(ctx, wl.Workload, one); err != nil {
		return err
	}
	checks, err := s.Store.Checks(ctx, id, 5)
	if err != nil {
		return err
	}
	out := map[string]any{"snapshot": one[0], "workload": wl, "checks": checks, "progress": s.Svc.Checking()}
	if sn.Seq != nil {
		for key, seq := range map[string]int64{"previous_id": *sn.Seq - 1, "next_id": *sn.Seq + 1} {
			if other, err := s.Store.SnapshotBySeq(ctx, sn.WorkloadID, seq); err == nil {
				out[key] = other.ID
			}
		}
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) snapshotChanges(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	sn, err := s.Store.Snapshot(r.Context(), id)
	if err != nil {
		return err
	}
	kind := r.URL.Query().Get("kind")
	switch kind {
	case "", "added", "removed", "encrypted":
	default:
		return bad("unknown change kind")
	}
	files, total, err := s.Store.SnapshotChanges(r.Context(), sn, kind, r.URL.Query().Get("q"), page(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": files, "total": total})
	return nil
}

// restoreHint returns the native command that restores a snapshot or one
// path of it. Snaphound shows the command and never runs it.
func (s *Server) restoreHint(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	sn, err := s.Store.Snapshot(ctx, id)
	if err != nil {
		return err
	}
	if sn.Gone {
		return &httpError{http.StatusConflict,
			"this snapshot no longer exists in the source; its name may belong to another one by now"}
	}
	wl, err := s.Store.Workload(ctx, sn.WorkloadID)
	if err != nil {
		return err
	}
	a, err := s.Svc.Open(ctx, wl.SourceID)
	if err != nil {
		return bad("the source cannot be opened: %s", err.Error())
	}
	hint := a.RestoreHint(source.Snapshot{ID: sn.NativeID, Workload: wl.Key, WorkloadName: wl.Name,
		Label: sn.Label, Kind: wl.Kind, Time: sn.TakenAt}, restorePath(r))
	s.writeJSON(w, http.StatusOK, map[string]string{"command": hint})
	return nil
}

func (s *Server) retrySnapshot(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := s.Store.RetrySnapshot(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &httpError{http.StatusConflict,
				"only a failed snapshot that is newer than everything already scanned can be retried"}
		}
		return err
	}
	s.audit(r, p, "snapshot.retry", "snapshot:"+strconv.FormatInt(id, 10), "")
	s.Svc.Kick()
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request, _ *principal) error {
	q := r.URL.Query()
	f := store.FindingFilter{
		WorkloadID: queryInt(r, "workload"), SnapshotID: queryInt(r, "snapshot"),
		Kind: q.Get("kind"), Status: q.Get("status"), Severity: q.Get("severity"), Query: q.Get("q"),
		ExcludeSensitive: q.Get("kind") == "" && q.Get("sensitive") != "1",
	}
	// machine names a workload together with the other half of a virtual machine.
	if id := queryInt(r, "machine"); id != 0 {
		f.WorkloadID, f.Halves = id, true
	}
	switch q.Get("weak") {
	case "1":
		f.Weak = "only"
	case "0":
		f.Weak = "none"
	}
	list, total, err := s.Store.Findings(r.Context(), f, page(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": list, "total": total})
	return nil
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	f, err := s.Store.Finding(r.Context(), id)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, f)
	return nil
}

func (s *Server) setFindingStatus(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Status   string `json:"status"`
		SameRule bool   `json:"same_rule"`
		// SameFile puts the content on the list of known files, which settles
		// it in every workload.
		SameFile bool `json:"same_file"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	switch in.Status {
	case store.StatusOpen, store.StatusAcknowledged, store.StatusFalsePositive:
	default:
		return bad("unknown status")
	}
	if in.SameFile {
		if in.Status != store.StatusFalsePositive || in.SameRule {
			return bad("a known file is a false positive of one content")
		}
		if err := s.Store.AddKnownFile(r.Context(), id, p.Name); err != nil {
			if errors.Is(err, store.ErrNotKnowable) {
				return bad("%s", err.Error())
			}
			return err
		}
		s.audit(r, p, "finding.known-file", "finding:"+strconv.FormatInt(id, 10), "")
		s.writeJSON(w, http.StatusNoContent, nil)
		return nil
	}
	if err := s.Store.SetFindingStatus(r.Context(), id, in.Status, p.Name, in.SameRule); err != nil {
		return err
	}
	detail := in.Status
	if in.SameRule {
		detail += " (all findings of this rule on the machine)"
	}
	s.audit(r, p, "finding.status", "finding:"+strconv.FormatInt(id, 10), detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

// recheckLimit bounds one request: every finding means reading a file from a backup.
const recheckLimit = 100

// recheckFindings reads the files of the given findings again now and says
// what came of each: ruled out, matched again, not readable, or nothing to read.
func (s *Server) recheckFindings(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if len(in.IDs) == 0 || len(in.IDs) > recheckLimit {
		return bad("name 1 to %d findings", recheckLimit)
	}
	results, asked, err := s.Svc.RecheckNow(r.Context(), in.IDs)
	if errors.Is(err, service.ErrNoEngines) {
		return &httpError{http.StatusConflict, err.Error()}
	}
	if err != nil {
		return err
	}
	type result struct {
		ID      int64  `json:"id"`
		Outcome string `json:"outcome"`
	}
	out := make([]result, 0, len(in.IDs))
	ruledOut := 0
	for _, id := range in.IDs {
		outcome := "matched"
		switch results[id] {
		case store.RecheckGone:
			outcome = "ruled_out"
			ruledOut++
		case store.RecheckUnread:
			outcome = "unread"
		case service.RecheckNoFile:
			outcome = "no_file"
		}
		out = append(out, result{id, outcome})
	}
	s.audit(r, p, "finding.recheck", fmt.Sprintf("%d findings", len(in.IDs)), fmt.Sprintf("%d ruled out", ruledOut))
	s.writeJSON(w, http.StatusOK, map[string]any{"results": out, "virustotal": asked})
	return nil
}

func (s *Server) listKnownFiles(w http.ResponseWriter, r *http.Request, _ *principal) error {
	files, err := s.Store.KnownFiles(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, files)
	return nil
}

// setKnownFiles replaces the list with the hashes in the text, in the format
// of a hash list.
func (s *Server) setKnownFiles(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Body string `json:"body"`
	}
	if err := decode(w, r, ruleBodyLimit, &in); err != nil {
		return err
	}
	files, err := store.ParseHashList(in.Body)
	if err != nil {
		return bad("%s", err.Error())
	}
	if err := s.Store.SetKnownFiles(r.Context(), files, p.Name); err != nil {
		return err
	}
	s.audit(r, p, "known-files.set", "known-files", strconv.Itoa(len(files))+" hashes")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) sourceKinds(w http.ResponseWriter, r *http.Request, _ *principal) error {
	s.writeJSON(w, http.StatusOK, source.Kinds())
	return nil
}

type sourceView struct {
	store.Source
	// SecretSet names the secret fields that hold a value. The values
	// themselves never leave the server.
	SecretSet []string `json:"secret_set"`
	// Usage is how full the storage is, nil where that cannot be told.
	Usage *store.Usage `json:"usage"`
	// Checks counts the backups by what the backup server's own check found:
	// "ok", "failed" and "none". Nil where there is no such check.
	Checks map[string]int `json:"checks"`
	// Stale counts the backups that wait for that check for more than two
	// weeks, and Tasks lists the tasks of the server that failed lately.
	Stale int                `json:"stale"`
	Tasks []store.SourceTask `json:"tasks"`
}

func (s *Server) viewSource(src store.Source) sourceView {
	v := sourceView{Source: src, SecretSet: []string{}}
	if sec, err := s.Svc.SourceSecret(src); err == nil {
		for k := range sec {
			v.SecretSet = append(v.SecretSet, k)
		}
		sort.Strings(v.SecretSet)
	}
	return v
}

func (s *Server) listSources(w http.ResponseWriter, r *http.Request, _ *principal) error {
	list, err := s.Store.Sources(r.Context())
	if err != nil {
		return err
	}
	usage, err := s.Store.SourceUsage(r.Context())
	if err != nil {
		return err
	}
	checks, err := s.Store.CheckCounts(r.Context())
	if err != nil {
		return err
	}
	stale, err := s.Store.StaleChecks(r.Context())
	if err != nil {
		return err
	}
	tasks, err := s.Store.SourceTasks(r.Context())
	if err != nil {
		return err
	}
	out := make([]sourceView, 0, len(list))
	for _, src := range list {
		v := s.viewSource(src)
		if u, ok := usage[src.ID]; ok {
			v.Usage = &u
		}
		v.Checks = checks[src.ID]
		v.Stale = stale[src.ID]
		v.Tasks = append([]store.SourceTask{}, tasks[src.ID]...)
		out = append(out, v)
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

type sourceInput struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	Values      map[string]string `json:"values"`
	IntervalSec int               `json:"interval_sec"`
	Backfill    int               `json:"backfill"`
	Enabled     bool              `json:"enabled"`
}

var nameRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,80}$`)

// resolve validates a submitted source. Secret fields left empty keep the
// value of the existing source, so the interface never needs to read one.
func (s *Server) resolve(in *sourceInput, existing *store.Source) (config, secret map[string]string, err error) {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return nil, nil, bad("a name of up to 80 characters is required")
	}
	if in.IntervalSec == 0 {
		in.IntervalSec = 3600
	}
	if in.IntervalSec < 300 || in.IntervalSec > 7*86400 {
		return nil, nil, bad("the sync interval must be between 5 minutes and 7 days")
	}
	if in.Backfill == 0 {
		in.Backfill = 30
	}
	if in.Backfill < 1 || in.Backfill > 10000 {
		return nil, nil, bad("the backfill must be between 1 and 10000 snapshots")
	}
	kind, ok := source.LookupKind(in.Kind)
	if !ok {
		return nil, nil, bad("unknown source kind")
	}
	values := map[string]string{}
	for k, v := range in.Values {
		values[k] = v
	}
	var kept []string
	if existing != nil {
		old, err := s.Svc.SourceSecret(*existing)
		// Without the old key only entering everything again helps.
		if err != nil && !errors.Is(err, service.ErrLostKey) {
			return nil, nil, err
		}
		for _, f := range kind.Fields {
			// What belongs to another place is not needed any more.
			if kind.PlaceField == "storage" && len(f.Places) > 0 && !slices.Contains(f.Places, values["storage"]) {
				continue
			}
			if f.Secret && values[f.Key] == "" && old[f.Key] != "" {
				values[f.Key] = old[f.Key]
				kept = append(kept, f.Label)
			}
		}
	}
	config, secret, err = source.Validate(in.Kind, values)
	if err != nil {
		return nil, nil, bad("%s", err.Error())
	}
	if len(kept) > 0 {
		for _, f := range kind.Fields {
			if f.Target && config[f.Key] != existing.Config[f.Key] {
				return nil, nil, reenter(f.Label, kept)
			}
		}
	}
	return config, secret, nil
}

// reenter refuses to use stored credentials for another destination.
// Otherwise anyone with a session could have them sent to a server of
// their own.
func reenter(field string, secrets []string) error {
	return bad("%s was changed: enter the stored credentials again (%s)", field, strings.Join(secrets, ", "))
}

func (s *Server) createSource(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in sourceInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	config, secret, err := s.resolve(&in, nil)
	if err != nil {
		return err
	}
	ctx := r.Context()
	id, err := s.Store.CreateSource(ctx, store.Source{Name: in.Name, Kind: in.Kind, Config: config,
		IntervalSec: in.IntervalSec, Backfill: in.Backfill, Enabled: in.Enabled})
	if errors.Is(err, store.ErrConflict) {
		return &httpError{http.StatusConflict, fmt.Sprintf("%q is connected already. If this is another backup, give it a name of its own under More options", in.Name)}
	}
	if err != nil {
		return err
	}
	sealed, err := s.Svc.SealSourceSecret(id, secret)
	if err == nil {
		err = s.Store.SetSourceSecret(ctx, id, sealed)
	}
	if err != nil {
		// A source without its credentials is useless; do not leave it behind.
		_ = s.Store.DeleteSource(context.WithoutCancel(ctx), id)
		return err
	}
	s.audit(r, p, "source.create", "source:"+in.Name, in.Kind)
	src, err := s.Store.Source(ctx, id)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusCreated, s.viewSource(src))
	return nil
}

func (s *Server) updateSource(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in sourceInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	ctx := r.Context()
	old, err := s.Store.Source(ctx, id)
	if err != nil {
		return err
	}
	in.Kind = old.Kind
	config, secret, err := s.resolve(&in, &old)
	if err != nil {
		return err
	}
	sealed, err := s.Svc.SealSourceSecret(id, secret)
	if err != nil {
		return err
	}
	if err := s.Store.UpdateSource(ctx, store.Source{ID: id, Name: in.Name, Config: config, Secret: sealed,
		IntervalSec: in.IntervalSec, Backfill: in.Backfill, Enabled: in.Enabled}); err != nil {
		return err
	}
	s.Svc.Forget(id, false)
	s.audit(r, p, "source.update", "source:"+in.Name, "")
	src, err := s.Store.Source(ctx, id)
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, s.viewSource(src))
	return nil
}

func (s *Server) deleteSource(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	src, err := s.Store.Source(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteSource(r.Context(), id); err != nil {
		return err
	}
	s.Svc.Forget(id, true)
	s.audit(r, p, "source.delete", "source:"+src.Name, "index and findings removed; the repository is untouched")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) testSource(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in sourceInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	var existing *store.Source
	if in.ID != 0 {
		old, err := s.Store.Source(r.Context(), in.ID)
		if err != nil {
			return err
		}
		existing, in.Kind = &old, old.Kind
	}
	if in.Name == "" {
		in.Name = "test"
	}
	config, secret, err := s.resolve(&in, existing)
	if err != nil {
		return err
	}
	s.audit(r, p, "source.test", "source:"+in.Name, in.Kind)
	if err := s.Svc.Test(r.Context(), in.Kind, config, secret); err != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return nil
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) syncSource(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	src, err := s.Store.Source(r.Context(), id)
	if err != nil {
		return err
	}
	s.audit(r, p, "source.sync", "source:"+src.Name, "")
	res, err := s.Svc.Sync(r.Context(), src)
	if err != nil {
		if r.Context().Err() != nil {
			return context.Canceled
		}
		if errors.Is(err, service.ErrBusy) {
			return err
		}
		s.writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return nil
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "new": res.New, "gone": res.Gone})
	return nil
}

// gate answers a script that wants to copy backups elsewhere. The status alone
// is enough for it: curl repeats a request after a 503 and gives up at a 409.
func (s *Server) gate(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	src, err := s.Store.Source(r.Context(), id)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	opt := service.GateOptions{Machines: q["machine"]}
	for _, a := range q["allow"] {
		switch a {
		case "incomplete":
			opt.Incomplete = true
		case "unscanned":
			opt.Unscanned = true
		default:
			return bad("allow is either incomplete or unscanned")
		}
	}
	g, err := s.Svc.CheckGate(r.Context(), src, opt)
	if errors.Is(err, service.ErrUnknownMachine) {
		return bad("%s", err)
	}
	if err != nil {
		return err
	}
	status := map[string]int{
		service.GateClean: http.StatusOK, service.GateWaiting: http.StatusServiceUnavailable,
	}[g.State]
	if status == 0 {
		status = http.StatusConflict
	}
	s.writeJSON(w, status, g)
	return nil
}

func (s *Server) listExpected(w http.ResponseWriter, r *http.Request, _ *principal) error {
	list, err := s.Svc.Expected(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, list)
	return nil
}

func (s *Server) setExpected(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Names []string `json:"names"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := s.Svc.SetExpected(r.Context(), in.Names); err != nil {
		return bad("%s", err.Error())
	}
	s.audit(r, p, "expected.set", "", strconv.Itoa(len(in.Names)))
	return s.listExpected(w, r, p)
}

func (s *Server) getVirusTotal(w http.ResponseWriter, r *http.Request, _ *principal) error {
	on, err := s.Svc.VirusTotalOn(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]bool{"enabled": on})
	return nil
}

func (s *Server) setVirusTotal(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Key string `json:"key"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	in.Key = strings.TrimSpace(in.Key)
	if err := s.Svc.SetVirusTotalKey(r.Context(), in.Key); err != nil {
		return bad("%s", err.Error())
	}
	detail := "key stored"
	if in.Key == "" {
		detail = "key removed"
	}
	s.audit(r, p, "virustotal.key", "", detail)
	return s.getVirusTotal(w, r, p)
}

// setClam switches the virus scanner on or off.
func (s *Server) setClam(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := s.Svc.SetClam(r.Context(), in.Enabled); errors.Is(err, service.ErrNoClam) {
		return &httpError{http.StatusConflict, engine.NoClamHost(service.ClamAddr())}
	} else if err != nil {
		return err
	}
	detail := "off"
	if in.Enabled {
		detail = "on"
	}
	s.audit(r, p, "clamav.switch", "", detail)
	s.writeJSON(w, http.StatusOK, s.Svc.Engines.Status())
	return nil
}

func (s *Server) setHeartbeat(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		URL string `json:"url"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	in.URL = strings.TrimSpace(in.URL)
	if len(in.URL) > 2048 {
		return bad("the address is too long")
	}
	if err := s.Svc.SetHeartbeat(r.Context(), in.URL); err != nil {
		return bad("the first signal failed: %s", err)
	}
	action := "heartbeat.set"
	if in.URL == "" {
		action = "heartbeat.remove"
	}
	s.audit(r, p, action, "heartbeat", "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

// feedAddress leaves only the server of a hash list's address to viewers. The
// rest of it may carry a key.
func feedAddress(address string, p *principal) string {
	if u, err := url.Parse(address); address != "" && !p.admin() {
		if err != nil {
			return ""
		}
		return u.Scheme + "://" + u.Host
	}
	return address
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request, p *principal) error {
	rules, err := s.Store.Rules(r.Context())
	if err != nil {
		return err
	}
	// Bodies can be megabytes; the list carries only their size.
	type item struct {
		store.Rule
		Body  string `json:"body,omitempty"`
		Bytes int    `json:"bytes"`
	}
	out := make([]item, 0, len(rules))
	for _, rule := range rules {
		out = append(out, item{Rule: rule, Bytes: len(rule.Body)})
		out[len(out)-1].Rule.Body = ""
		out[len(out)-1].FeedURL = feedAddress(rule.FeedURL, p)
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	rule, err := s.Store.Rule(r.Context(), id)
	if err != nil {
		return err
	}
	if rule.Feed != "" {
		rule.Body = "" // megabytes that nobody edits
	}
	rule.FeedURL = feedAddress(rule.FeedURL, p)
	s.writeJSON(w, http.StatusOK, rule)
	return nil
}

// updateFeed downloads the public rules and puts them to use.
func (s *Server) updateFeed(w http.ResponseWriter, r *http.Request, p *principal) error {
	s.audit(r, p, "rule.feed", "rule:"+service.YaraForge, "")
	// Finishing takes less than the client may be willing to wait.
	err := s.Svc.UpdateFeed(context.WithoutCancel(r.Context()))
	if errors.Is(err, service.ErrFeedBusy) {
		return &httpError{http.StatusConflict, err.Error()}
	}
	if err != nil {
		return &httpError{http.StatusBadGateway, err.Error()}
	}
	rule, err := s.Svc.FeedRule(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"note": rule.Note})
	return nil
}

func (s *Server) saveRule(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Body    string `json:"body"`
		Enabled bool   `json:"enabled"`
		Note    string `json:"note"`
		// FeedURL is where a hash list is loaded from. FeedKey is a request
		// header for it; nil keeps the stored one.
		FeedURL string  `json:"feed_url"`
		FeedKey *string `json:"feed_key"`
	}
	if err := decode(w, r, ruleBodyLimit, &in); err != nil {
		return err
	}
	ctx := r.Context()
	rule := store.Rule{Kind: in.Kind, Name: strings.TrimSpace(in.Name), Body: in.Body, Enabled: in.Enabled, Note: in.Note,
		FeedURL: strings.TrimSpace(in.FeedURL)}
	if r.Method == http.MethodPut {
		id, err := pathID(r)
		if err != nil {
			return err
		}
		old, err := s.Store.Rule(ctx, id)
		if err != nil {
			return err
		}
		if old.Feed != "" {
			// The feed owns everything but the switch.
			if err := s.Store.SetRuleEnabled(ctx, id, in.Enabled); err != nil {
				return err
			}
			s.audit(r, p, "rule.update", "rule:"+old.Name, old.Kind)
			if err := s.Svc.ReloadRules(context.WithoutCancel(ctx)); err != nil {
				return err
			}
			s.writeJSON(w, http.StatusOK, map[string]any{"id": id})
			return nil
		}
		if old.FeedKeySet && in.FeedKey == nil && rule.FeedURL != "" && rule.FeedURL != old.FeedURL {
			return reenter("The address", []string{"Request header"})
		}
		rule.ID, rule.Kind = id, old.Kind
	}
	if !nameRe.MatchString(rule.Name) {
		return bad("a name of up to 80 characters is required")
	}
	if len(rule.Note) > 500 {
		return bad("the note is too long")
	}
	loaded := rule.Kind == store.RuleHashes && rule.FeedURL != ""
	if rule.FeedURL != "" && !loaded {
		return bad("only a hash list can be loaded from an address")
	}
	if strings.TrimSpace(rule.Body) == "" && !loaded {
		return bad("the rule text is empty")
	}
	switch rule.Kind {
	case store.RuleHashes:
		if loaded {
			header := ""
			if in.FeedKey != nil {
				header = strings.TrimSpace(*in.FeedKey)
			}
			if err := service.CheckHashFeed(rule.FeedURL, header); err != nil {
				return bad("%s", err.Error())
			}
			break
		}
		if _, err := store.ParseHashList(rule.Body); err != nil {
			return bad("%s", err.Error())
		}
	case store.RuleYara:
		if err := engine.CheckRule(rule.Body); err != nil {
			return bad("%s", err.Error())
		}
		// The rule must compile together with the rules already enabled,
		// otherwise it would take signature scanning down with it.
		if rule.Enabled {
			others, err := s.Store.Rules(ctx)
			if err != nil {
				return err
			}
			bodies := []string{rule.Body}
			for _, o := range others {
				if o.Kind == store.RuleYara && o.Enabled && o.ID != rule.ID && o.Feed == "" {
					bodies = append(bodies, o.Body)
				}
			}
			if err := s.Svc.Engines.Validate(ctx, bodies); err != nil {
				return bad("%s", err.Error())
			}
		}
	default:
		return bad("unknown rule kind")
	}
	id, err := s.Store.SaveRule(ctx, rule)
	if err != nil {
		return err
	}
	action := "rule.create"
	if rule.ID != 0 {
		action = "rule.update"
	}
	s.audit(r, p, action, "rule:"+rule.Name, rule.Kind)
	out := map[string]any{"id": id}
	if loaded && in.FeedKey != nil {
		var sealed []byte
		if header := strings.TrimSpace(*in.FeedKey); header != "" {
			if sealed, err = s.Svc.SealFeedKey(id, header); err != nil {
				return err
			}
		}
		if err := s.Store.SetFeedKey(ctx, id, sealed); err != nil {
			return err
		}
	}
	if rule.Kind == store.RuleYara {
		if err := s.Svc.ReloadRules(context.WithoutCancel(ctx)); err != nil {
			return err
		}
	} else if loaded {
		// The list is stored with its address. What the download says is
		// kept with it, and the next try comes by itself.
		if rule.Enabled {
			added, err := s.Svc.UpdateHashFeed(context.WithoutCancel(ctx), id)
			if err != nil {
				out["feed_error"] = err.Error()
			} else {
				out["matches"] = added
			}
		}
	} else if rule.Enabled {
		// The rule is stored. A client that gives up now must not leave the
		// history unchecked.
		added, err := s.Svc.MatchHashList(context.WithoutCancel(ctx), id)
		if err != nil {
			return err
		}
		out["matches"] = added
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	rule, err := s.Store.Rule(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteRule(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "rule.delete", "rule:"+rule.Name, rule.Kind)
	if rule.Kind == store.RuleYara {
		if err := s.Svc.ReloadRules(context.WithoutCancel(r.Context())); err != nil {
			return err
		}
	}
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) listHunts(w http.ResponseWriter, r *http.Request, _ *principal) error {
	hunts, err := s.Store.Hunts(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, hunts)
	return nil
}

var sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func (s *Server) createHunt(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Name string         `json:"name"`
		Spec store.HuntSpec `json:"spec"`
	}
	if err := decode(w, r, ruleBodyLimit, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return bad("a name of up to 80 characters is required")
	}
	spec := in.Spec
	clean := func(list []string) []string {
		var out []string
		for _, v := range list {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	spec.Hashes, spec.Paths = clean(spec.Hashes), clean(spec.Paths)
	if len(spec.Hashes) > 5000 || len(spec.Paths) > 100 || len(spec.WorkloadIDs) > 500 {
		return bad("too many indicators in one hunt")
	}
	for _, h := range spec.Hashes {
		if !sha256Re.MatchString(h) {
			return bad("%q is not a SHA-256 hash", h)
		}
	}
	for _, pth := range spec.Paths {
		if len(pth) < 3 || len(pth) > 512 {
			return bad("path patterns must have between 3 and 512 characters")
		}
	}
	if strings.TrimSpace(spec.Yara) == "" {
		spec.Yara = ""
	} else if err := engine.CheckRule(spec.Yara); err != nil {
		return bad("%s", err.Error())
	} else if err := s.Svc.Engines.Validate(r.Context(), []string{spec.Yara}); err != nil {
		return bad("%s", err.Error())
	}
	if len(spec.Hashes) == 0 && len(spec.Paths) == 0 && spec.Yara == "" {
		return bad("a hunt needs at least one hash, path pattern or YARA rule")
	}
	id, err := s.Store.CreateHunt(r.Context(), in.Name, spec, p.Name)
	if err != nil {
		return err
	}
	s.audit(r, p, "hunt.create", "hunt:"+in.Name, "")
	s.writeJSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) getHunt(w http.ResponseWriter, r *http.Request, _ *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	h, err := s.Store.Hunt(r.Context(), id)
	if err != nil {
		return err
	}
	results, err := s.Store.HuntResults(r.Context(), id, page(r))
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"hunt": h, "results": results})
	return nil
}

func (s *Server) cancelHunt(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := s.Svc.CancelHunt(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "hunt.cancel", "hunt:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) deleteHunt(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteHunt(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "hunt.delete", "hunt:"+strconv.FormatInt(id, 10), "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) channelKinds(w http.ResponseWriter, r *http.Request, _ *principal) error {
	s.writeJSON(w, http.StatusOK, notify.Kinds)
	return nil
}

type channelView struct {
	store.Channel
	// Config holds the non-secret values; SecretSet names the secret ones
	// that are set.
	Config    map[string]string `json:"config"`
	SecretSet []string          `json:"secret_set"`
	// Arrived is set once somebody has seen a message arrive.
	Arrived bool `json:"arrived"`
}

func (s *Server) viewChannel(c store.Channel) channelView {
	v := channelView{Channel: c, Config: map[string]string{}, SecretSet: []string{}}
	cfg, err := s.Svc.ChannelConfig(c)
	spec, ok := notify.Spec(c.Kind)
	if err != nil || !ok {
		return v
	}
	for _, f := range spec.Fields {
		val := cfg[f.Key]
		switch {
		case val == "":
		case f.Secret:
			v.SecretSet = append(v.SecretSet, f.Key)
		default:
			v.Config[f.Key] = val
		}
	}
	return v
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request, p *principal) error {
	list, err := s.Store.Channels(r.Context())
	if err != nil {
		return err
	}
	guide, err := s.Svc.Guide(r.Context())
	if err != nil {
		return err
	}
	out := make([]channelView, 0, len(list))
	for _, c := range list {
		v := s.viewChannel(c)
		v.Arrived = slices.Contains(guide.Arrived, c.ID)
		if p.Role != store.RoleAdmin {
			// The address of a webhook or topic is often all it takes to
			// post to it.
			v.Config = map[string]string{}
			if v.LastError != "" {
				v.LastError = "the last delivery failed"
			}
		}
		out = append(out, v)
	}
	s.writeJSON(w, http.StatusOK, out)
	return nil
}

type channelInput struct {
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	Values      map[string]string `json:"values"`
	MinSeverity string            `json:"min_severity"`
	Enabled     bool              `json:"enabled"`
	Report      string            `json:"report"`
}

func (s *Server) resolveChannel(in *channelInput, existing *store.Channel) (map[string]string, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return nil, bad("a name of up to 80 characters is required")
	}
	switch in.MinSeverity {
	case "":
		in.MinSeverity = "medium"
	case "info", "low", "medium", "high", "critical":
	default:
		return nil, bad("unknown severity")
	}
	if in.Report != "" && in.Report != "weekly" && in.Report != "monthly" {
		return nil, bad("a report is sent weekly or monthly")
	}
	spec, ok := notify.Spec(in.Kind)
	if !ok {
		return nil, bad("unknown channel kind")
	}
	cfg := map[string]string{}
	for k, v := range in.Values {
		if v = strings.TrimSpace(v); v != "" {
			cfg[k] = v
		}
	}
	if existing != nil {
		var kept []string
		old, err := s.Svc.ChannelConfig(*existing)
		if err != nil && !errors.Is(err, service.ErrLostKey) {
			return nil, err
		}
		for _, f := range spec.Fields {
			if f.Secret && cfg[f.Key] == "" && old[f.Key] != "" {
				cfg[f.Key] = old[f.Key]
				kept = append(kept, f.Label)
			}
		}
		for _, f := range spec.Fields {
			if f.Target && len(kept) > 0 && cfg[f.Key] != old[f.Key] {
				return nil, reenter(f.Label, kept)
			}
		}
	}
	if err := notify.Validate(in.Kind, cfg); err != nil {
		return nil, bad("%s", err.Error())
	}
	return cfg, nil
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in channelInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	cfg, err := s.resolveChannel(&in, nil)
	if err != nil {
		return err
	}
	ctx := r.Context()
	id, err := s.Store.CreateChannel(ctx, store.Channel{Name: in.Name, Kind: in.Kind,
		MinSeverity: in.MinSeverity, Enabled: in.Enabled, Report: in.Report})
	if err != nil {
		return err
	}
	sealed, err := s.Svc.SealChannelConfig(id, cfg)
	if err == nil {
		err = s.Store.SetChannelConfig(ctx, id, sealed)
	}
	if err != nil {
		_ = s.Store.DeleteChannel(context.WithoutCancel(ctx), id)
		return err
	}
	s.audit(r, p, "channel.create", "channel:"+in.Name, in.Kind)
	s.writeJSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in channelInput
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	ctx := r.Context()
	old, err := s.Store.Channel(ctx, id)
	if err != nil {
		return err
	}
	in.Kind = old.Kind
	cfg, err := s.resolveChannel(&in, &old)
	if err != nil {
		return err
	}
	before, err := s.Svc.ChannelConfig(old)
	if err != nil && !errors.Is(err, service.ErrLostKey) {
		return err
	}
	sealed, err := s.Svc.SealChannelConfig(id, cfg)
	if err != nil {
		return err
	}
	if err := s.Store.UpdateChannel(ctx, store.Channel{ID: id, Name: in.Name,
		MinSeverity: in.MinSeverity, Enabled: in.Enabled, Report: in.Report}); err != nil {
		return err
	}
	if err := s.Store.SetChannelConfig(ctx, id, sealed); err != nil {
		return err
	}
	if !maps.Equal(before, cfg) {
		if err := s.Store.ForgetChannelResult(ctx, id); err != nil {
			return err
		}
		if err := s.Svc.SetArrived(ctx, id, false); err != nil {
			return err
		}
	}
	s.audit(r, p, "channel.update", "channel:"+in.Name, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	c, err := s.Store.Channel(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteChannel(r.Context(), id); err != nil {
		return err
	}
	s.audit(r, p, "channel.delete", "channel:"+c.Name, "")
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	c, err := s.Store.Channel(r.Context(), id)
	if err != nil {
		return err
	}
	s.audit(r, p, "channel.test", "channel:"+c.Name, "")
	err = s.Svc.SendTo(r.Context(), c, notify.Event{
		// As loud as a real alert, or the test would prove nothing.
		Type: "test", Severity: "high", Title: "Snaphound test notification",
		Message: "If you can read this, alerts about your backups reach you. Go back to Snaphound and confirm that it has arrived.",
		URL:     s.Svc.Link("/"), Time: time.Now().UTC(),
	})
	return s.writeResult(w, err)
}

// sendReport sends the report of the last seven days right away.
func (s *Server) sendReport(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	c, err := s.Store.Channel(r.Context(), id)
	if err != nil {
		return err
	}
	ev, err := s.Svc.Report(r.Context(), time.Now().AddDate(0, 0, -7))
	if err != nil {
		return err
	}
	s.audit(r, p, "channel.report", "channel:"+c.Name, "")
	return s.writeResult(w, s.Svc.SendTo(r.Context(), c, ev))
}

// telegramChats lists the chats a bot was written to from. It takes the token
// from the form or, for an existing channel, the stored one.
func (s *Server) telegramChats(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		ID    int64  `json:"id"`
		Token string `json:"token"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	token := strings.TrimSpace(in.Token)
	if token == "" && in.ID != 0 {
		c, err := s.Store.Channel(r.Context(), in.ID)
		if err != nil {
			return err
		}
		cfg, err := s.Svc.ChannelConfig(c)
		if err != nil {
			return err
		}
		if c.Kind == "telegram" {
			token = cfg["token"]
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	chats, err := notify.TelegramChats(ctx, token)
	if err != nil {
		return bad("%s", err.Error())
	}
	s.writeJSON(w, http.StatusOK, chats)
	return nil
}

// writeResult answers with the outcome of a delivery.
func (s *Server) writeResult(w http.ResponseWriter, err error) error {
	if err != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return nil
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}
