// Package service runs the background work: source sync, scans, hunts and
// notifications.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bifrost0x/snaphound/internal/engine"
	"github.com/bifrost0x/snaphound/internal/execx"
	"github.com/bifrost0x/snaphound/internal/notify"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/secret"
	"github.com/bifrost0x/snaphound/internal/source"
	"github.com/bifrost0x/snaphound/internal/store"
)

// Config holds the service's tunables.
type Config struct {
	DataDir      string
	RunDir       string
	AllowedRoots []string
	// DiskReader starts the process that parses the disks of virtual machines.
	DiskReader execx.Cmd
	// ScanWorkers is how many machines are scanned at the same time unless
	// somebody chose a number; 1 or less for one that fits the server.
	ScanWorkers int
	// Readers is how many pieces of one backup are fetched at the same time.
	Readers     int
	ScanTimeout time.Duration
	PublicURL   string
	Scan        scan.Options
}

const (
	maxScanAttempts = 5
	scanRetryWait   = time.Minute // before the first retry; see store.FailScan

	maxDeliveries = 10
)

// running is a scan in progress.
type running struct {
	source  int64
	started time.Time
	cancel  context.CancelFunc
	// stoppedBy names who wants it stopped.
	stoppedBy string
}

// Service owns the background loops.
type Service struct {
	Store   *store.Store
	Box     *secret.Box
	Engines *engine.Manager
	Scanner *scan.Scanner
	Log     *slog.Logger
	cfg     Config

	mu      sync.Mutex
	sources map[int64]source.Source
	scans   map[int64]running // by snapshot
	syncing map[int64]bool
	hunts   map[int64]context.CancelFunc
	checks  map[int64]*checking
	// drillAsked and readAsked hold the workloads that somebody wants tested
	// now, whatever the schedule says.
	drillAsked requests
	readAsked  requests

	// base is the context of the background work.
	base context.Context //nolint:containedctx // requests start work that outlives them

	wake      chan struct{}
	alerts    chan struct{}
	drill     chan struct{}
	checkWake chan struct{}
	controlMu sync.Mutex
	// feeding is held while the rule feed is downloaded.
	feeding sync.Mutex
	// beatMu keeps a changed heartbeat address from being overwritten.
	beatMu sync.Mutex
	// lastPass is when all due sources were last read.
	lastPass atomic.Int64
	// seated counts the scans at work.
	seated  atomic.Int32
	feedURL string
	// linkTo is the address that messages point to.
	linkTo atomic.Pointer[string]
	zone   atomic.Pointer[time.Location]
	wg     sync.WaitGroup

	workMu sync.Mutex
	works  map[string]work // by kind

	engineMu      sync.Mutex
	engineChecked time.Time
}

const engineCheckEvery = 30 * time.Second

// enginesReady refreshes the engines when ClamAV changed and reports whether
// every configured engine can be used.
func (s *Service) enginesReady(ctx context.Context) bool {
	s.engineMu.Lock()
	defer s.engineMu.Unlock()
	if time.Since(s.engineChecked) >= engineCheckEvery {
		if s.Engines.Status().Problem != "" || s.Engines.ClamChanged(ctx) {
			before := s.Engines.Status()
			if err := s.ReloadRules(ctx); err != nil && ctx.Err() == nil {
				s.Log.Error("reload engines", "error", err)
			}
			if st := s.Engines.Status(); st != before {
				s.Log.Info("signature engines changed", "clamav", st.ClamVersion, "yara", st.YaraVersion, "problem", st.Problem)
			}
		}
		s.engineChecked = time.Now()
	}
	return s.Engines.Status().Problem == ""
}

// spoolRoom is how many bytes may wait for the signature engines. The run
// directory is usually memory: of what the garbage collector leaves, three
// tenths of all, they get a third. The rest of the directory is for hunts and
// for what the tools need.
func spoolRoom(dir string) int64 {
	room := int64(1 << 30)
	if used, total := source.DiskUsage(dir); total > 0 {
		room = min(room, (total-used)/4*3)
	}
	return max(1, min(room, debug.SetMemoryLimit(-1)/7))
}

// New prepares a Service. Nothing runs until Start.
func New(st *store.Store, box *secret.Box, cfg Config, log *slog.Logger) (*Service, error) {
	// Whatever a previous process left on volatile storage is stale.
	if err := os.MkdirAll(cfg.RunDir, 0o700); err != nil {
		return nil, fmt.Errorf("create run directory: %w", err)
	}
	// MkdirAll keeps a directory that is already there, whatever its mode.
	if err := os.Chmod(cfg.RunDir, 0o700); err != nil { //nolint:gosec // a directory, which needs the bit to be entered
		return nil, fmt.Errorf("make run directory private: %w", err)
	}
	if err := clearDir(cfg.RunDir); err != nil {
		return nil, fmt.Errorf("clear run directory: %w", err)
	}
	cfg.Scan.SpoolDir = filepath.Join(cfg.RunDir, "spool")
	cfg.Scan.SpoolRoom = spoolRoom(cfg.RunDir)
	engines := engine.NewManager(cfg.RunDir, "")
	s := &Service{
		Store: st, Box: box, Engines: engines, Log: log, cfg: cfg,
		sources:    map[int64]source.Source{},
		works:      map[string]work{},
		scans:      map[int64]running{},
		syncing:    map[int64]bool{},
		hunts:      map[int64]context.CancelFunc{},
		checks:     map[int64]*checking{},
		drillAsked: requests{},
		readAsked:  requests{},
		checkWake:  make(chan struct{}, 1),
		wake:       make(chan struct{}, 1),
		alerts:     make(chan struct{}, 1),
		drill:      make(chan struct{}, 1),
		feedURL:    yaraForgeURL,
	}
	s.Scanner = &scan.Scanner{Store: st, Engines: engines, Options: cfg.Scan, Log: log}
	link, err := st.Setting(context.Background(), linkSetting)
	if err != nil {
		return nil, fmt.Errorf("read the address for messages: %w", err)
	}
	s.linkTo.Store(&link)
	zone, err := st.Setting(context.Background(), zoneSetting)
	if err != nil {
		return nil, fmt.Errorf("read the time zone of messages: %w", err)
	}
	s.useZone(zone)
	on, err := s.ClamOn(context.Background())
	if err != nil {
		return nil, fmt.Errorf("read the switch of the virus scanner: %w", err)
	}
	if on {
		engines.SetClam(ClamAddr())
	}
	return s, nil
}

// clearDir removes the contents of dir but not dir itself, which may be a
// mount point.
func clearDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// Start launches the background loops. They stop when ctx is cancelled;
// Wait blocks until they have.
func (s *Service) Start(ctx context.Context) error {
	if err := s.Store.ClearStage(ctx); err != nil {
		return err
	}
	// A scan that took the process down counts as failed. Otherwise one
	// snapshot could keep the service from ever getting to the others.
	interrupted, err := s.Store.InterruptedScans(ctx)
	if err != nil {
		return err
	}
	for _, id := range interrupted {
		if _, err := s.Store.FailScan(ctx, id, "the service stopped during the scan", maxScanAttempts, scanRetryWait); err != nil {
			return err
		}
	}
	if err := s.Store.ResetInterruptedHunts(ctx); err != nil {
		return err
	}
	if err := s.Store.ResetInterruptedChecks(ctx); err != nil {
		return err
	}
	s.base = ctx
	if err := s.reviseSensitive(ctx); err != nil {
		return err
	}
	if err := s.ReloadRules(ctx); err != nil {
		// A rule that no longer compiles must not keep the service down.
		s.Log.Error("signature rules could not be loaded; scans wait until this is fixed", "error", err)
	}
	s.lastPass.Store(time.Now().Unix())
	s.wg.Add(10 + MaxParallel)
	go s.heartbeatLoop(ctx)
	go s.feedLoop(ctx)
	go s.drillLoop(ctx)
	go s.matchHashLists(ctx)
	go s.alertLoop(ctx)
	go s.syncLoop(ctx)
	go s.huntLoop(ctx)
	go s.recheckLoop(ctx)
	go s.catchUpLoop(ctx)
	go s.checkLoop(ctx)
	for range MaxParallel {
		go s.scanLoop(ctx)
	}
	return nil
}

// matchHashLists finishes what a stop in the middle of saving a hash list
// may have left undone.
func (s *Service) matchHashLists(ctx context.Context) {
	defer s.wg.Done()
	rules, err := s.Store.Rules(ctx)
	for _, r := range rules {
		if err == nil && r.Enabled && r.Kind == store.RuleHashes {
			_, err = s.MatchHashList(ctx, r.ID)
		}
	}
	if err != nil && ctx.Err() == nil {
		s.Log.Error("match hash lists", "error", err)
	}
}

// MatchHashList checks a hash list against everything already indexed and
// returns the number of new findings.
func (s *Service) MatchHashList(ctx context.Context, ruleID int64) (int, error) {
	added := 0
	for {
		matches, err := s.Store.IOCMatches(ctx, ruleID, 5000)
		if err != nil || len(matches) == 0 {
			return added, err
		}
		n, err := s.Store.AddFindings(ctx, matches)
		added += n
		if err != nil || n == 0 {
			return added, err
		}
	}
}

// Wait blocks until all background loops have returned.
func (s *Service) Wait() { s.wg.Wait() }

func (s *Service) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// ReloadRules rebuilds the engine rule set from the enabled rules.
func (s *Service) ReloadRules(ctx context.Context) error {
	rules, feeds, err := s.Store.EnabledYara(ctx)
	if err != nil {
		s.Engines.Fail("The signature rules could not be read from the database.")
		return err
	}
	_, err = s.Engines.Build(ctx, rules, feeds...)
	return err
}

// ErrLostKey means that credentials were stored with another master key.
var ErrLostKey = errors.New("the stored credentials cannot be read with the present master key; enter them again")

func lostKey(err error) error {
	if errors.Is(err, secret.ErrInvalid) {
		return ErrLostKey
	}
	return err
}

// SourceSecret unseals a source's secret values.
func (s *Service) SourceSecret(src store.Source) (map[string]string, error) {
	out := map[string]string{}
	if len(src.Secret) == 0 {
		return out, nil
	}
	plain, err := s.Box.Open(src.Secret, "source:"+strconv.FormatInt(src.ID, 10))
	if err != nil {
		return nil, lostKey(err)
	}
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SealSourceSecret seals secret values for the source with the given ID.
func (s *Service) SealSourceSecret(id int64, values map[string]string) ([]byte, error) {
	plain, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	return s.Box.Seal(plain, "source:"+strconv.FormatInt(id, 10))
}

func (s *Service) env(key string) source.Env {
	return source.Env{
		WorkDir:      filepath.Join(s.cfg.DataDir, "work", key),
		RunDir:       filepath.Join(s.cfg.RunDir, key),
		AllowedRoots: s.cfg.AllowedRoots,
		Helper:       s.cfg.DiskReader,
		Readers:      s.cfg.Readers,
	}
}

// Open returns the adapter for a stored source, creating it on first use. It
// reads the configuration itself, under the lock Forget takes after a change:
// an adapter made from a configuration the caller read earlier could stay in
// use for good.
func (s *Service) Open(ctx context.Context, id int64) (source.Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.sources[id]; ok {
		return a, nil
	}
	src, err := s.Store.Source(ctx, id)
	if err != nil {
		return nil, err
	}
	sec, err := s.SourceSecret(src)
	if err != nil {
		return nil, err
	}
	env := s.env("source-" + strconv.FormatInt(src.ID, 10))
	for _, d := range []string{env.WorkDir, env.RunDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("prepare source directory: %w", err)
		}
	}
	a, err := source.Open(src.Kind, env, src.Config, sec)
	if err != nil {
		return nil, err
	}
	s.sources[src.ID] = a
	return a, nil
}

// Forget drops the cached adapter of a source after its configuration
// changed or it was deleted, and removes its materialised credentials.
func (s *Service) Forget(id int64, purge bool) {
	// The lock is held to the end: an adapter opened meanwhile would lose the
	// credential files it has just written.
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sources, id)
	for _, r := range s.scans {
		if r.source == id {
			r.cancel()
		}
	}
	for _, c := range s.checks {
		if c.source == id {
			c.cancel()
		}
	}
	env := s.env("source-" + strconv.FormatInt(id, 10))
	dirs := []string{env.RunDir}
	if purge {
		dirs = append(dirs, env.WorkDir)
	}
	for _, d := range dirs {
		if err := os.RemoveAll(d); err != nil {
			s.Log.Error("remove files of a source", "error", err)
		}
	}
}

// Test opens an adapter for an unsaved configuration and probes it.
func (s *Service) Test(ctx context.Context, kind string, config, sec map[string]string) error {
	env := s.env("probe-" + strconv.FormatInt(time.Now().UnixNano(), 36))
	defer os.RemoveAll(env.WorkDir)
	defer os.RemoveAll(env.RunDir)
	for _, d := range []string{env.WorkDir, env.RunDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	a, err := source.Open(kind, env, config, sec)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return a.Probe(ctx)
}

// Discover looks for backups in the folders this server may read.
func (s *Service) Discover(ctx context.Context) (found []source.Found, partial bool) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return source.Discover(ctx, s.cfg.AllowedRoots)
}

// Browse lists the folders in dir for the folder chooser.
func (s *Service) Browse(dir string) (source.Folders, error) {
	return source.Browse(s.cfg.AllowedRoots, dir)
}

// Roots lists the folders this server may read.
func (s *Service) Roots() []string { return s.cfg.AllowedRoots }

func (s *Service) syncLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		due, err := s.Store.DueSources(ctx)
		if err != nil && ctx.Err() == nil {
			s.Log.Error("list due sources", "error", err)
		}
		for _, src := range due {
			if ctx.Err() != nil {
				return
			}
			// The syncs before this one may have taken a while.
			src, err := s.Store.Source(ctx, src.ID)
			if errors.Is(err, store.ErrNotFound) || err == nil && !src.Enabled {
				continue
			}
			if err != nil {
				s.Log.Error("read source", "error", err)
				continue
			}
			if _, err := s.Sync(ctx, src); err != nil && ctx.Err() == nil {
				s.Log.Warn("source sync failed", "source", src.Name, "error", err)
			}
		}
		if err == nil {
			s.lastPass.Store(time.Now().Unix())
		}
		_ = s.Store.DeleteExpiredSessions(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ErrBusy is returned when a sync of the same source is already running.
var ErrBusy = errors.New("a sync of this source is already running")

// Sync reads the snapshot list of a source and reconciles the inventory.
func (s *Service) Sync(ctx context.Context, src store.Source) (store.SyncResult, error) {
	s.mu.Lock()
	if s.syncing[src.ID] {
		s.mu.Unlock()
		return store.SyncResult{}, ErrBusy
	}
	s.syncing[src.ID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.syncing, src.ID)
		s.mu.Unlock()
	}()

	defer s.begin(WorkSync)()
	res, err := s.sync(ctx, src)
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	if serr := s.Store.SetSourceSync(ctx, src.ID, errText); serr != nil {
		s.Log.Error("record sync result", "error", serr)
	}
	// Alert when a source goes from reachable to unreachable, not on every
	// failed attempt.
	if err != nil && src.LastError == "" {
		s.notify(ctx, notify.Event{
			Type: "source_error", Severity: "high",
			Title:   "Backup source unreachable: " + src.Name,
			Message: "Snaphound could not read " + src.Name + ": " + errText + ". Its new backups are not checked until this is fixed.",
			URL:     s.Link("/sources"),
		})
	}
	if res.Unscanned > 0 {
		s.kickAlerts()
	}
	if res.New > 0 {
		s.kick()
	}
	return res, err
}

func (s *Service) sync(ctx context.Context, src store.Source) (store.SyncResult, error) {
	a, err := s.Open(ctx, src.ID)
	if err != nil {
		return store.SyncResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	snaps, err := a.Snapshots(ctx)
	if err != nil {
		return store.SyncResult{}, err
	}
	if len(snaps) == 0 {
		// A repository does not lose everything at once. A mount that is
		// missing looks just like that.
		had, err := s.Store.HasSnapshots(ctx, src.ID)
		if err != nil {
			return store.SyncResult{}, err
		}
		if had {
			return store.SyncResult{}, errors.New("the source lists no snapshots any more; check that it is mounted and complete")
		}
	}
	access, err := source.CanDelete(ctx, a, src.Config)
	if err != nil {
		s.Log.Warn("check whether the credentials can delete backups", "source", src.Name, "error", err)
	}
	if err := s.Store.SetSourceAccess(ctx, src.ID, access); err != nil {
		return store.SyncResult{}, err
	}
	used, total, err := source.Usage(ctx, a, src.Config)
	if err != nil {
		s.Log.Warn("read how full the storage is", "source", src.Name, "error", err)
	} else if err := s.Store.SetSourceUsage(ctx, src.ID, used, total); err != nil {
		return store.SyncResult{}, err
	}
	tasks, err := source.FailedTasks(ctx, a, time.Now().Add(-taskDays*24*time.Hour))
	if err != nil {
		s.Log.Warn("read the failed tasks of the backup server", "source", src.Name, "error", err)
	} else {
		list := make([]store.SourceTask, 0, len(tasks))
		for _, t := range tasks {
			list = append(list, store.SourceTask{ID: t.ID, Kind: t.Kind, Target: t.Target, Status: t.Status, At: t.At})
		}
		if err := s.Store.SetSourceTasks(ctx, src.ID, list); err != nil {
			return store.SyncResult{}, err
		}
	}
	s.mu.Lock()
	current := s.sources[src.ID] == a
	s.mu.Unlock()
	if !current {
		return store.SyncResult{}, errors.New("the source was changed during the sync; it is read again next time")
	}
	found := make([]store.DiscoveredSnapshot, 0, len(snaps))
	for _, sn := range snaps {
		found = append(found, store.DiscoveredSnapshot{
			WorkloadKey: sn.Workload, WorkloadName: sn.WorkloadName, WorkloadKind: sn.Kind,
			NativeID: sn.ID, Label: sn.Label, TakenAt: sn.Time, Size: sn.Size, Verify: sn.Verify, Owner: sn.Owner, Crypt: sn.Crypt,
		})
	}
	return s.Store.SyncSnapshots(ctx, src.ID, src.Backfill, found)
}

func (s *Service) scanLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		for ctx.Err() == nil && s.enginesReady(ctx) && s.scanNext(ctx) {
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// scanNext scans the next backup. It returns false if there is none or as many
// scans run as may.
func (s *Service) scanNext(ctx context.Context) bool {
	if !s.seat(ctx) {
		return false
	}
	defer s.seated.Add(-1)
	sn, ok, err := s.Store.ClaimNextScan(ctx, s.auto(ctx))
	if err != nil && ctx.Err() == nil {
		s.Log.Error("claim scan", "error", err)
	}
	if err != nil || !ok {
		return false
	}
	// There may be more work for the other workers.
	s.kick()
	s.runScan(ctx, sn)
	return true
}

func (s *Service) runScan(ctx context.Context, sn store.Snapshot) {
	defer s.begin(WorkScan)()
	// The bookkeeping after a scan must complete even during shutdown.
	bg := context.WithoutCancel(ctx)
	sctx, cancel := context.WithTimeout(ctx, s.cfg.ScanTimeout)
	defer cancel()
	wl, err := s.Store.Workload(bg, sn.WorkloadID)
	if err == nil {
		s.mu.Lock()
		s.scans[sn.ID] = running{source: wl.SourceID, started: time.Now().UTC(), cancel: cancel}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.scans, sn.ID)
			s.mu.Unlock()
		}()
		var a source.Source
		if a, err = s.Open(bg, wl.SourceID); err == nil {
			err = s.Scanner.Scan(sctx, a, wl, sn)
		}
	}
	switch {
	case err == nil:
		s.Log.Info("snapshot scanned", "workload", wl.Name, "snapshot", sn.Name)
		s.kickAlerts()
	case s.stoppedBy(sn.ID) != "" && ctx.Err() == nil:
		text := "Stopped by " + s.stoppedBy(sn.ID)
		s.Log.Info("scan stopped", "workload", wl.Name, "snapshot", sn.Name)
		s.settle(ctx, func() error { return s.Store.StopScan(bg, sn.ID, text) })
	case errors.Is(sctx.Err(), context.Canceled), errors.Is(err, engine.ErrNotReady):
		// Shutdown, a changed source or a missing engine: put the snapshot
		// back without counting the attempt against it.
		s.settle(ctx, func() error { return s.Store.ReleaseScan(bg, sn.ID) })
	default:
		var unsupported *source.UnsupportedError
		if errors.As(err, &unsupported) {
			s.settle(ctx, func() error { return s.Store.SkipScan(bg, sn.ID, unsupported.Reason) })
			s.kickAlerts()
			return
		}
		s.Log.Warn("scan failed", "workload", wl.Name, "snapshot", sn.Name, "error", err)
		text := err.Error()
		s.settle(ctx, func() error {
			_, err := s.Store.FailScan(bg, sn.ID, text, maxScanAttempts, scanRetryWait)
			return err
		})
		s.kickAlerts()
	}
}

// settle records how a scan ended. A snapshot that stays marked as being
// scanned would block its workload, so this is repeated until it succeeds,
// for example after space on a full disk was freed.
func (s *Service) settle(ctx context.Context, record func() error) {
	for wait := time.Second; ; wait = min(2*wait, time.Minute) {
		err := record()
		if err == nil {
			return
		}
		s.Log.Error("record scan result", "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// announce queues the alerts for snapshots that were scanned, or given up on,
// since the last call.
func (s *Service) announce(ctx context.Context) error {
	pending, err := s.Store.PendingAlerts(ctx)
	if err != nil {
		return err
	}
	for i := 0; i < len(pending); i++ {
		p := pending[i]
		sn, err := s.Store.Snapshot(ctx, p.SnapshotID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		wl, err := s.Store.Workload(ctx, sn.WorkloadID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		settled := []int64{sn.ID}
		var ev *notify.Event
		switch p.Kind {
		case "unscanned":
			ev = &notify.Event{
				Type: "snapshot_unscanned", Severity: "high", Workload: wl.Name, Snapshot: sn.Name,
				Title:   "A backup of " + wl.Name + " could not be scanned",
				Message: "There is no result for the backup taken " + s.stamp(sn.TakenAt) + ".",
				Reasons: []string{sn.Error}, URL: s.Link("/snapshots/" + strconv.FormatInt(sn.ID, 10)),
			}
		case "date":
			// One message per source, however many snapshots it is about.
			list := []string{wl.Name + ", " + sn.Name + ": " + sn.Error}
			for i+1 < len(pending) && pending[i+1].Kind == "date" && pending[i+1].SourceName == p.SourceName {
				i++
				settled = append(settled, pending[i].SnapshotID)
			}
			if n := len(settled) - 1; n > 0 {
				list = append(list, fmt.Sprintf("and %d more", n))
			}
			ev = &notify.Event{
				Type: "snapshot_unscanned", Severity: "high",
				Title:   "New snapshots are not scanned: " + p.SourceName,
				Message: "The date of these snapshots does not fit the history of the machine. Check the clock of the machine that made them.",
				Reasons: list, URL: s.Link("/workloads"),
			}
		default:
			if ev, err = s.verdictEvent(ctx, wl, sn); err != nil {
				return err
			}
		}
		if err := s.queue(ctx, ev, settled...); err != nil {
			return err
		}
	}
	return nil
}

// verdictEvent returns the alert for a scanned snapshot, or nil if it brought
// no new threats. Files that were already known to be bad in the snapshot
// before do not alert again, and they do not keep anything new from being
// reported.
func (s *Service) verdictEvent(ctx context.Context, wl store.Workload, sn store.Snapshot) (*notify.Event, error) {
	threats, err := s.Store.NewThreats(ctx, sn.ID)
	if err != nil {
		return nil, err
	}
	if len(threats) == 0 {
		return s.incompleteEvent(ctx, wl, sn)
	}
	// The page of the machine says what to do now and restores the last clean backup.
	ev := &notify.Event{
		Type: "verdict", Workload: wl.Name, Snapshot: sn.Name, Verdict: sn.Verdict,
		URL: s.Link("/workloads/" + strconv.FormatInt(wl.ID, 10)),
	}
	var st scan.Stats
	known := json.Unmarshal(sn.Stats, &st) == nil
	if threats[store.KindMalware]+threats[store.KindIOC] > 0 {
		ev.Severity = "critical"
		ev.Title = "Malware found in a backup of " + wl.Name
		ev.Message = "The backup taken " + s.stamp(sn.TakenAt) + " contains files that match a signature or a list of known malware."
	} else if known && st.Lost && !st.Alarm {
		ev.Severity = st.LossSeverity()
		ev.Title = "Many files are missing from a backup of " + wl.Name
		ev.Message = "The backup taken " + s.stamp(sn.TakenAt) +
			" holds far fewer files than the one before. They were deleted, or a drive was not mounted during the backup."
	} else {
		ev.Severity = "high"
		ev.Title = "Suspicious changes in a backup of " + wl.Name
		ev.Message = "The backup taken " + s.stamp(sn.TakenAt) + " looks as if files were encrypted or destroyed before it."
	}
	if known {
		ev.Reasons = st.Reasons
	}
	summary, err := s.Store.WorkloadSummary(ctx, wl.ID)
	if err != nil {
		return ev, nil //nolint:nilerr // the alert is worth more than its last sentence
	}
	if summary.LastCleanAt == nil {
		ev.Message += " No clean backup of this machine is known."
		return ev, nil
	}
	ev.Message += " Do not let your backup program delete old backups until you know more: the last clean one was taken " +
		s.stamp(*summary.LastCleanAt) + "."
	ev.Reasons = append(ev.Reasons, "Last clean backup: "+s.stamp(*summary.LastCleanAt))
	if summary.LastCleanUntil != nil {
		ev.Reasons = append(ev.Reasons, "It will probably be deleted around "+s.stamp(*summary.LastCleanUntil))
	}
	return ev, nil
}

// incompleteEvent returns the alert for a snapshot with files that nobody
// could read. It is sent when the trouble starts, not every night.
func (s *Service) incompleteEvent(ctx context.Context, wl store.Workload, sn store.Snapshot) (*notify.Event, error) {
	if sn.Verdict != store.VerdictUnknown || sn.Seq == nil {
		return nil, nil
	}
	if known, err := s.Store.IncompleteBefore(ctx, wl.ID, *sn.Seq, incompleteQuiet); err != nil || known {
		return nil, err
	}
	paths, n, err := s.Store.UnreadFiles(ctx, sn, 10)
	if err != nil {
		return nil, err
	}
	if n > len(paths) {
		paths = append(paths, fmt.Sprintf("and %d more", n-len(paths)))
	}
	return &notify.Event{
		Type: "snapshot_incomplete", Severity: "high", Workload: wl.Name, Snapshot: sn.Name, Verdict: sn.Verdict,
		Title: "A backup of " + wl.Name + " is incomplete",
		Message: fmt.Sprintf("In the snapshot taken %s, %s could not be read. They may be missing from a restore, and nobody knows what they hold.",
			s.stamp(sn.TakenAt), plural(n, "file")),
		Reasons: paths, URL: s.Link("/snapshots/" + strconv.FormatInt(sn.ID, 10)),
	}, nil
}

// incompleteQuiet is how many complete snapshots it takes until an
// incomplete one is news again.
const incompleteQuiet = 7

func (s *Service) Link(path string) string {
	base := s.linkBase()
	if base == "" {
		return ""
	}
	return base + path
}

// ChannelConfig unseals a channel's configuration.
func (s *Service) ChannelConfig(c store.Channel) (map[string]string, error) {
	cfg := map[string]string{}
	if len(c.Config) == 0 {
		return cfg, nil
	}
	plain, err := s.Box.Open(c.Config, "channel:"+strconv.FormatInt(c.ID, 10))
	if err != nil {
		return nil, lostKey(err)
	}
	return cfg, json.Unmarshal(plain, &cfg)
}

// SealChannelConfig seals a channel configuration for the given channel ID.
func (s *Service) SealChannelConfig(id int64, cfg map[string]string) ([]byte, error) {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return s.Box.Seal(plain, "channel:"+strconv.FormatInt(id, 10))
}

// SendTo delivers an event to one channel and records the outcome.
func (s *Service) SendTo(ctx context.Context, c store.Channel, ev notify.Event) error {
	cfg, err := s.ChannelConfig(c)
	if err == nil {
		err = notify.Send(ctx, c.Kind, cfg, ev)
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	if serr := s.Store.SetChannelResult(context.WithoutCancel(ctx), c.ID, text); serr != nil {
		s.Log.Error("record delivery", "channel", c.Name, "error", serr)
	}
	return err
}

// notify queues an event that is not about a snapshot.
func (s *Service) notify(ctx context.Context, ev notify.Event) {
	if err := s.queue(ctx, &ev); err != nil {
		s.Log.Error("queue notification", "title", ev.Title, "error", err)
	}
	s.kickAlerts()
}

// queue stores an event for every channel that wants it and settles the
// snapshots it is about. A nil event only settles them.
func (s *Service) queue(ctx context.Context, ev *notify.Event, settled ...int64) error {
	if ev == nil {
		return s.Store.QueueNotification(ctx, nil, "", settled...)
	}
	ev.Time = time.Now().UTC()
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	ids, err := s.receivers(ctx, ev.Severity)
	if err != nil {
		return err
	}
	return s.Store.QueueNotification(ctx, ids, string(body), settled...)
}

// receivers returns the channels that want events of a severity.
func (s *Service) receivers(ctx context.Context, severity string) ([]int64, error) {
	channels, err := s.Store.Channels(ctx)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, c := range channels {
		if c.Enabled && notify.Rank(severity) >= notify.Rank(c.MinSeverity) {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

func (s *Service) kickAlerts() {
	select {
	case s.alerts <- struct{}{}:
	default:
	}
}

func (s *Service) alertLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if err := s.announce(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("queue alerts", "error", err)
		}
		if err := s.announceOverdue(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for missing backups", "error", err)
		}
		if err := s.announceExpiry(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for clean backups that expire", "error", err)
		}
		if err := s.announceFailedChecks(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for backups the server found damaged", "error", err)
		}
		if err := s.announceStorage(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for storage that runs full", "error", err)
		}
		if err := s.announceServer(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look at what the backup server tells", "error", err)
		}
		if err := s.announceExpected(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for machines without a backup", "error", err)
		}
		if err := s.announceSizes(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for backups of an unusual size", "error", err)
		}
		if err := s.announceDumps(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("look for dumps that are not whole", "error", err)
		}
		if err := s.queueReports(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.Log.Error("write report", "error", err)
		}
		if err := s.deliver(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("deliver notifications", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.alerts:
		}
	}
}

// deliver sends the alerts that are due. The channels do not wait for each
// other.
func (s *Service) deliver(ctx context.Context) error {
	channels, err := s.Store.Channels(ctx)
	if err != nil {
		return err
	}
	errs := make([]error, len(channels))
	var wg sync.WaitGroup
	for i, c := range channels {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.deliverTo(ctx, c)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// deliverTo sends one channel's alerts up to the first that it does not
// accept. That one is tried again after a minute, later every six hours.
func (s *Service) deliverTo(ctx context.Context, c store.Channel) error {
	due, err := s.Store.DueNotifications(ctx, c.ID)
	if err != nil {
		return err
	}
	bg := context.WithoutCancel(ctx)
	for _, n := range due {
		var ev notify.Event
		if err := json.Unmarshal([]byte(n.Event), &ev); err != nil {
			s.Log.Error("notification is damaged and was dropped", "channel", c.Name, "error", err)
			if err := s.Store.DropNotification(bg, n.ID); err != nil {
				return err
			}
			continue
		}
		var failure error
		if c.Enabled {
			failure = s.SendTo(ctx, c, ev)
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		switch {
		case failure == nil:
			if err := s.Store.DropNotification(bg, n.ID); err != nil {
				return err
			}
			continue
		case n.Attempts+1 >= maxDeliveries:
			s.Log.Error("notification given up", "channel", c.Name, "title", ev.Title, "error", failure)
			return s.Store.DropNotification(bg, n.ID)
		default:
			s.Log.Warn("notification failed, will be tried again", "channel", c.Name, "error", failure)
			return s.Store.DeferNotification(bg, n.ID, min(time.Minute<<(2*n.Attempts), 6*time.Hour))
		}
	}
	return nil
}

// Kick wakes idle workers after new work was queued.
func (s *Service) Kick() { s.kick() }
