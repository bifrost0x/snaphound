// Package engine runs content through the signature engines: YARA rules via
// the yara command line tool and ClamAV via a clamd socket. Both are
// optional; Snaphound's own analysis works without them.
package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

// Match is one signature hit.
type Match struct {
	Engine string `json:"engine"`
	Rule   string `json:"rule"`
	// Weak marks a match of YARA that rests only on the strings its rule
	// shares with ordinary software.
	Weak bool `json:"weak,omitempty"`
}

// Set is an immutable combination of engines and rules. A new Set is built
// whenever rules change; its ID keys the per-content verdict cache.
type Set struct {
	ID        string
	yaraRules []string // rule files, each with its namespace; empty when unused
	compiled  string   // the same rules in binary form; empty when there are none
	clamAddr  string
	dir       string
	weak      map[string]bool

	// Shared by all scans. A nil channel sets no limit.
	yaraSlots, clamSlots chan struct{}
}

// Weak tells whether a rule of a feed only claims that something is unusual, or
// recognises a program that administrators use as well, such as socat. A match
// is worth a look but does not make a backup infected.
func (s *Set) Weak(rule string) bool { return s != nil && s.weak[rule] }

// weakScore is the score below which a YARA Forge rule for something suspicious
// counts as weak. Forge gives 75 to rules without a score of their own. The
// score alone does not decide: some rules for known malware have less.
const weakScore = 75

var (
	ruleName  = regexp.MustCompile(`^(?:(?:private|global)\s+)*rule\s+(\w+)`)
	ruleScore = regexp.MustCompile(`^\s*score\s*=\s*(\d+)\s*$`)
	suspRule  = regexp.MustCompile(`(?i)(?:^|_)(?:susp|sus|suspicious)(?:_|$)`)
	toolRule  = regexp.MustCompile(`(?i)(?:^|_)(?:hktl|hacktool|tool)(?:_|$)`)
	// commonTool names programs with an everyday use. Tools made for attacks,
	// such as Mimikatz, are not among them, and neither is remote support
	// software: attackers install it themselves.
	commonTool = regexp.MustCompile(`(?i)(?:^|_)(?:socat|nping|nmap|nbtscan|microsocks|chisel|gost|frp|fastreverseproxy|ngrok|processhacker|advancedrun|nssm|dontsleep|hfs|cheat_engine|paexec|nsudo)(?:_|$)`)
)

// looseStrings names, for rules of a feed that match ordinary software, the
// strings that alone say nothing. A match of nothing else counts like one of
// a weak rule. Every entry rests on files anybody can get:
//
// DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz matches secur32.dll, msv1_0.dll and
// kerberos.dll of Wine through $f9, the names of the logon types, and $dll_1,
// two instructions. Every file of a release of Mimikatz that the rule matches
// has at least one string beyond these two.
var looseStrings = map[string][]string{
	"DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz": {"$dll_1", "$f9"},
}

// looseVersion is part of the ID of a set, so that a change of looseStrings
// has stored findings read again.
const looseVersion = "loose:1"

// onlyLoose tells whether what "yara -s" printed for one rule and one file
// names matched strings and none beyond the loose ones.
func onlyLoose(out []byte, loose []string) bool {
	seen := false
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, "0x") {
			continue
		}
		part := strings.SplitN(line, ":", 3)
		if len(part) < 3 || !slices.Contains(loose, part[1]) {
			return false
		}
		seen = true
	}
	return seen
}

// RuleNames lists the rules that a text of YARA rules defines.
func RuleNames(body string) []string {
	var out []string
	for line := range strings.Lines(body) {
		if m := ruleName.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// weakRules lists the weak rules of a feed.
func weakRules(feed string) map[string]bool {
	weak := map[string]bool{}
	name := ""
	for line := range strings.Lines(feed) {
		if m := ruleName.FindStringSubmatch(line); m != nil {
			name = m[1]
			if toolRule.MatchString(name) && commonTool.MatchString(name) {
				weak[name] = true
			}
		} else if m := ruleScore.FindStringSubmatch(line); m != nil && name != "" {
			if n, err := strconv.Atoi(m[1]); err == nil && n < weakScore && suspRule.MatchString(name) {
				weak[name] = true
			}
			name = "" // only the first score belongs to the metadata
		}
	}
	return weak
}

// Status describes engine availability for the UI.
type Status struct {
	YaraAvailable bool   `json:"yara_available"`
	YaraVersion   string `json:"yara_version"`
	YaraRules     int    `json:"yara_rules"`
	ClamAddr      string `json:"clamav_address"`
	ClamAvailable bool   `json:"clamav_available"`
	ClamVersion   string `json:"clamav_version"`
	// Problem says why a configured engine cannot be used. Scans wait until
	// it is resolved: without the engine they would call snapshots clean
	// that nobody checked.
	Problem string `json:"problem"`
}

// Manager builds Sets and answers status queries.
type Manager struct {
	runDir string

	// building lets one Build run at a time. It takes seconds to minutes, in
	// which mu has to stay free: the pages and the scans ask for the state.
	building sync.Mutex
	mu       sync.Mutex
	clamAddr string
	cur      *Set
	st       Status

	yaraSlots, clamSlots chan struct{}
}

// maxYaraRuns bounds the yara programs at work, each of which holds its own
// copy of the rules in memory.
const maxYaraRuns = 8

// yaraMemory is what one of them needs with the largest feed.
const yaraMemory = 48 << 20

// yaraRuns is how many yara programs with two threads each run at a time. heap
// is the limit of the garbage collector, seven tenths of the memory there is.
// The programs get half of the rest.
func yaraRuns(cores int, heap int64) int {
	return max(1, int(min(int64(cores/2), maxYaraRuns, heap/7*3/2/yaraMemory)))
}

// NewManager creates a Manager. clamAddr is "host:port", a unix socket path,
// or empty to disable ClamAV.
func NewManager(runDir, clamAddr string) *Manager {
	return &Manager{runDir: runDir, clamAddr: clamAddr, st: Status{Problem: "The signature engines have not been loaded yet."},
		yaraSlots: make(chan struct{}, yaraRuns(runtime.GOMAXPROCS(0), debug.SetMemoryLimit(-1)))}
}

// SetClam changes where clamd is reached; empty turns ClamAV off. It takes
// effect with the next Build.
func (m *Manager) SetClam(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clamAddr = addr
}

// The tokens of a rule in which the word include has no meaning, and the word
// itself. Alternatives are tried from left to right at each position.
var ruleTokens = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|//[^\n]*|(?s:/\*.*?\*/)|/(?:[^/\\\n]|\\.)+/|[$#@!]?\w+`)

func hasInclude(body string) bool {
	for _, tok := range ruleTokens.FindAllString(body, -1) {
		// YARA reads 1include as a number and the word.
		if tok == "include" || tok[0] >= '0' && tok[0] <= '9' && strings.HasSuffix(tok, "include") {
			return true
		}
	}
	return false
}

// CheckRule rejects rule text that Snaphound does not accept regardless of
// whether it compiles.
func CheckRule(body string) error {
	if len(body) > 4<<20 {
		return errors.New("rule text is larger than 4 MiB")
	}
	if hasInclude(body) {
		return errInclude
	}
	return nil
}

var errInclude = errors.New("include directives are not allowed in rules")

// Build compiles the given YARA rule bodies into a new Set and makes it
// current. With no rules and no ClamAV the Set is empty and scanning is a
// no-op. Rules from a feed have a namespace of their own, so that their
// names cannot clash with the others.
func (m *Manager) Build(ctx context.Context, yaraRules []string, feeds ...string) (set *Set, err error) {
	m.building.Lock()
	defer m.building.Unlock()
	m.mu.Lock()
	clamAddr, cur := m.clamAddr, m.cur
	m.mu.Unlock()
	defer func() {
		if err != nil {
			m.Fail("The enabled YARA rules could not be loaded.")
		}
	}()

	st := Status{ClamAddr: clamAddr, YaraRules: len(yaraRules) + len(feeds)}
	h := sha256.New()

	if execx.Available("yara") {
		st.YaraAvailable = true
		if out, err := (execx.Cmd{Name: "yara", Args: []string{"--version"}}).Output(ctx, 4096); err == nil {
			st.YaraVersion = strings.TrimSpace(string(out))
		}
	}
	set = &Set{dir: m.runDir, weak: map[string]bool{}, yaraSlots: m.yaraSlots}
	if st.YaraRules > 0 && !st.YaraAvailable {
		st.Problem = "YARA rules are enabled, but YARA is not installed."
	}
	if st.YaraRules > 0 && st.YaraAvailable {
		dir := filepath.Join(m.runDir, "rules")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("prepare rules directory: %w", err)
		}
		h.Write([]byte("yara:" + st.YaraVersion + ":" + looseVersion + ":"))
		add := func(body []byte, namespace string) error {
			sum := sha256.Sum256(body)
			h.Write(sum[:])
			file := filepath.Join(dir, hex.EncodeToString(sum[:8])+".yar")
			arg := namespace + file
			set.yaraRules = append(set.yaraRules, arg)
			// A running scan may be reading the current file; leave it
			// alone when the rules are the same.
			if cur != nil && slices.Contains(cur.yaraRules, arg) {
				return nil
			}
			err := os.WriteFile(file, body, 0o600)
			if err == nil {
				err = compileCheck(ctx, file, dir)
			}
			if err != nil {
				os.Remove(file)
			}
			return err
		}
		if len(yaraRules) > 0 {
			var body bytes.Buffer
			for _, r := range yaraRules {
				if err := CheckRule(r); err != nil {
					return nil, err
				}
				body.WriteString(r)
				body.WriteString("\n")
			}
			if err := add(body.Bytes(), ""); err != nil {
				return nil, err
			}
		}
		for i, f := range feeds {
			if hasInclude(f) {
				return nil, errInclude
			}
			maps.Copy(set.weak, weakRules(f))
			if err := add([]byte(f), fmt.Sprintf("feed%d:", i)); err != nil {
				return nil, err
			}
		}
	}
	if len(set.yaraRules) > 0 {
		if set.compiled, err = compile(ctx, cur, set.yaraRules, filepath.Join(m.runDir, "rules")); err != nil {
			return nil, err
		}
		m.dropOldRules(set, cur)
	}
	// Matches carry no namespace. A rule of the user always counts in full.
	for _, r := range yaraRules {
		for line := range strings.Lines(r) {
			if m := ruleName.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				delete(set.weak, m[1])
			}
		}
	}
	if clamAddr != "" {
		v, err := clamVersion(ctx, clamAddr)
		if err == nil {
			st.ClamAvailable, st.ClamVersion = true, v
			set.clamAddr = clamAddr
			if n := clamStreams(ctx, clamAddr); n != cap(m.clamSlots) {
				m.clamSlots = make(chan struct{}, n)
			}
			set.clamSlots = m.clamSlots
			h.Write([]byte("clam:" + v))
		} else {
			st.Problem = clamProblem(clamAddr, err)
		}
	}
	if len(set.yaraRules) > 0 || set.clamAddr != "" {
		set.ID = hex.EncodeToString(h.Sum(nil)[:16])
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cur, m.st = set, st
	return set, nil
}

// Validate reports whether the rule bodies compile together.
func (m *Manager) Validate(ctx context.Context, yaraRules []string) error {
	if !execx.Available("yara") {
		for _, r := range yaraRules {
			if err := CheckRule(r); err != nil {
				return err
			}
		}
		return nil
	}
	dir, err := os.MkdirTemp(m.runDir, "validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var body bytes.Buffer
	for _, r := range yaraRules {
		if err := CheckRule(r); err != nil {
			return err
		}
		body.WriteString(r)
		body.WriteString("\n")
	}
	file := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(file, body.Bytes(), 0o600); err != nil {
		return err
	}
	return compileCheck(ctx, file, dir)
}

// ValidateFeed reports whether downloaded rules can be used.
func (m *Manager) ValidateFeed(ctx context.Context, body string) error {
	if hasInclude(body) {
		return errInclude
	}
	if !execx.Available("yara") {
		return errors.New("YARA is not installed")
	}
	dir, err := os.MkdirTemp(m.runDir, "validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		return err
	}
	return compileCheck(ctx, file, dir)
}

func compileCheck(ctx context.Context, rules, dir string) error {
	probe := filepath.Join(dir, ".probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		return err
	}
	defer os.Remove(probe)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	_, err := (execx.Cmd{Name: "yara", Args: []string{"-w", rules, probe}}).Output(ctx, 1<<20)
	var xe *execx.Error
	if errors.As(err, &xe) {
		msg := strings.ReplaceAll(strings.TrimSpace(xe.Stderr), rules, "rules")
		return fmt.Errorf("rules do not compile: %s", msg)
	}
	return err
}

// compile translates the rule files once, so that not every run of yara has to:
// with thousands of rules that takes longer than checking a batch of files. The
// result is only ever read by the same installation. Without yarac it returns
// "" and yara gets the sources.
func compile(ctx context.Context, cur *Set, rules []string, dir string) (string, error) {
	if !execx.Available("yarac") {
		return "", nil
	}
	sum := sha256.Sum256([]byte(strings.Join(rules, "\x00")))
	file := filepath.Join(dir, hex.EncodeToString(sum[:8])+".yac")
	// A running scan may be reading it. The names of the sources contain
	// their hash, so the content is the same.
	if cur != nil && cur.compiled == file {
		return file, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	tmp := file + ".tmp"
	defer os.Remove(tmp)
	if _, err := (execx.Cmd{Name: "yarac", Args: slices.Concat([]string{"-w"}, rules, []string{tmp})}).Output(ctx, 1<<20); err != nil {
		return "", fmt.Errorf("compile rules: %w", err)
	}
	if err := os.Rename(tmp, file); err != nil {
		return "", fmt.Errorf("compile rules: %w", err)
	}
	return file, nil
}

// oldRules is how long rule files stay that are no longer current. A scan may
// have started with them.
const oldRules = 7 * 24 * time.Hour

// dropOldRules removes the files of earlier rule sets.
func (m *Manager) dropOldRules(set, cur *Set) {
	dir := filepath.Join(m.runDir, "rules")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		used := func(s *Set) bool {
			return s != nil && (filepath.Base(s.compiled) == e.Name() ||
				slices.ContainsFunc(s.yaraRules, func(r string) bool { return strings.HasSuffix(r, e.Name()) }))
		}
		if info, err := e.Info(); err == nil && !used(set) && !used(cur) && time.Since(info.ModTime()) > oldRules {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// ErrNotReady means that a configured engine cannot be used right now.
var ErrNotReady = errors.New("signature engines are not ready")

// Ready returns the active Set, or ErrNotReady while a configured engine is
// missing from it.
func (m *Manager) Ready() (*Set, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Problem != "" {
		return nil, fmt.Errorf("%w: %s", ErrNotReady, m.st.Problem)
	}
	return m.cur, nil
}

// Fail records that the rules could not even be determined.
func (m *Manager) Fail(problem string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.st.Problem = problem
}

// Status returns engine availability as of the last Build.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st
}

// ClamChanged reports whether ClamAV came up, went away or loaded other
// signatures since the last Build.
func (m *Manager) ClamChanged(ctx context.Context) bool {
	m.mu.Lock()
	addr := m.clamAddr
	m.mu.Unlock()
	if addr == "" {
		return false
	}
	v, err := clamVersion(ctx, addr)
	m.mu.Lock()
	defer m.mu.Unlock()
	return (err == nil) != m.st.ClamAvailable || v != m.st.ClamVersion
}

// Runs reports whether the Set scans with the engine of that name.
func (s *Set) Runs(engine string) bool {
	switch {
	case s == nil:
		return false
	case engine == "yara":
		return len(s.yaraRules) > 0
	case engine == "clamav":
		return s.clamAddr != ""
	}
	return false
}

// Only returns the Set without the engines that are not wanted. Its verdicts
// are kept apart, because half a check must not pass for a whole one.
func (s *Set) Only(yara, clam bool) *Set {
	if s == nil || (yara || !s.Runs("yara")) && (clam || !s.Runs("clamav")) {
		return s
	}
	part := *s
	if !yara {
		part.yaraRules, part.compiled = nil, ""
	}
	if !clam {
		part.clamAddr = ""
	}
	switch {
	case part.Runs("yara"):
		part.ID += "-yara"
	case part.Runs("clamav"):
		part.ID += "-clamav"
	default:
		part.ID = ""
	}
	return &part
}

// Active reports whether the Set has any engine to run.
func (s *Set) Active() bool { return s != nil && s.ID != "" }

// Result is the outcome of ScanDir, keyed by file name. A file in none of
// the maps was scanned by every engine and is clean.
type Result struct {
	Matches map[string][]Match
	// Failed files were not fully scanned by some engine.
	Failed map[string]bool
	// Refused files exceed the size ClamAV accepts.
	Refused map[string]bool
}

// Time limits of one yara run, for a whole directory and for a single file.
var (
	yaraDirLimit  = 10 * time.Minute
	yaraFileLimit = time.Minute
)

// ScanDir runs all engines over the regular files directly inside dir.
func (s *Set) ScanDir(ctx context.Context, dir string) (Result, error) {
	return s.ScanFreeing(ctx, dir, func(string) {})
}

// ScanFreeing is ScanDir for a caller that wants the space back early: free is
// called with the name of each file that ClamAV has seen, the last engine to
// need it, from several goroutines at once.
func (s *Set) ScanFreeing(ctx context.Context, dir string, free func(name string)) (Result, error) {
	out := Result{Matches: map[string][]Match{}, Failed: map[string]bool{}, Refused: map[string]bool{}}
	if !s.Active() {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	if len(s.yaraRules) > 0 {
		if err := s.yara(ctx, dir, names, out); err != nil {
			return out, err
		}
	}
	if s.clamAddr != "" {
		if err := s.clam(ctx, dir, names, out, free); err != nil {
			return out, err
		}
	}
	return out, nil
}

// clamd reserves one thread for each file that it is sent. One stays free for
// other questions, such as the one for its version, which decides whether it
// is there at all.
const (
	clamSpare   = 1
	clamDefault = 10 // threads of clamd without a setting
)

var clamThreads = regexp.MustCompile(`THREADS: live \d+ +idle \d+ max (\d+)`)

// clamStreams returns how many files clamd is sent at the same time, by all
// scans together: as many as it has threads, but on this machine hardly more
// than there are cores. Beyond that every single file takes longer, on two
// cores by a quarter.
func clamStreams(ctx context.Context, addr string) int {
	threads := clamDefault
	if stats, err := clamAsk(ctx, addr, "STATS", 3*time.Second); err == nil {
		if m := clamThreads.FindStringSubmatch(stats); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				threads = n
			}
		}
	}
	streams := min(max(1, threads-clamSpare), 64)
	if sameMachine(addr) {
		streams = min(streams, runtime.GOMAXPROCS(0)+1)
	}
	return streams
}

// sameMachine tells whether clamd shares the processor with Snaphound, as the
// container of the compose file does.
func sameMachine(addr string) bool {
	if strings.HasPrefix(addr, "/") {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return host == "clamav" || host == "localhost" || net.ParseIP(host).IsLoopback()
}

// take waits for a free slot and returns the function that gives it back.
func take(ctx context.Context, slots chan struct{}) (func(), error) {
	if slots == nil {
		return func() {}, ctx.Err()
	}
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// clam passes the files to clamd. The first failure of clamd itself ends the
// scan.
func (s *Set) clam(ctx context.Context, dir string, names []string, out Result, free func(string)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var (
		wg sync.WaitGroup
		mu sync.Mutex // guards out
	)
	for _, name := range names {
		give, err := take(ctx, s.clamSlots)
		if err != nil {
			break
		}
		wg.Go(func() {
			defer give()
			sig, err := clamScanFile(ctx, s.clamAddr, filepath.Join(dir, name))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, errClamSize):
				out.Refused[name] = true
			case errors.Is(err, errClamFile):
				out.Failed[name] = true
			case err != nil:
				cancel(fmt.Errorf("clamav scan: %w", err)) // the first one stays
				return
			case sig != "":
				out.Matches[name] = append(out.Matches[name], Match{Engine: "clamav", Rule: sig})
			}
			free(name)
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

// yara scans the whole directory in one run. When that run was not complete
// it goes through the files one by one to find out which ones are to blame.
func (s *Set) yara(ctx context.Context, dir string, names []string, out Result) error {
	matches, complete, err := s.yaraRun(ctx, dir, yaraDirLimit)
	if err != nil {
		return fmt.Errorf("yara scan: %w", err)
	}
	if !complete {
		matches = map[string][]Match{}
		for _, name := range names {
			m, complete, err := s.yaraRun(ctx, filepath.Join(dir, name), yaraFileLimit)
			if err != nil {
				return fmt.Errorf("yara scan: %w", err)
			}
			if !complete {
				out.Failed[name] = true
			}
			for n, hits := range m {
				matches[n] = append(matches[n], hits...)
			}
		}
	}
	for name, hits := range matches {
		for i, h := range hits {
			if loose, ok := looseStrings[h.Rule]; ok && !out.Failed[name] {
				hits[i].Weak = s.matchIsLoose(ctx, h.Rule, loose, filepath.Join(dir, name))
			}
		}
		out.Matches[name] = append(out.Matches[name], hits...)
	}
	return ctx.Err()
}

// matchIsLoose asks yara which strings of the rule the file holds. A run that
// fails or prints too much leaves the match as it is.
func (s *Set) matchIsLoose(ctx context.Context, rule string, loose []string, file string) bool {
	ctx, cancel := context.WithTimeout(ctx, yaraFileLimit)
	defer cancel()
	rules := s.yaraRules
	if s.compiled != "" {
		rules = []string{"-C", s.compiled}
	}
	out, stderr, err := (execx.Cmd{Name: "yara",
		Args: slices.Concat([]string{"-w", "-N", "-s", "-i", rule}, rules, []string{file})}).
		OutputAndStderr(ctx, 8<<20)
	return err == nil && stderr == "" && onlyLoose(out, loose)
}

// yaraRun runs yara over a file or directory. In a directory run yara exits
// with 0 even if files failed, and once its time is up it leaves out the
// remaining files without a word. Anything on stderr and any run that
// reached the limit is therefore incomplete.
func (s *Set) yaraRun(ctx context.Context, target string, limit time.Duration) (map[string][]Match, bool, error) {
	give, err := take(ctx, s.yaraSlots)
	if err != nil {
		return nil, false, err
	}
	defer give()
	runCtx, cancel := context.WithTimeout(ctx, limit+time.Minute)
	defer cancel()
	start := time.Now()
	rules := s.yaraRules
	if s.compiled != "" {
		rules = []string{"-C", s.compiled}
	}
	res, stderr, err := (execx.Cmd{Name: "yara",
		Args: slices.Concat([]string{"-w", "-N", "-p", "2", "-a", strconv.Itoa(int(limit.Seconds()))}, rules, []string{target})}).
		OutputAndStderr(runCtx, 64<<20)
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	var exit *execx.Error
	if errors.As(err, &exit) || errors.Is(err, context.DeadlineExceeded) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := map[string][]Match{}
	sc := bufio.NewScanner(bytes.NewReader(res))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		rule, file, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		name := filepath.Base(strings.TrimSpace(file))
		out[name] = append(out[name], Match{Engine: "yara", Rule: rule})
	}
	if err := sc.Err(); err != nil {
		return nil, false, err
	}
	// yara counts whole seconds.
	return out, stderr == "" && time.Since(start) < limit-time.Second, nil
}

func clamDial(ctx context.Context, addr string) (net.Conn, error) {
	network := "tcp"
	if strings.HasPrefix(addr, "/") {
		network = "unix"
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// ClamMissing tells whether the host of addr cannot be found. The compose file
// of a release before the switch starts no container for the virus scanner.
func ClamMissing(ctx context.Context, addr string) bool {
	_, err := clamVersion(ctx, addr)
	return clamUnknownHost(err)
}

// clamUnknownHost counts every failed lookup. For a name without a container
// Docker passes on what the resolver of the host says, which may be SERVFAIL.
func clamUnknownHost(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns)
}

// NoClamHost says what to do when there is no virus scanner at addr.
func NoClamHost(addr string) string {
	return "No virus scanner was found at " + addr + ". With Docker its container is stopped, or the compose file is older than this switch: " +
		"then replace it with the current compose.yaml and start the stack again."
}

func clamProblem(addr string, err error) string {
	if clamUnknownHost(err) {
		return NoClamHost(addr)
	}
	return "ClamAV at " + addr + " does not answer. After it is switched on it downloads and loads its signatures, which takes a few minutes. " +
		"If it takes longer, check that its container runs; the log says what it is doing."
}

func clamVersion(ctx context.Context, addr string) (string, error) {
	return clamAsk(ctx, addr, "VERSION", 15*time.Second)
}

// clamAsk sends clamd a question and returns the answer.
func clamAsk(ctx context.Context, addr, question string, limit time.Duration) (string, error) {
	// Runs during startup, where a host that does not resolve must not
	// hold up the web interface.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := clamDial(ctx, addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(limit))
	if _, err := c.Write([]byte("z" + question + "\x00")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString(0)
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\x00\n"), nil
}

var (
	errClamSize = errors.New("larger than the stream limit of clamd")
	errClamFile = errors.New("clamd could not scan the file")
)

// clamScanFile streams a file to clamd and returns the signature name, or ""
// when the file is clean.
func clamScanFile(ctx context.Context, addr, file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	c, err := clamDial(ctx, addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(10 * time.Minute))

	if _, err := c.Write([]byte("zINSTREAM\x00")); err != nil {
		return "", err
	}
	buf := make([]byte, 64<<10)
	var size [4]byte
	writeFailed := false
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(size[:], uint32(n))
			if _, err := c.Write(size[:]); err != nil {
				writeFailed = true
				break
			}
			if _, err := c.Write(buf[:n]); err != nil {
				writeFailed = true
				break
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	if !writeFailed {
		if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
			writeFailed = true
		}
	}
	// clamd closes the stream early when its size limit is hit, but still
	// sends a reply; read it either way.
	reply, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString(0)
	if err != nil && reply == "" {
		return "", fmt.Errorf("clamd closed the connection: %w", err)
	}
	reply = strings.TrimRight(reply, "\x00\n")
	switch {
	case strings.HasSuffix(reply, " FOUND"):
		sig := strings.TrimSuffix(reply, " FOUND")
		if i := strings.Index(sig, ": "); i >= 0 {
			sig = sig[i+2:]
		}
		return sig, nil
	case strings.Contains(reply, "size limit exceeded"):
		return "", errClamSize
	case !writeFailed && strings.HasSuffix(reply, ": OK"):
		return "", nil
	case strings.HasSuffix(reply, " ERROR"):
		return "", fmt.Errorf("%w: %s", errClamFile, reply)
	}
	return "", fmt.Errorf("unexpected clamd reply: %q", reply)
}

// Adhoc compiles a single YARA rule text into a Set that is independent of
// the current one. It is used by hunts. The returned function removes the
// compiled rule file.
func (m *Manager) Adhoc(ctx context.Context, rule string) (*Set, func(), error) {
	if !execx.Available("yara") {
		return nil, nil, errors.New("the yara program is not installed; content hunts are unavailable")
	}
	if err := CheckRule(rule); err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp(m.runDir, "hunt-rules-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	file := filepath.Join(dir, "hunt.yar")
	if err := os.WriteFile(file, []byte(rule), 0o600); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := compileCheck(ctx, file, dir); err != nil {
		cleanup()
		return nil, nil, err
	}
	sum := sha256.Sum256([]byte(rule))
	return &Set{ID: "hunt-" + hex.EncodeToString(sum[:8]), yaraRules: []string{file}, dir: m.runDir, yaraSlots: m.yaraSlots}, cleanup, nil
}
