package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

// yaraTool is the command line program of YARA-X.
const yaraTool = "yr"

// The rules get an extra one that matches everything, in a namespace of its
// own. That way every file that was checked is named in the output, and a file
// without an answer never passes for a clean one.
const (
	seenSpace = "snaphound_seen"
	seenRule  = "rule seen { condition: true }\n"
)

const (
	// yaraIdle is how long a loaded program waits for more files. Loading the
	// rules takes it half a second of processor time.
	yaraIdle = 20 * time.Second
	// yaraFiles is after how many files a new program takes over, so that
	// memory it does not give back cannot pile up.
	yaraFiles = 50_000
)

// yaraFileLimit is how long the programs may take without finishing a file.
var yaraFileLimit = time.Minute

func yaraVersion(ctx context.Context) string {
	out, err := (execx.Cmd{Name: yaraTool, Args: []string{"--version"}}).Output(ctx, 4096)
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return ""
	}
	return "YARA-X " + f[len(f)-1]
}

// ignoredRule is a line with which the compiler names a rule it cannot use.
var ignoredRule = regexp.MustCompile(`(?m)^  - (\w+): (?:error(?:\[\w+\])?: )?(.+)$`)

// RuleError says which rules the engine does not accept and why.
type RuleError struct{ Reason string }

func (e *RuleError) Error() string { return "rules do not compile: " + e.Reason }

// yaraCompile translates rule files, each with its namespace, into out. Loading
// the result takes a fraction of the time, and only the same installation ever
// reads it.
func yaraCompile(ctx context.Context, rules []string, out string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	seen := out + ".seen.yar"
	tmp := out + ".tmp"
	defer os.Remove(seen)
	defer os.Remove(tmp)
	if err := os.WriteFile(seen, []byte(seenRule), 0o600); err != nil {
		return err
	}
	// The relaxed syntax takes the regular expressions of rules written for
	// YARA 4.
	run := func(extra ...string) (string, error) {
		_, said, err := (execx.Cmd{Name: yaraTool, WorkDir: filepath.Dir(out),
			Args: slices.Concat([]string{"compile", "-w", "--relaxed-re-syntax", "-o", tmp}, extra, rules, []string{seenSpace + ":" + seen})}).
			OutputAndStderr(ctx, 1<<20)
		return said, err
	}
	_, err := run()
	var failed *execx.Error
	if errors.As(err, &failed) {
		// The second run is only for the names of the rules.
		if said, err := run("--ignore-invalid-rules"); err == nil {
			var list []string
			for _, m := range ignoredRule.FindAllStringSubmatch(said, 5) {
				list = append(list, m[1]+": "+m[2])
			}
			if len(list) > 0 {
				return &RuleError{strings.Join(list, "; ")}
			}
		}
		said := strings.TrimSpace(failed.Stderr)
		for _, r := range rules {
			_, file, _ := strings.Cut(r, ":")
			said = strings.ReplaceAll(said, file, "rules")
		}
		if r := []rune(said); len(r) > 600 {
			said = string(r[:600]) + " …"
		}
		return &RuleError{said}
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, out)
}

// yaraReport is what the program prints about one file.
type yaraReport struct {
	Path  string `json:"path"`
	Rules []struct {
		Name      string `json:"identifier"`
		Namespace string `json:"namespace"`
		Strings   []struct {
			Name string `json:"identifier"`
		} `json:"strings"`
	} `json:"rules"`
}

func (r *yaraReport) seen() bool {
	for _, m := range r.Rules {
		if m.Namespace == seenSpace {
			return true
		}
	}
	return false
}

func (r *yaraReport) matches() []Match {
	var out []Match
	for _, m := range r.Rules {
		if m.Namespace != seenSpace {
			out = append(out, Match{Engine: "yara", Rule: m.Name})
		}
	}
	return out
}

// yaraAnswer is about one file: its matches, or that it could not be checked.
type yaraAnswer struct {
	path    string
	matches []Match
	failed  bool
}

// yaraWorker is a program with loaded rules that is sent one file after the
// other.
type yaraWorker struct {
	compiled string
	session  *execx.Session
	answers  chan yaraAnswer // closed when the program has ended
	quit     chan struct{}
	stop     func()
	files    int
	idle     *time.Timer
}

// yaraMalloc makes the program give memory back between files. Without it, it
// grows to more than twice the size.
var yaraMalloc = map[string]string{"MALLOC_ARENA_MAX": "2", "MALLOC_TRIM_THRESHOLD_": "131072"}

// quotedPath finds the name of a file in a message.
var quotedPath = regexp.MustCompile("[\"`](/[^\"`]*)[\"`]")

func startYara(compiled string) (*yaraWorker, error) {
	threads := strconv.Itoa(min(yaraThreads, runtime.GOMAXPROCS(0)))
	s, err := (execx.Cmd{Name: yaraTool, WorkDir: filepath.Dir(compiled), Env: yaraMalloc,
		Args: []string{"scan", "-C", "-w", "-e", "--disable-console-logs", "-p", threads, "-o", "ndjson", "--scan-list", compiled, "-"}}).Start()
	if err != nil {
		return nil, err
	}
	w := &yaraWorker{compiled: compiled, session: s, answers: make(chan yaraAnswer), quit: make(chan struct{})}
	w.stop = sync.OnceFunc(func() {
		close(w.quit)
		s.Kill()
	})
	tell := func(a yaraAnswer) {
		select {
		case w.answers <- a:
		case <-w.quit:
		}
	}
	var readers sync.WaitGroup
	readers.Go(func() {
		eachLine(s.Stdout, func(line []byte) {
			var r yaraReport
			if json.Unmarshal(line, &r) == nil && r.seen() {
				tell(yaraAnswer{path: r.Path, matches: r.matches()})
			}
		})
	})
	readers.Go(func() {
		eachLine(s.Stderr, func(line []byte) {
			if m := quotedPath.FindSubmatch(line); m != nil {
				tell(yaraAnswer{path: string(m[1]), failed: true})
			}
		})
	})
	go func() {
		readers.Wait()
		s.Wait()
		close(w.answers)
	}()
	return w, nil
}

func eachLine(r io.Reader, fn func([]byte)) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			fn(line)
		}
		if err != nil {
			return
		}
	}
}

// check sends the files and hands every answer to got. It returns false when
// the program ended or stood still before all answers were there; it is of no
// use then.
func (w *yaraWorker) check(ctx context.Context, paths []string, got func(yaraAnswer)) (bool, error) {
	open := make(map[string]bool, len(paths))
	var list bytes.Buffer
	for _, p := range paths {
		open[p] = true
		list.WriteString(p)
		list.WriteByte('\n')
	}
	w.files += len(paths)
	go func() { _, _ = w.session.Stdin.Write(list.Bytes()) }()
	still := time.NewTimer(yaraFileLimit)
	defer still.Stop()
	for len(open) > 0 {
		select {
		case a, ok := <-w.answers:
			if !ok {
				return false, nil
			}
			if open[a.path] {
				delete(open, a.path)
				got(a)
				still.Reset(yaraFileLimit)
			}
		case <-still.C:
			return false, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return true, nil
}

// yaraPool keeps the programs, shared by all scans.
type yaraPool struct {
	slots chan struct{} // how many may be at work
	mu    sync.Mutex
	idle  []*yaraWorker
}

// get returns a program with these rules, a waiting one if there is any. The
// caller holds a slot, so together with the waiting ones there are never more
// programs than slots.
func (p *yaraPool) get(compiled string) (*yaraWorker, error) {
	p.mu.Lock()
	for i, w := range slices.Backward(p.idle) {
		if w.compiled == compiled {
			p.idle = slices.Delete(p.idle, i, i+1)
			p.mu.Unlock()
			w.idle.Stop()
			return w, nil
		}
	}
	if len(p.idle) > 0 { // with rules nobody uses any more
		p.idle[0].stop()
		p.idle = slices.Delete(p.idle, 0, 1)
	}
	p.mu.Unlock()
	return startYara(compiled)
}

func (p *yaraPool) put(w *yaraWorker) {
	if w.files >= yaraFiles {
		w.stop()
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	w.idle = time.AfterFunc(yaraIdle, func() { p.drop(w) })
	p.idle = append(p.idle, w)
}

func (p *yaraPool) drop(w *yaraWorker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := slices.Index(p.idle, w); i >= 0 {
		p.idle = slices.Delete(p.idle, i, i+1)
		w.stop()
	}
}

// check runs the files through one program. left are those without an answer.
func (p *yaraPool) check(ctx context.Context, compiled string, paths []string, got func(yaraAnswer)) (left []string, err error) {
	give, err := take(ctx, p.slots)
	if err != nil {
		return nil, err
	}
	defer give()
	w, err := p.get(compiled)
	if err != nil {
		return nil, err
	}
	done := make(map[string]bool, len(paths))
	ok, err := w.check(ctx, paths, func(a yaraAnswer) {
		done[a.path] = true
		got(a)
	})
	if ok {
		p.put(w)
		return nil, nil
	}
	w.stop()
	return slices.DeleteFunc(slices.Clone(paths), func(f string) bool { return done[f] }), err
}

// yara checks the files of a directory. Files without an answer are sent again
// one by one, which shows the ones to blame.
func (s *Set) yara(ctx context.Context, dir string, names []string, out Result) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	var paths []string
	for _, n := range names {
		if strings.ContainsAny(n, "\r\n\"`\\") { // cannot be told apart in the list or in a message
			out.Failed[n] = true
			continue
		}
		paths = append(paths, filepath.Join(dir, n))
	}
	matches := map[string][]Match{}
	got := func(a yaraAnswer) {
		name := filepath.Base(a.path)
		if a.failed {
			out.Failed[name] = true
		} else if len(a.matches) > 0 {
			matches[name] = a.matches
		}
	}
	left, err := s.pool.check(ctx, s.compiled, paths, got)
	if err != nil {
		return fmt.Errorf("yara scan: %w", err)
	}
	for _, p := range left {
		again, err := s.pool.check(ctx, s.compiled, []string{p}, got)
		if err != nil {
			return fmt.Errorf("yara scan: %w", err)
		}
		if len(again) > 0 {
			out.Failed[filepath.Base(p)] = true
		}
	}
	for name, hits := range matches {
		for i, h := range hits {
			if loose, ok := looseStrings[h.Rule]; ok {
				hits[i].Weak = s.matchIsLoose(ctx, h.Rule, loose, filepath.Join(dir, name))
			}
		}
		out.Matches[name] = append(out.Matches[name], hits...)
	}
	return ctx.Err()
}

// matchIsLoose asks which strings of the rule the file holds. A run that fails
// or prints too much leaves the match as it is.
func (s *Set) matchIsLoose(ctx context.Context, rule string, loose []string, file string) bool {
	ctx, cancel := context.WithTimeout(ctx, yaraFileLimit)
	defer cancel()
	out, stderr, err := (execx.Cmd{Name: yaraTool, WorkDir: filepath.Dir(s.compiled),
		Args: []string{"scan", "-C", "-w", "-e", "--disable-console-logs", "-p", "1", "-o", "ndjson", "-s", s.compiled, file}}).
		OutputAndStderr(ctx, 32<<20)
	return err == nil && stderr == "" && onlyLoose(out, rule, loose)
}

// onlyLoose tells whether a report names matched strings of the rule and none
// beyond the loose ones.
func onlyLoose(report []byte, rule string, loose []string) bool {
	var r yaraReport
	if json.Unmarshal(report, &r) != nil {
		return false
	}
	seen := false
	for _, m := range r.Rules {
		if m.Name != rule {
			continue
		}
		for _, s := range m.Strings {
			if !slices.Contains(loose, s.Name) {
				return false
			}
			seen = true
		}
	}
	return seen
}
