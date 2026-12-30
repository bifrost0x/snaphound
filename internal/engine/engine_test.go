package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

// fakeClamd speaks two of the commands Snaphound uses and flags content that
// contains "bad".
func fakeClamd(t *testing.T, version *atomic.Value) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				cmd, _ := r.ReadString(0)
				if cmd == "zVERSION\x00" {
					_, _ = io.WriteString(c, version.Load().(string)+"\x00")
				}
				if cmd != "zINSTREAM\x00" {
					return
				}
				var data []byte
				for {
					var n uint32
					if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 {
						break
					}
					part := make([]byte, n)
					if _, err := io.ReadFull(r, part); err != nil {
						return
					}
					data = append(data, part...)
				}
				reply := "stream: OK\x00"
				if strings.Contains(string(data), "bad") {
					reply = "stream: Test.Sig FOUND\x00"
				}
				_, _ = io.WriteString(c, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestClamAVIsPickedUpAndSignatureUpdatesChangeTheSet(t *testing.T) {
	ctx := context.Background()
	var version atomic.Value
	version.Store("ClamAV 1/1")
	m := NewManager(t.TempDir(), fakeClamd(t, &version))
	first, err := m.Build(ctx, nil)
	if err != nil || !first.Active() || m.Status().Problem != "" {
		t.Fatalf("%+v %v %+v", first, err, m.Status())
	}
	if m.ClamChanged(ctx) {
		t.Error("reported a change without one")
	}
	version.Store("ClamAV 1/2")
	if !m.ClamChanged(ctx) {
		t.Fatal("new signatures went unnoticed")
	}
	second, _ := m.Build(ctx, nil)
	if first.ID == second.ID {
		t.Error("cached verdicts would survive a signature update")
	}

	dir := t.TempDir()
	for name, body := range map[string]string{"0": "fine", "1": strings.Repeat("x", 200_000) + "bad"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hits, err := second.ScanDir(ctx, dir)
	if err != nil || len(hits.Matches) != 1 || hits.Matches["1"][0] != (Match{Engine: "clamav", Rule: "Test.Sig"}) {
		t.Errorf("hits %v, %v", hits, err)
	}
}

func TestMissingClamAVIsAProblem(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	m := NewManager(t.TempDir(), addr)
	if _, err := m.Build(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if m.Status().Problem == "" {
		t.Error("scans would run without the configured engine")
	}
}

func TestClamAVSeesEveryFile(t *testing.T) {
	dir := t.TempDir()
	const files = 60
	for i := range files {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := (&Set{ID: "s", clamAddr: replyWith(t, "stream: Test.Sig FOUND\x00")}).ScanDir(context.Background(), dir)
	if err != nil || len(r.Matches) != files {
		t.Errorf("%d of %d files, %v", len(r.Matches), files, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Set{ID: "s", clamAddr: replyWith(t, "stream: OK\x00")}).ScanDir(ctx, dir); err == nil {
		t.Error("a canceled scan passed as complete")
	}
}

func TestIncludeIsRefused(t *testing.T) {
	if CheckRule("rule a { condition: true }\n  include \"/etc/passwd\"") == nil {
		t.Error("include accepted")
	}
}

// replyWith answers every stream with the given bytes and hangs up.
func replyWith(t *testing.T, reply string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = r.ReadString(0)
				for {
					var n uint32
					if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 {
						break
					}
					_, _ = io.CopyN(io.Discard, r, int64(n))
				}
				_, _ = io.WriteString(c, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestAnAnswerThatIsNotOKIsNotClean(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := func(reply string) (Result, error) {
		return (&Set{ID: "s", clamAddr: replyWith(t, reply)}).ScanDir(context.Background(), dir)
	}
	if _, err := scan(""); err == nil {
		t.Error("a dropped connection passed as clean")
	}
	if _, err := scan("gibberish\x00"); err == nil {
		t.Error("an unknown reply passed as clean")
	}
	if r, err := scan("INSTREAM size limit exceeded. ERROR\x00"); err != nil || !r.Refused["f"] {
		t.Errorf("size limit: %+v %v", r, err)
	}
	if r, err := scan("stream: Can't allocate memory ERROR\x00"); err != nil || !r.Failed["f"] {
		t.Errorf("scan error: %+v %v", r, err)
	}
	if r, err := scan("stream: OK\x00"); err != nil || len(r.Failed)+len(r.Refused)+len(r.Matches) != 0 {
		t.Errorf("clean: %+v %v", r, err)
	}
}

func TestNotReadyUntilTheRulesAreLoaded(t *testing.T) {
	m := NewManager(t.TempDir(), "")
	if _, err := m.Ready(); err == nil {
		t.Error("ready before the first build")
	}
	if _, err := m.Build(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Ready(); err != nil {
		t.Error(err)
	}
	if _, err := m.Build(context.Background(), []string{"include \"x\""}); err == nil && m.Status().Problem == "" {
		t.Error("ready with rules that were refused")
	}
}

// The pages ask for the state while a build waits for clamd or the compiler.
func TestTheStateIsReadableDuringABuild(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m := NewManager(t.TempDir(), ln.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	built := make(chan struct{})
	go func() {
		defer close(built)
		_, _ = m.Build(ctx, nil)
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		m.Status()
	}()
	select {
	case <-asked:
	case <-time.After(2 * time.Second):
		t.Error("the state waits for the build")
	}
	cancel()
	conn.Close()
	<-built
}

// One slow file must not hide the files after it.
func TestYaraTimeoutIsNotClean(t *testing.T) {
	if !execx.Available("yr") {
		t.Skip("YARA-X is not installed")
	}
	yaraFileLimit = 2 * time.Second
	defer func() { yaraFileLimit = time.Minute }()
	m := NewManager(t.TempDir(), "")
	set, err := m.Build(context.Background(), []string{
		`rule slow { condition: uint8(0) == 0x53 and for all i in (0..400000000) : ( uint8(i % 1000) != 300 ) }
		 rule bad { strings: $b = "EVILMARK" condition: $b }`})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for i := range 12 {
		body := "clean"
		switch i % 3 {
		case 0:
			body = "S" + strings.Repeat("x", 2000)
		case 1:
			body = "EVILMARK"
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := set.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		n := fmt.Sprintf("f%02d", i)
		if r.Failed[n] != (i%3 == 0) || (len(r.Matches[n]) == 1) != (i%3 == 1) {
			t.Errorf("%s: failed %v, matches %v", n, r.Failed[n], r.Matches[n])
		}
	}
}

func TestIncludesAreFoundWhereverTheyStand(t *testing.T) {
	for _, body := range []string{
		`include "/etc/passwd"`, `/**/ include "/etc/passwd"`, `include"/etc/passwd"`,
		`rule a { condition: 1include "/etc/passwd"`, `rule a { condition: 0x1include "x"`, `rule a { condition: 1KBinclude "x"`,
		`rule a { condition: true } include "/etc/passwd"`,
		"rule a { strings: $a = \"x\\\"\" condition: $a }\ninclude \"x\"",
		"rule a { strings: $a = /a\\/b/ condition: $a } include \"x\"",
	} {
		if CheckRule(body) == nil {
			t.Errorf("accepted: %s", body)
		}
	}
	for _, body := range []string{
		`rule a { strings: $a = "<?php include " condition: $a }`,
		`rule a { strings: $include = /include "x"/ condition: #include > 1 }`,
		"// include \"x\"\nrule a { /* include \"y\" */ condition: true }",
	} {
		if err := CheckRule(body); err != nil {
			t.Errorf("refused: %s", body)
		}
	}
}

func TestLowScoresOfAFeedAreWeak(t *testing.T) {
	feed := `private rule helper { condition: true }
rule SUSP_Odd : TAG
{
	meta:
		score = 65
	strings:
		$a = "x"
	condition:
		$a
}
rule MAL_Bad
{
	meta:
		score = 75
	condition:
		false
}
rule VENDOR_Hacktool_Socat_Strings
{
	meta:
		score = 75
	condition:
		false
}
rule HKTL_Mimikatz_Strings
{
	meta:
		score = 75
	condition:
		false
}
rule MAL_APT_Known
{
	meta:
		score = 70
	condition:
		false
}
rule SUSP_Mine
{
	meta:
		score = 60
	condition:
		false
}
`
	for name, want := range map[string]bool{
		"SEKOIA_Tool_Nssm_Strings":                  true,
		"DITEKSHEN_INDICATOR_TOOL_Dontsleep":        true,
		"DITEKSHEN_INDICATOR_TOOL_HFS_Webserver":    true,
		"SEKOIA_Tool_Cheat_Engine":                  true,
		"SEKOIA_Tool_Paexec_Strings":                true,
		"DITEKSHEN_INDICATOR_TOOL_Nsudo":            true,
		"DITEKSHEN_INDICATOR_TOOL_Fastreverseproxy": true,
		"DITEKSHEN_INDICATOR_RMM_Meshagent":         false,
		"SEKOIA_Tool_Tacticalrmm_Installer_Strings": false,
		"DITEKSHEN_INDICATOR_TOOL_PWS_Mimikatz":     false,
		"SEKOIA_Tool_Lsass_Dump_Strings":            false,
	} {
		if got := weakRules("rule " + name + " { condition: false }")[name]; got != want {
			t.Errorf("%s weak = %v, want %v", name, got, want)
		}
	}
	weak := weakRules(feed)
	if !weak["SUSP_Odd"] || !weak["SUSP_Mine"] || weak["MAL_Bad"] || weak["helper"] || !weak["VENDOR_Hacktool_Socat_Strings"] || len(weak) != 3 {
		t.Errorf("weak rules: %v", weak)
	}
	if !execx.Available("yr") {
		t.Skip("YARA-X is not installed")
	}
	m := NewManager(t.TempDir(), "")
	set, err := m.Build(context.Background(), []string{"rule SUSP_Mine { condition: false }"}, feed)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Weak("SUSP_Odd") || set.Weak("SUSP_Mine") || set.Weak("MAL_Bad") {
		t.Error("a rule of the user must count in full, a weak rule of the feed must not")
	}
}

func TestAMatchOfNothingButLooseStringsIsWeak(t *testing.T) {
	loose := []string{"$a", "$f9"}
	for strs, want := range map[string]bool{
		`{"identifier":"$a"},{"identifier":"$f9"}`: true,
		`{"identifier":"$a"},{"identifier":"$b"}`:  false,
		`{"identifier":"$a1"}`:                     false,
		``:                                         false,
		`{"identifier":`:                           false,
	} {
		out := `{"path":"/f","rules":[{"identifier":"Other","strings":[{"identifier":"$z"}]},{"identifier":"Rule","strings":[` + strs + `]}]}`
		if got := onlyLoose([]byte(out), "Rule", loose); got != want {
			t.Errorf("onlyLoose(%s) = %v, want %v", strs, got, want)
		}
	}
	if !execx.Available("yr") {
		t.Skip("YARA-X is not installed")
	}
	looseStrings["Loose_Rule"] = []string{"$a"}
	t.Cleanup(func() { delete(looseStrings, "Loose_Rule") })
	feed := `rule Loose_Rule { strings: $a = "everyday" $b = "telltale" condition: any of them }`
	set, err := NewManager(t.TempDir(), "").Build(context.Background(), nil, feed)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{"plain": "an everyday file", "real": "everyday and telltale"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := set.ScanDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if m := res.Matches["plain"]; len(m) != 1 || !m[0].Weak {
		t.Errorf("only the loose string: %+v", m)
	}
	if m := res.Matches["real"]; len(m) != 1 || m[0].Weak {
		t.Errorf("a string beyond the loose one: %+v", m)
	}
}

func TestClamProblemNamesTheCause(t *testing.T) {
	for addr, want := range map[string]string{
		"clamav.invalid:3310": "No virus scanner was found at",
		"127.0.0.1:1":         "does not answer",
	} {
		m := NewManager(t.TempDir(), addr)
		if _, err := m.Build(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if p := m.Status().Problem; !strings.Contains(p, want) || !strings.Contains(p, addr) {
			t.Errorf("%s: %q", addr, p)
		}
	}
}

func TestAnyFailedLookupIsAMissingScanner(t *testing.T) {
	for _, dns := range []net.DNSError{{IsNotFound: true}, {IsTemporary: true, Err: "server misbehaving"}, {IsTimeout: true}} {
		if err := fmt.Errorf("dial: %w", &dns); !clamUnknownHost(err) {
			t.Errorf("%+v", dns)
		}
	}
	if clamUnknownHost(errors.New("connection refused")) {
		t.Error("a scanner that refuses the connection is there")
	}
}

// All scans together must leave clamd a thread for other questions.
func TestScansShareTheThreadsOfClamd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open, most atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				switch cmd, _ := r.ReadString(0); cmd {
				case "zVERSION\x00":
					_, _ = io.WriteString(c, "ClamAV 1/1\x00")
				case "zSTATS\x00":
					_, _ = io.WriteString(c, "POOLS: 1\n\nSTATE: VALID PRIMARY\nTHREADS: live 1  idle 0 max 4 idle-timeout 30\nQUEUE: 0 items\n\x00")
				default:
					n := open.Add(1)
					for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
					}
					time.Sleep(20 * time.Millisecond)
					open.Add(-1)
					_, _ = io.WriteString(c, "stream: OK\x00")
				}
			}()
		}
	}()
	m := NewManager(t.TempDir(), ln.Addr().String())
	var sets []*Set
	for range 2 { // a rebuild must not double the number
		set, err := m.Build(context.Background(), nil)
		if err != nil || !set.Runs("clamav") {
			t.Fatalf("build: %v", err)
		}
		sets = append(sets, set)
	}
	var wg sync.WaitGroup
	for _, set := range sets {
		dir := t.TempDir()
		for i := range 12 {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprint("f", i)), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		wg.Go(func() {
			var freed atomic.Int32
			_, err := set.ScanFreeing(context.Background(), dir, func(string) { freed.Add(1) })
			if err != nil || freed.Load() != 12 {
				t.Errorf("%d files given back, %v", freed.Load(), err)
			}
		})
	}
	wg.Wait()
	want := int32(min(3, runtime.GOMAXPROCS(0)+1))
	if n := most.Load(); n != want {
		t.Errorf("%d files at the same time, want %d", n, want)
	}
}

func TestWhichClamdSharesTheProcessor(t *testing.T) {
	for addr, want := range map[string]bool{
		"clamav:3310": true, "/run/clamd.sock": true, "127.0.0.1:3310": true, "[::1]:3310": true, "localhost:3310": true,
		"192.168.1.5:3310": false, "scanner.example:3310": false, "nonsense": false,
	} {
		if got := sameMachine(addr); got != want {
			t.Errorf("%s: %t", addr, got)
		}
	}
}

func TestYaraFitsIntoTheMemory(t *testing.T) {
	const gib = 1 << 30
	for _, c := range []struct {
		cores int
		heap  int64
		want  int
	}{
		{1, math.MaxInt64, 1}, {4, math.MaxInt64, 1}, {8, math.MaxInt64, 2}, {64, math.MaxInt64, 4},
		{16, gib / 10 * 7, 1}, {16, 2 * gib / 10 * 7, 2}, {16, gib / 40 * 7, 1}, {16, 4 * gib / 10 * 7, 4},
	} {
		if got := yaraRuns(c.cores, c.heap); got != c.want {
			t.Errorf("%d cores, heap of %d: %d runs, want %d", c.cores, c.heap, got, c.want)
		}
	}
}
