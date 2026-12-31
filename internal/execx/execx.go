// Package execx runs the backup tools' command line clients.
//
// Every child gets an explicit, minimal environment: nothing from the
// service's own environment leaks into a tool, and credentials travel in
// environment variables rather than arguments so they do not show up in the
// process list. Arguments are always passed as a vector, never through a shell.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const stderrLimit = 16 << 10

// Cmd describes one tool invocation.
type Cmd struct {
	Name string
	Args []string
	// Env holds additional variables (credentials, repository location).
	Env map[string]string
	// WorkDir is the scratch directory the tool may use for HOME, cache and
	// temporary files. It must be writable.
	WorkDir string
	Stdin   io.Reader
}

// Error is returned when a tool exits unsuccessfully.
type Error struct {
	Name     string
	ExitCode int
	Stderr   string
}

func (e *Error) Error() string {
	msg := shorten(strings.TrimSpace(e.Stderr))
	if msg == "" {
		return fmt.Sprintf("%s exited with status %d", e.Name, e.ExitCode)
	}
	return fmt.Sprintf("%s exited with status %d: %s", e.Name, e.ExitCode, msg)
}

// shorten keeps the beginning and the end of a long message; tools put the
// operation first and the cause last.
func shorten(s string) string {
	const head, tail = 200, 400
	r := []rune(s)
	if len(r) <= head+tail {
		return s
	}
	return string(r[:head]) + " … " + string(r[len(r)-tail:])
}

// ExitCode extracts the exit status from err, or -1.
func ExitCode(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.ExitCode
	}
	return -1
}

func (c Cmd) build(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
	}
	if c.WorkDir != "" {
		env = append(env,
			"HOME="+c.WorkDir,
			"TMPDIR="+c.WorkDir,
			"XDG_CACHE_HOME="+c.WorkDir+"/cache",
			"XDG_CONFIG_HOME="+c.WorkDir+"/config",
		)
		cmd.Dir = c.WorkDir
	}
	if v := os.Getenv("SYSTEMROOT"); v != "" {
		env = append(env, "SYSTEMROOT="+v)
	}
	for k, v := range c.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	cmd.Stdin = c.Stdin
	cmd.Cancel = func() error { return cmd.Process.Kill() }
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// Output runs the command and returns its standard output. limit caps the
// captured output; exceeding it is an error.
func (c Cmd) Output(ctx context.Context, limit int64) ([]byte, error) {
	out, _, err := c.OutputAndStderr(ctx, limit)
	return out, err
}

// OutputAndStderr is Output for tools that report problems on stderr and
// still exit successfully.
func (c Cmd) OutputAndStderr(ctx context.Context, limit int64) ([]byte, string, error) {
	cmd := c.build(ctx)
	var stderr tail
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("start %s: %w", c.Name, err)
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if int64(len(out)) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, "", fmt.Errorf("%s produced more than %d bytes of output", c.Name, limit)
	}
	waitErr := cmd.Wait()
	if err := c.wrap(ctx, waitErr, &stderr); err != nil {
		return nil, "", err
	}
	if readErr != nil {
		return nil, "", fmt.Errorf("read %s output: %w", c.Name, readErr)
	}
	return out, strings.TrimSpace(redact(stderr.String(), c.Env)), nil
}

// Stream runs the command and hands its standard output to fn. The command
// is killed when fn returns early or ctx is cancelled. An error from fn takes
// precedence over the tool's exit status.
func (c Cmd) Stream(ctx context.Context, fn func(io.Reader) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := c.build(ctx)
	var stderr tail
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", c.Name, err)
	}
	fnErr := fn(stdout)
	if fnErr != nil {
		cancel()
	} else {
		// Drain so the tool can finish and report its real exit status.
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()
	if fnErr != nil {
		return fnErr
	}
	return c.wrap(ctx, waitErr, &stderr)
}

func (c Cmd) wrap(ctx context.Context, err error, stderr *tail) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		// A tool that keeps retrying says why on stderr long before the
		// deadline ends it.
		said := shorten(strings.TrimSpace(redact(stderr.String(), c.Env)))
		if said != "" && errors.Is(ctxErr, context.DeadlineExceeded) {
			return fmt.Errorf("%s did not finish in time (%w): %s", c.Name, ctxErr, said)
		}
		return ctxErr
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return &Error{Name: c.Name, ExitCode: exit.ExitCode(), Stderr: redact(stderr.String(), c.Env)}
	}
	return fmt.Errorf("run %s: %w", c.Name, err)
}

// redact removes credential values from tool output before it is stored or
// shown. Tools occasionally echo a URL that embeds a password.
func redact(s string, env map[string]string) string {
	for _, v := range env {
		if len(v) >= 6 {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}

// tail keeps the last stderrLimit bytes written to it.
type tail struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.Write(p)
	if over := t.buf.Len() - stderrLimit; over > 0 {
		t.buf.Next(over)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.String()
}

// Available reports whether the named tool is on PATH.
func Available(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// Session is a program that stays and is talked to.
type Session struct {
	Stdin          io.WriteCloser
	Stdout, Stderr io.Reader
	cmd            *exec.Cmd
}

// Start runs the command until Kill. Without its parent the program reads the
// end of its input.
func (c Cmd) Start() (*Session, error) {
	cmd := c.build(context.Background())
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	diag, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", c.Name, err)
	}
	return &Session{Stdin: in, Stdout: out, Stderr: diag, cmd: cmd}, nil
}

// Kill ends the program. Reads that wait for it return.
func (s *Session) Kill() { _ = s.cmd.Process.Kill() }

// Wait collects the program once Stdout and Stderr were read to their end.
func (s *Session) Wait() { _ = s.cmd.Wait() }
