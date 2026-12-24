package execx

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as the child process.
func TestMain(m *testing.M) {
	switch os.Getenv("EXECX_CHILD") {
	case "env":
		os.Stdout.WriteString(strings.Join(os.Environ(), "\n"))
		os.Exit(0)
	case "fail":
		os.Stderr.WriteString("cannot open https://user:" + os.Getenv("TOOL_PASSWORD") + "@host/")
		os.Exit(7)
	case "hang":
		os.Stderr.WriteString("certificate signed by unknown authority, retrying")
		time.Sleep(time.Minute)
	case "flood":
		for {
			if _, err := os.Stdout.WriteString(strings.Repeat("x", 4096)); err != nil {
				os.Exit(1)
			}
		}
	}
	os.Exit(m.Run())
}

func child(t *testing.T, mode string) Cmd {
	return Cmd{Name: os.Args[0], WorkDir: t.TempDir(),
		Env: map[string]string{"EXECX_CHILD": mode, "TOOL_PASSWORD": "hunter2-hunter2"}}
}

func TestChildSeesOnlyTheGivenEnvironment(t *testing.T) {
	t.Setenv("SNAPHOUND_MASTER_KEY", "must-not-leak")
	out, err := child(t, "env").Output(context.Background(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "must-not-leak") {
		t.Error("the service environment leaks into the tool")
	}
	if !strings.Contains(string(out), "TOOL_PASSWORD=hunter2-hunter2") {
		t.Error("the configured variable is missing")
	}
}

func TestFailureCarriesStatusAndRedactedMessage(t *testing.T) {
	_, err := child(t, "fail").Output(context.Background(), 1<<20)
	var xe *Error
	if !errors.As(err, &xe) || xe.ExitCode != 7 || ExitCode(err) != 7 {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("message is not redacted: %s", err)
	}
}

func TestTimeoutReportsWhatTheToolSaid(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := child(t, "hang").Output(ctx, 1<<20)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("err = %v", err)
	}
}

func TestOutputLimitAndEarlyStop(t *testing.T) {
	if _, err := child(t, "flood").Output(context.Background(), 10_000); err == nil {
		t.Error("unbounded output accepted")
	}
	stop := errors.New("enough")
	err := child(t, "flood").Stream(context.Background(), func(r io.Reader) error {
		_, _ = io.CopyN(io.Discard, r, 100)
		return stop
	})
	if !errors.Is(err, stop) {
		t.Errorf("err = %v", err)
	}
}
