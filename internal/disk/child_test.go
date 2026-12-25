package disk

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case ChildArg:
			if err := RunChild(os.Stdin, os.Stdout); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		case "lie":
			// Announces a file and then the part of the image it was told to.
			w := bufio.NewWriter(os.Stdout)
			var disk int
			var off, n int64
			fmt.Sscan(os.Args[2], &disk)
			fmt.Sscan(os.Args[3], &off)
			fmt.Sscan(os.Args[4], &n)
			_ = send(w, msgBegin, make([]byte, 4))
			_ = send(w, msgStored, rangeOf(disk, off, n))
			_ = send(w, msgEnd, nil)
			_ = send(w, msgDone, nil)
			_ = w.Flush()
			os.Exit(0)
		case "try-escape":
			os.Exit(tryEscape())
		}
	}
	os.Exit(m.Run())
}

func self(t *testing.T, arg string) execx.Cmd {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return execx.Cmd{Name: exe, Args: []string{arg}}
}

func TestChildReadsTheSameFiles(t *testing.T) {
	linux, mixed := loadImage(t, "linux"), loadImage(t, "mixed")
	r := &Reader{Command: self(t, ChildArg), Images: []Image{
		{Name: "scsi0", Size: linux.size, R: linux}, {Name: "scsi1", Size: mixed.size, R: mixed}}}
	var want []Wanted
	var paths []string
	problems := 0
	err := r.List(context.Background(), Handler{
		Volume: func(_, problem string) error {
			if problem != "" {
				problems++
			}
			return nil
		},
		File: func(volume string, f File) error {
			want = append(want, Wanted{Volume: volume, Ref: f.Ref, Size: f.Size})
			paths = append(paths, "/"+volume+f.Path)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	sums := wantSums(t, "linux")
	for k, v := range wantSums(t, "mixed") {
		sums[k] = v
	}
	if problems != 1 || len(paths) != len(sums) {
		t.Fatalf("%d problems, %d files, want 1 and %d", problems, len(paths), len(sums))
	}
	want = append(want, Wanted{Volume: "scsi0/p2", Ref: "damaged", Size: 1})
	got := 0
	err = r.Read(context.Background(), want, Handler{Content: func(i int, in io.Reader) error {
		if got++; got == 5 { // a reader that loses interest
			_, err := io.ReadFull(in, make([]byte, 1))
			if err == io.EOF {
				err = nil
			}
			return err
		}
		h := sha256.New()
		if _, err := io.Copy(h, in); err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != sums[paths[i]] {
			t.Errorf("%s differs", paths[i])
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got != len(sums) {
		t.Errorf("read %d files, want %d", got, len(sums))
	}
}

type broken struct{ io.ReaderAt }

func (b broken) ReadAt(p []byte, off int64) (int, error) {
	if off > 50<<20 {
		return 0, errors.New("connection lost")
	}
	return b.ReaderAt.ReadAt(p, off)
}

// A backup that cannot be read is an error of the scan. It must not look
// like a damaged guest.
func TestUnreadableBackupEndsTheScan(t *testing.T) {
	linux := loadImage(t, "linux")
	r := &Reader{Command: self(t, ChildArg), Images: []Image{{Name: "scsi0", Size: linux.size, R: broken{linux}}}}
	err := r.List(context.Background(), Handler{File: func(string, File) error { return nil }})
	if err == nil || !strings.Contains(err.Error(), "connection lost") {
		t.Errorf("error: %v", err)
	}
}

func TestChildStopsWithItsContext(t *testing.T) {
	linux := loadImage(t, "linux")
	ctx, cancel := context.WithCancel(context.Background())
	r := &Reader{Command: self(t, ChildArg), Images: []Image{{Name: "scsi0", Size: linux.size, R: linux}}}
	done := make(chan error, 1)
	go func() {
		done <- r.List(ctx, Handler{File: func(string, File) error { cancel(); return nil }})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error after cancellation")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still running")
	}
}

func tryEscape() int {
	if err := confine(); err != nil {
		return 10
	}
	code := 0
	if _, err := os.ReadFile("/etc/passwd"); err == nil {
		code |= 1
	}
	if f, err := os.Create("/tmp/snaphound-escape"); err == nil {
		f.Close()
		code |= 2
	}
	if err := os.Truncate(os.Getenv("SNAPHOUND_ESCAPE"), 0); err == nil && landlockVersion() >= 3 {
		code |= 8
	}
	if landlockVersion() < 4 { // no network rules before Linux 6.7
		return code
	}
	if _, err := net.DialTimeout("tcp", "127.0.0.1:9", time.Second); err == nil || strings.Contains(err.Error(), "refused") {
		code |= 4
	}
	return code
}

func TestChildIsConfined(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector needs cgo, and with cgo there is no confinement")
	}
	if landlockVersion() == 0 {
		t.Skip("this system has no Landlock")
	}
	own := filepath.Join(t.TempDir(), "own")
	if err := os.WriteFile(own, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := self(t, "try-escape")
	cmd.Env = map[string]string{"SNAPHOUND_ESCAPE": own}
	if _, err := cmd.Output(context.Background(), 1000); err != nil {
		t.Errorf("exit code %d: 1 read a file, 2 wrote one, 4 used the network, 8 emptied a file", execx.ExitCode(err))
	}
}

// The child parses what the guest wrote and may be taken over by it. It must
// not make the parent read outside the images or without end.
func TestStoredPartsAreChecked(t *testing.T) {
	for _, tc := range []struct {
		place string
		ok    bool
	}{
		{"0 100 50", true},
		{"0 100 51", false}, // more than was asked for
		{"0 980 50", false},
		{"0 -1 50", false},
		{"0 100 -5", false},
		{"0 9223372036854775807 50", false},
		{"1 0 50", false},
	} {
		image := []byte(strings.Repeat("0123456789", 100))
		cmd := self(t, "lie")
		cmd.Args = append(cmd.Args, strings.Fields(tc.place)...)
		r := &Reader{Command: cmd, Images: []Image{{Name: "scsi0", Size: 1000, R: strings.NewReader(string(image))}}}
		var got []byte
		err := r.Read(context.Background(), []Wanted{{Volume: "v", Ref: "r", Size: 50}}, Handler{Content: func(_ int, in io.Reader) error {
			got, _ = io.ReadAll(in)
			return nil
		}})
		if tc.ok && (err != nil || string(got) != string(image[100:150])) {
			t.Errorf("%s: %q, %v", tc.place, got, err)
		}
		if !tc.ok && (err == nil || len(got) > 0) {
			t.Errorf("%s was accepted: %q", tc.place, got)
		}
	}
}
