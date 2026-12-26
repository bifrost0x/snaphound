package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func containerTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(w.WriteHeader(&tar.Header{Name: "./etc/", Typeflag: tar.TypeDir, Mode: 0o755}))
	must(w.WriteHeader(&tar.Header{Name: "./etc/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}))
	for name, body := range files {
		must(w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o644, ModTime: time.Unix(1700000000, 0)}))
		_, err := w.Write([]byte(body))
		must(err)
	}
	must(w.Close())
	return buf.Bytes()
}

func TestVzdumpDirectory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	files := map[string]string{"./etc/hosts": "127.0.0.1 localhost\n", "./srv/data.txt": strings.Repeat("data ", 5000), "../../outside": "x"}
	plain := containerTar(t, files)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(plain)
	zw.Close()
	enc, _ := zstd.NewWriter(nil)
	zst := enc.EncodeAll(plain, nil)

	write := func(name string, body []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("vzdump-lxc-101-2026_01_01-03_00_00.tar", plain)
	write("vzdump-lxc-101-2026_01_02-03_00_00.tar.gz", gz.Bytes())
	write("vzdump-lxc-101-2026_01_03-03_00_00.tar.zst", zst)
	write("vzdump-lxc-101-2026_01_03-03_00_00.log", []byte("2026-01-03 03:00:00 INFO: Starting Backup of VM 101 (lxc)\n2026-01-03 03:00:00 INFO: CT Name: web\n"))
	write("vzdump-lxc-101-2026_01_04-03_00_00.tar.zst", zst[:len(zst)/2])
	write("vzdump-lxc-102-2026_01_03-03_00_00.tar.lzo", []byte("lzo"))
	write("vzdump-qemu-200-2026_01_03-04_00_00.vma.zst", []byte("vma"))
	write("vzdump-qemu-200-2026_01_03-04_00_00.vma.zst.notes", []byte("db"))
	write("vzdump-lxc-103-2026_01_05-03_00_00.tar.dat", []byte("in progress"))
	write("notes.txt", []byte("x"))
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "vzdump-lxc-104-2026_01_05-03_00_00.tar")); err != nil {
		t.Fatal(err)
	}

	ended := time.Date(2026, 1, 3, 2, 10, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "vzdump-qemu-200-2026_01_03-04_00_00.vma.zst"), ended, ended); err != nil {
		t.Fatal(err)
	}

	src, err := Open("vzdump", Env{AllowedRoots: []string{dir}}, map[string]string{"path": dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := src.Snapshots(ctx)
	if err != nil || len(snaps) != 6 {
		t.Fatalf("snapshots: %+v %v", snaps, err)
	}
	by := map[string]Snapshot{}
	for _, s := range snaps {
		by[s.ID] = s
	}
	third := by["vzdump-lxc-101-2026_01_03-03_00_00.tar.zst"]
	if third.Workload != "ct/101" || third.WorkloadName != "ct/101 · web" || third.Kind != KindFiles ||
		third.Size != int64(len(zst)) || !third.Time.Equal(time.Date(2026, 1, 3, 3, 0, 0, 0, time.Local)) {
		t.Errorf("container: %+v", third)
	}
	vm := by["vzdump-qemu-200-2026_01_03-04_00_00.vma.zst"]
	if vm.Workload != "vm/200" || vm.Kind != KindImage || !vm.Time.Equal(ended) {
		t.Errorf("machine: %+v", vm)
	}

	for _, id := range []string{"vzdump-lxc-101-2026_01_01-03_00_00.tar", "vzdump-lxc-101-2026_01_02-03_00_00.tar.gz", third.ID} {
		var listed []Entry
		if err := src.Manifest(ctx, by[id], func(e Entry) error { listed = append(listed, e); return nil }); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		got := map[string]int64{}
		for _, e := range listed {
			got[e.Path] = e.Size
		}
		// A name that climbs is only a name: nothing is written anywhere.
		if len(got) != 3 || got["/etc/hosts"] != 20 || got["/srv/data.txt"] != 25000 || got["/outside"] != 1 {
			t.Errorf("%s lists %v", id, got)
		}
		read := map[string]string{}
		err := src.Contents(ctx, by[id], listed[:2], false, func(e Entry, r io.Reader) error {
			b, err := io.ReadAll(r)
			read[e.Ref] = string(b)
			return err
		})
		if err != nil || len(read) != 2 || read[listed[0].Ref] != files[listed[0].Ref] {
			t.Errorf("%s reads %d files: %v", id, len(read), err)
		}
	}

	var unsupported *UnsupportedError
	none := func(Entry) error { return nil }
	if err := src.Manifest(ctx, vm, none); !errors.As(err, &unsupported) {
		t.Errorf("a virtual machine: %v", err)
	}
	if err := src.Manifest(ctx, by["vzdump-lxc-102-2026_01_03-03_00_00.tar.lzo"], none); !errors.As(err, &unsupported) {
		t.Errorf("lzo: %v", err)
	}
	if err := src.Manifest(ctx, by["vzdump-lxc-101-2026_01_04-03_00_00.tar.zst"], none); err == nil || errors.As(err, &unsupported) {
		t.Errorf("an archive cut short: %v", err)
	}
	for _, id := range []string{"../vzdump-lxc-101-2026_01_01-03_00_00.tar", "notes.txt", "vzdump-lxc-104-2026_01_05-03_00_00.tar"} {
		if err := src.Manifest(ctx, Snapshot{ID: id}, none); err == nil {
			t.Errorf("%s was opened", id)
		}
	}
	if hint := src.RestoreHint(third, "/etc/hosts"); !strings.Contains(hint, "tar -xf") || !strings.HasSuffix(hint, "./etc/hosts") {
		t.Errorf("hint: %s", hint)
	}

	found, _ := Discover(ctx, []string{dir})
	if len(found) != 1 || found[0].Kind != "vzdump" || found[0].Snapshots != 6 {
		t.Errorf("found: %+v", found)
	}
	empty := t.TempDir()
	src, _ = Open("vzdump", Env{AllowedRoots: []string{empty}}, map[string]string{"path": empty}, nil)
	if err := src.Probe(ctx); !errors.Is(err, errNoDumps) {
		t.Errorf("an empty directory: %v", err)
	}
}
