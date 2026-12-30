package source

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"time"

	"github.com/klauspost/compress/zstd"
)

func init() {
	register(Kind{
		ID:   "vzdump",
		Name: "Proxmox VE dump directory",
		Description: "The dump directory of a Proxmox VE storage, for backups made without a Proxmox Backup Server. " +
			"Containers are read file by file; virtual machines are listed.",
		PlaceField: "storage",
		Places:     folderPlaces,
		Fields: placeFields(
			Field{Key: "path", Label: "Folder with the dumps", Type: "text", Required: true,
				Placeholder: "/repos/pve/dump",
				Help:        "The folder with the vzdump-lxc-… and vzdump-qemu-… files."},
		),
	}, openVzdump)
}

// vzdumpName is the name vzdump gives a finished archive. One that is still
// written has another ending.
var vzdumpName = regexp.MustCompile(`^(vzdump-(lxc|qemu)-([0-9]{1,10})-([0-9]{4}_[0-9]{2}_[0-9]{2}-[0-9]{2}_[0-9]{2}_[0-9]{2}))\.(tar|tgz|vma)(?:\.(gz|zst|lzo))?$`)

// vzdumpGuest is the line of a vzdump log that names the machine.
var vzdumpGuest = regexp.MustCompile(`(?m)^.*INFO: (?:CT|VM) Name: (.+)$`)

// zstdWindow bounds the memory a zstd archive may ask the reader for. vzdump
// stays far below it.
const zstdWindow = 128 << 20

type vzdumpSource struct {
	at place
}

func openVzdump(env Env, cfg, sec map[string]string) (Source, error) {
	at, err := openPlace(env, cfg, sec)
	if err != nil {
		return nil, err
	}
	return &vzdumpSource{at: at}, nil
}

var errNoDumps = errors.New("the directory holds no vzdump archives")

func (s *vzdumpSource) Probe(ctx context.Context) error {
	_, err := s.Snapshots(ctx)
	return err
}

func (s *vzdumpSource) Snapshots(ctx context.Context) ([]Snapshot, error) {
	root, err := s.at.open(ctx)
	if err != nil {
		return nil, fmt.Errorf("read dump directory: %w", err)
	}
	defer root.Close()
	entries, err := root.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("read dump directory: %w", err)
	}
	var snaps []Snapshot
	for _, e := range entries {
		m := vzdumpName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		info, err := e.Info()
		if err != nil {
			continue // pruned just now
		}
		t, err := time.ParseInLocation("2006_01_02-15_04_05", m[4], time.Local)
		if err != nil {
			continue
		}
		// The name has the time of the Proxmox host without its zone. The
		// file was last written when the backup ended, which needs no zone;
		// a copy made without its time falls back to the name.
		if end := info.ModTime(); end.Sub(t).Abs() <= 36*time.Hour {
			t = end
		}
		group, kind := "ct/"+m[3], KindFiles
		if m[2] == "qemu" {
			group, kind = "vm/"+m[3], KindImage
		}
		name := group
		if guest := guestName(vzdumpLogName(root, m[1]), group); guest != "" {
			name += NameSep + guest
		}
		snaps = append(snaps, Snapshot{
			ID: e.Name(), Workload: group, WorkloadName: name, Kind: kind, Label: e.Name(), Time: t.UTC(), Size: info.Size(),
		})
	}
	if len(snaps) == 0 {
		return nil, errNoDumps
	}
	// Without the connection the last ones got no name.
	if _, err := root.Stat("."); err != nil {
		return nil, fmt.Errorf("read dump directory: %w", err)
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time.Before(snaps[j].Time) })
	return snaps, nil
}

// vzdumpLogName reads the name of the machine from the log vzdump writes
// beside an archive. Without a log there is none.
func vzdumpLogName(root folder, base string) string {
	f, err := root.Open(base + ".log")
	if err != nil {
		return ""
	}
	defer f.Close()
	head, _ := io.ReadAll(io.LimitReader(f, 8<<10))
	if m := vzdumpGuest.FindSubmatch(head); m != nil {
		return string(m[1])
	}
	return ""
}

// open returns the unpacked tar stream of a container archive.
func (s *vzdumpSource) open(ctx context.Context, snap Snapshot) (io.ReadCloser, error) {
	m := vzdumpName.FindStringSubmatch(snap.ID)
	if m == nil {
		return nil, fmt.Errorf("invalid archive name %q", snap.ID)
	}
	if m[2] == "qemu" {
		return nil, &UnsupportedError{Reason: "the disks in a vzdump archive of a virtual machine are not read; " +
			"its backups are listed, so that a missing or unusually small one is noticed"}
	}
	pack := m[6]
	if m[5] == "tgz" {
		pack = "gz"
	}
	if pack == "lzo" {
		return nil, &UnsupportedError{Reason: "the archive is packed with lzo, which is not read; choose zstd or gzip in the backup job"}
	}
	root, err := s.at.open(ctx)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(snap.ID)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%q is not a file", snap.ID)
	}
	in := &ctxReader{ctx: ctx, r: f}
	switch pack {
	case "gz":
		z, err := gzip.NewReader(in)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("read archive: %w", err)
		}
		return &unpacked{Reader: z, close: func() { z.Close(); f.Close() }}, nil
	case "zst":
		z, err := zstd.NewReader(in, zstd.WithDecoderMaxWindow(zstdWindow))
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("read archive: %w", err)
		}
		return &unpacked{Reader: z, close: func() { z.Close(); f.Close() }}, nil
	}
	return &unpacked{Reader: in, close: func() { f.Close() }}, nil
}

type unpacked struct {
	io.Reader
	close func()
}

func (u *unpacked) Close() error {
	u.close()
	return nil
}

// ctxReader ends a long read of a local file when the scan is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (s *vzdumpSource) Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error {
	r, err := s.open(ctx, snap)
	if err != nil {
		return err
	}
	defer r.Close()
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// An archive that ends early is a backup that cannot be restored.
			return fmt.Errorf("read archive: %w", err)
		}
		if !isRegular(hdr) {
			continue
		}
		if err := fn(Entry{Path: normPath(hdr.Name), Size: hdr.Size, MTime: hdr.ModTime.UnixNano(), Ref: hdr.Name}); err != nil {
			return err
		}
	}
}

func (s *vzdumpSource) Contents(ctx context.Context, snap Snapshot, want []Entry, _ bool, fn ContentFunc) error {
	r, err := s.open(ctx, snap)
	if err != nil {
		return err
	}
	defer r.Close()
	return readTar(r, normPath, wantSet(want), fn)
}

func (s *vzdumpSource) RestoreHint(snap Snapshot, p string) string {
	m := vzdumpName.FindStringSubmatch(snap.ID)
	if m == nil {
		return ""
	}
	file, fetch := shellQuote(s.at.dir+"/"+snap.ID), ""
	if s.at.login != nil {
		// The copy lands in the working directory, wherever the restore is run.
		file, fetch = snap.ID, s.at.fetchHint(s.at.dir+"/"+snap.ID, ".")+" && "
	}
	switch {
	case m[2] == "qemu":
		return fetch + "qmrestore " + file + " " + m[3]
	case p == "":
		return fetch + "pct restore " + m[3] + " " + file
	}
	return fetch + "tar -xf " + file + " -C /path/to/restore " + shellQuote("."+p)
}
