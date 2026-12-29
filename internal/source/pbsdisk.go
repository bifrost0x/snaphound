package source

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bifrost0x/snaphound/internal/disk"
)

// filesSuffix marks the workload that holds the files inside a machine's
// disks. The blocks of the same backup are a workload of their own.
const filesSuffix = "\x1ffiles"

// Disks of a machine that never hold files.
func hasNoFiles(name string) bool {
	return strings.HasPrefix(name, "drive-efidisk") || strings.HasPrefix(name, "drive-tpmstate")
}

// inside opens the disks of a machine, or an archive only this side can
// decrypt, for reading in the child process.
func (s *pbsSource) inside(ctx context.Context, r *pbsReader, names []string, archive bool) (*disk.Reader, error) {
	out := &disk.Reader{Command: s.helper, Archive: archive}
	for _, n := range names {
		a, err := r.archive(ctx, n)
		if err != nil {
			return nil, err
		}
		label := strings.TrimSuffix(strings.TrimSuffix(n, ".fidx"), ".didx")
		if !archive {
			label = strings.TrimSuffix(strings.TrimPrefix(label, "drive-"), ".img")
		}
		out.Images = append(out.Images, disk.Image{Name: label, Size: a.size, R: a})
	}
	return out, nil
}

// units returns the sets of files that are read together: all disks of a
// machine, because a volume group can span them, or each archive.
func units(snap Snapshot, files []pbsFile) (sets [][]string, archive bool) {
	if snap.Kind == KindFiles && strings.HasSuffix(snap.Workload, filesSuffix) {
		var disks []string
		for _, f := range files {
			if strings.HasSuffix(f.Filename, ".img.fidx") && !hasNoFiles(f.Filename) {
				disks = append(disks, f.Filename)
			}
		}
		if len(disks) == 0 {
			return nil, false
		}
		sort.Strings(disks)
		return [][]string{disks}, false
	}
	for _, f := range files {
		switch {
		case strings.HasSuffix(f.Filename, ".mpxar.didx"):
			sets = append(sets, []string{f.Filename, strings.TrimSuffix(f.Filename, ".mpxar.didx") + ".ppxar.didx"})
		case strings.HasSuffix(f.Filename, ".pxar.didx"):
			sets = append(sets, []string{f.Filename})
		}
	}
	return sets, true
}

func (s *pbsSource) insideManifest(ctx context.Context, q url.Values, snap Snapshot, files []pbsFile, fn func(Entry) error) error {
	sets, archive := units(snap, files)
	if len(sets) == 0 {
		return &UnsupportedError{Reason: "the snapshot contains no disk with files"}
	}
	r, err := s.openReader(ctx, q)
	if err != nil {
		return err
	}
	defer r.Close()
	readable, problems := 0, []string{}
	var pending []Entry
	for i, names := range sets {
		in, err := s.inside(ctx, r, names, archive)
		if err != nil {
			return err
		}
		in.Dirs = slices.Collect(maps.Keys(snap.Dirs))
		err = in.List(ctx, disk.Handler{
			Volume: func(name, problem string) error {
				if problem == "" {
					readable++
					return nil
				}
				problems = append(problems, name+": "+problem)
				// Counts as a file that could not be read. The machine is not
				// clean just because nobody could look.
				pending = append(pending, Entry{Path: normPath("/" + name + " (" + problem + ")"), Size: 1, Ref: "|"})
				return nil
			},
			File: func(volume string, f disk.File) error {
				return fn(Entry{Path: normPath("/" + volume + f.Path), Size: f.Size, MTime: f.MTime, Token: f.Token,
					Ref: strings.Join([]string{strconv.Itoa(i), volume, f.Ref, strconv.FormatInt(f.Pos, 10)}, "|")})
			},
		})
		if err != nil {
			return err
		}
	}
	if readable == 0 {
		if len(problems) == 0 {
			return &UnsupportedError{Reason: "no file system was found on the disks"}
		}
		return &UnsupportedError{Reason: "no file system on the disks can be read (" + strings.Join(problems, "; ") + ")"}
	}
	for _, e := range pending {
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// wantBatch bounds the request to one child process.
const wantBatch = 100_000

func (s *pbsSource) insideContents(ctx context.Context, q url.Values, snap Snapshot, want []Entry, fn ContentFunc) error {
	files, err := s.files(ctx, q)
	if err != nil {
		return err
	}
	sets, archive := units(snap, files)
	type item struct {
		entry Entry
		disk.Wanted
		pos int64
	}
	bySet := map[int][]item{}
	for _, e := range want {
		p := strings.Split(e.Ref, "|")
		if len(p) != 4 {
			continue
		}
		i, err := strconv.Atoi(p[0])
		pos, err2 := strconv.ParseInt(p[3], 10, 64)
		if err != nil || err2 != nil || i < 0 || i >= len(sets) {
			return fmt.Errorf("invalid file reference %q", e.Ref)
		}
		bySet[i] = append(bySet[i], item{e, disk.Wanted{Volume: p[1], Ref: p[2], Size: e.Size}, pos})
	}
	if len(bySet) == 0 {
		return nil
	}
	r, err := s.openReader(ctx, q)
	if err != nil {
		return err
	}
	defer r.Close()
	for i, names := range sets {
		items := bySet[i]
		if len(items) == 0 {
			continue
		}
		in, err := s.inside(ctx, r, names, archive)
		if err != nil {
			return err
		}
		sort.Slice(items, func(a, b int) bool {
			if items[a].Volume != items[b].Volume {
				return items[a].Volume < items[b].Volume
			}
			return items[a].pos < items[b].pos
		})
		for len(items) > 0 {
			part := items[:min(len(items), wantBatch)]
			items = items[len(part):]
			list := make([]disk.Wanted, len(part))
			for k, it := range part {
				list[k] = it.Wanted
			}
			err := in.Read(ctx, list, disk.Handler{Content: func(k int, body io.Reader) error {
				return fn(part[k].entry, body)
			}})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

var errNoKey = &UnsupportedError{Reason: "the backup is encrypted on the client; add its encryption key to the source"}
