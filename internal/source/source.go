// Package source defines how Snaphound reads a backup repository.
//
// An adapter never writes to a repository and never takes a repository lock.
// It answers three questions: which snapshots exist, which files does a
// snapshot contain, and what are the bytes of some of those files.
package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bifrost0x/snaphound/internal/execx"
)

// Workload kinds.
const (
	KindFiles = "files" // file-level backup
	KindImage = "image" // block-level disk image; entries are fixed-size blocks
)

// Snapshot is one point-in-time backup as reported by the repository.
type Snapshot struct {
	ID string // repository-native identifier
	// Workload groups snapshots of the same protected thing. Workload must
	// be stable across syncs.
	Workload     string
	WorkloadName string
	Kind         string
	Label        string
	Time         time.Time
	// Size is the logical size in bytes, 0 when unknown.
	Size int64
	// Verify is what the backup server's own check found, "" where there is
	// no such check.
	Verify string
	// Owner is who the backup belongs to on the backup server, and Crypt the
	// fingerprint of the key it was encrypted with or CryptNone. Both are ""
	// where the source does not tell.
	Owner string
	Crypt string
	// Dirs, if set, holds the directories that somebody is interested in, with
	// all their parents. Manifest may leave out the files in others.
	Dirs map[string]bool
}

// skips tells whether nobody wants to know what is in a directory.
func (s Snapshot) skips(dir string) bool { return s.Dirs != nil && !s.Dirs[dir] }

// CryptNone marks a backup that is known not to be encrypted.
const CryptNone = "none"

// Entry is one regular file (or one block of a disk image) in a snapshot.
type Entry struct {
	Path  string
	Size  int64
	MTime int64 // nanoseconds since the epoch; 0 when unknown
	// ContentID changes exactly when the content changes, if the repository
	// can tell without reading data. Empty otherwise.
	ContentID string
	// Token changes when the file was touched even if size and modification
	// time were put back. A different token leads to a second look at the
	// content, nothing more. Empty when the repository has no such hint.
	Token string
	// Ref is an adapter-private handle used to fetch the content.
	Ref string
}

// ContentFunc receives one file's content. It may stop reading early; the
// adapter discards the rest.
type ContentFunc func(e Entry, r io.Reader) error

// Source reads one repository.
type Source interface {
	// Probe verifies that the repository can be opened with the configured
	// credentials.
	Probe(ctx context.Context) error
	Snapshots(ctx context.Context) ([]Snapshot, error)
	// Manifest calls fn for every regular file in the snapshot.
	Manifest(ctx context.Context, snap Snapshot, fn func(Entry) error) error
	// Contents calls fn for the wanted entries, in any order. all reports
	// that want is the complete manifest, which lets an adapter stream the
	// snapshot in one pass. fn is not called, or gets less than
	// Size bytes, for entries whose content cannot be read.
	Contents(ctx context.Context, snap Snapshot, want []Entry, all bool, fn ContentFunc) error
	// RestoreHint returns the native command that restores path (or the
	// whole snapshot when path is empty). It is shown to the operator and
	// never executed.
	RestoreHint(snap Snapshot, path string) string
}

// ErrNoContent marks a workload whose content cannot be read by this
// adapter; only manifest-level analysis applies.
var ErrNoContent = errors.New("content is not readable for this machine")

// Field describes one configuration value of a source kind.
type Field struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Type   string `json:"type"` // text, password, textarea, select, bool
	Secret bool   `json:"secret"`
	// Target marks where credentials are sent and what proves that it is
	// the right place. Changing it means entering the credentials again.
	Target      bool     `json:"-"`
	Required    bool     `json:"required"`
	Help        string   `json:"help,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Options     []string `json:"options,omitempty"`
	Default     string   `json:"default,omitempty"`
	// More marks a field that most people never need.
	More bool `json:"more,omitempty"`
	// Places lists where the repository has to be for the field to matter.
	// Empty means everywhere.
	Places []string `json:"places,omitempty"`
}

// Place is a location a repository can be in, such as a folder or S3.
type Place struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Prefix is what the location starts with. Unused by kinds that keep
	// the place in a field of its own.
	Prefix      string `json:"prefix,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
}

// Kind describes an adapter.
type Kind struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tools       []string `json:"tools"` // external programs the adapter needs
	Fields      []Field  `json:"fields"`
	// PlaceField holds the location, or the ID of the place if it is a select.
	PlaceField string  `json:"place_field,omitempty"`
	Places     []Place `json:"places,omitempty"`
	Available  bool    `json:"available"`
	Note       string  `json:"note,omitempty"`

	open func(Env, map[string]string, map[string]string) (Source, error)
}

// Env is what the host process provides to an adapter.
type Env struct {
	// WorkDir is a private writable directory for caches and tool state.
	WorkDir string
	// RunDir is a private directory on volatile storage. Credentials that a
	// tool can only take as a file are written here and nowhere else.
	RunDir string
	// AllowedRoots bounds local repository paths. A local path must resolve
	// inside one of them.
	AllowedRoots []string
	// Helper starts the process that parses the disks of virtual machines.
	Helper execx.Cmd
	// Readers is how many pieces of a backup may be fetched at the same time
	// by sources that read piece by piece.
	Readers int
}

var kinds = map[string]*Kind{}

func register(k Kind, open func(Env, map[string]string, map[string]string) (Source, error)) {
	k.open = open
	kinds[k.ID] = &k
}

// Kinds lists all adapters, sorted by name.
func Kinds() []Kind {
	out := make([]Kind, 0, len(kinds))
	for _, k := range kinds {
		kk := *k
		kk.Available, kk.Note = toolsAvailable(kk.Tools)
		out = append(out, kk)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LookupKind returns the adapter description for id.
func LookupKind(id string) (Kind, bool) {
	k, ok := kinds[id]
	if !ok {
		return Kind{}, false
	}
	return *k, true
}

// Validate checks config and secret against the kind's fields and returns
// them split and trimmed. Unknown keys are rejected.
func Validate(kindID string, values map[string]string) (config, secret map[string]string, err error) {
	k, ok := kinds[kindID]
	if !ok {
		return nil, nil, fmt.Errorf("unknown source kind %q", kindID)
	}
	config, secret = map[string]string{}, map[string]string{}
	known := map[string]Field{}
	for _, f := range k.Fields {
		known[f.Key] = f
	}
	for key := range values {
		if _, ok := known[key]; !ok {
			return nil, nil, fmt.Errorf("unknown field %q", key)
		}
	}
	for _, f := range k.Fields {
		v := values[f.Key]
		if f.Type != "textarea" && f.Type != "password" {
			v = strings.TrimSpace(v)
		}
		if strings.ContainsRune(v, 0) {
			return nil, nil, fmt.Errorf("%s contains an invalid character", f.Label)
		}
		if f.Type != "textarea" && strings.ContainsAny(v, "\r\n") {
			return nil, nil, fmt.Errorf("%s must be a single line", f.Label)
		}
		if v == "" {
			if f.Required {
				return nil, nil, fmt.Errorf("%s is required", f.Label)
			}
			continue
		}
		if f.Type == "select" && !contains(f.Options, v) {
			return nil, nil, fmt.Errorf("%s has an unsupported value", f.Label)
		}
		if f.Secret {
			secret[f.Key] = v
		} else {
			config[f.Key] = v
		}
	}
	return config, secret, nil
}

// Open creates the adapter for a stored source.
func Open(kindID string, env Env, config, secret map[string]string) (Source, error) {
	k, ok := kinds[kindID]
	if !ok {
		return nil, fmt.Errorf("unknown source kind %q", kindID)
	}
	return k.open(env, config, secret)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// localPath validates a local repository path against the allowed roots and
// returns its resolved form.
func localPath(env Env, p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path \"%s\" must be absolute", p)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", fmt.Errorf("path \"%s\" is not accessible: %w", p, err)
	}
	for _, root := range env.AllowedRoots {
		r, err := filepath.EvalSymlinks(filepath.Clean(root))
		if err != nil {
			continue
		}
		if resolved == r || strings.HasPrefix(resolved, r+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("path \"%s\" is outside the allowed repository roots (%s)",
		p, strings.Join(env.AllowedRoots, ", "))
}

// streamRate is a conservative guess of how fast a tool streams a snapshot.
const streamRate = 100 << 20 // bytes per second

// preferStream decides between fetching n files with one tool invocation
// each and streaming the whole snapshot once. Opening a repository dominates
// the cost of a single fetch, so many small files are cheaper to stream even
// when most of the stream is thrown away.
func preferStream(n int, snap Snapshot, all bool, perFetch time.Duration) bool {
	if all {
		return true
	}
	fetch := time.Duration(n) * perFetch
	if snap.Size <= 0 {
		return fetch > 5*time.Minute
	}
	return fetch > perFetch+time.Duration(float64(snap.Size)/streamRate*float64(time.Second))
}

func wantSet(want []Entry) map[string]Entry {
	m := make(map[string]Entry, len(want))
	for _, e := range want {
		m[e.Path] = e
	}
	return m
}

// UnsupportedError marks a snapshot that this adapter can never scan, as
// opposed to a transient failure. The snapshot is skipped, not retried.
type UnsupportedError struct{ Reason string }

func (e *UnsupportedError) Error() string { return e.Reason }
