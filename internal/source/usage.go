package source

import (
	"context"
	"path/filepath"
	"strings"
)

type sized interface {
	usage(ctx context.Context) (used, total int64, err error)
}

// Usage tells how full the storage of a source is, in bytes. Both are 0 where
// that cannot be told, as for a repository at a cloud provider.
func Usage(ctx context.Context, a Source, cfg map[string]string) (used, total int64, err error) {
	if s, ok := a.(sized); ok {
		return s.usage(ctx)
	}
	for _, key := range []string{"path", "repository"} {
		if p := strings.TrimPrefix(cfg[key], "local:"); filepath.IsAbs(p) {
			used, total = diskUsage(p)
			return used, total, nil
		}
	}
	return 0, 0, nil
}

func (s *pbsSource) usage(ctx context.Context) (used, total int64, err error) {
	var st struct {
		Used  int64 `json:"used"`
		Total int64 `json:"total"`
	}
	if err := s.getJSON(ctx, "status", nil, &st); err != nil {
		return 0, 0, err
	}
	return st.Used, st.Total, nil
}

// Verify states of a snapshot, as the backup server's own check left them.
const (
	VerifyOK     = "ok"
	VerifyFailed = "failed"
	VerifyNone   = "none" // the server can check, and has not
)
