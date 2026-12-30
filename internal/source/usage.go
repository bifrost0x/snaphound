package source

import (
	"context"
	"net/url"
	"strconv"
	"time"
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
	if p := LocalDir(cfg); p != "" {
		used, total = DiskUsage(p)
	}
	return used, total, nil
}

func (s *dirSource) usage(ctx context.Context) (used, total int64, err error) { return s.at.usage(ctx) }
func (s *vzdumpSource) usage(ctx context.Context) (used, total int64, err error) {
	return s.at.usage(ctx)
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

// Task is a task of the backup server that ended with an error.
type Task struct {
	ID     string
	Kind   string // backup, verificationjob, prunejob, syncjob, garbage_collection, ...
	Target string
	Status string
	At     time.Time
}

type tasked interface {
	failedTasks(ctx context.Context, since time.Time) ([]Task, error)
}

// FailedTasks returns the tasks about the datastore of a source that failed
// since a time. It is empty where there are no tasks, and for credentials
// that may not see them.
func FailedTasks(ctx context.Context, a Source, since time.Time) ([]Task, error) {
	if s, ok := a.(tasked); ok {
		return s.failedTasks(ctx, since)
	}
	return nil, nil
}

func (s *pbsSource) failedTasks(ctx context.Context, since time.Time) ([]Task, error) {
	var list []struct {
		UPID   string `json:"upid"`
		Type   string `json:"worker_type"`
		ID     string `json:"worker_id"`
		Status string `json:"status"`
		End    int64  `json:"endtime"`
	}
	q := url.Values{"errors": {"true"}, "store": {s.store}, "since": {strconv.FormatInt(since.Unix(), 10)}, "limit": {"200"}}
	if err := s.getURL(ctx, "https://"+s.server+"/api2/json/nodes/localhost/tasks", q, &list); err != nil {
		return nil, err
	}
	out := make([]Task, 0, len(list))
	for _, t := range list {
		if t.End == 0 {
			continue // still running
		}
		out = append(out, Task{ID: t.UPID, Kind: t.Type, Target: t.ID, Status: t.Status, At: time.Unix(t.End, 0).UTC()})
	}
	return out, nil
}
