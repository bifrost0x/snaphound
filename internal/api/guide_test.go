package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestTheGuideRemembersWhatWasSettled(t *testing.T) {
	e := newEnv(t)
	e.setup()
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer hook.Close()
	type overview struct {
		Alerts struct{ Channels, Arrived int }
		Guide  struct {
			Skipped []string
			Arrived []int64
			Link    string
		}
	}
	state := func() (o overview) {
		t.Helper()
		if code := e.do("GET", "/api/v1/overview", nil, &o); code != 200 {
			t.Fatalf("overview: %d", code)
		}
		return o
	}
	if o := state(); len(o.Guide.Skipped)+len(o.Guide.Arrived)+o.Alerts.Arrived != 0 {
		t.Fatalf("fresh: %+v", o)
	}
	channel := map[string]any{"name": "phone", "kind": "webhook", "values": map[string]string{"url": hook.URL}, "min_severity": "medium", "enabled": true}
	var made struct{ ID int64 }
	if code := e.do("POST", "/api/v1/channels", channel, &made); code != 201 {
		t.Fatalf("channel: %d", code)
	}
	if code := e.do("PUT", "/api/v1/channels/1/arrived", map[string]bool{"arrived": true}, nil); code != 204 {
		t.Fatalf("arrived: %d", code)
	}
	if code := e.do("PUT", "/api/v1/channels/99/arrived", map[string]bool{"arrived": true}, nil); code != 404 {
		t.Errorf("a channel that does not exist: %d", code)
	}
	if code := e.do("PUT", "/api/v1/guide/steps/self", map[string]bool{"skip": true}, nil); code != 204 {
		t.Errorf("skip: %d", code)
	}
	if code := e.do("PUT", "/api/v1/guide/steps/other", map[string]bool{"skip": true}, nil); code != 400 {
		t.Errorf("unknown step: %d", code)
	}
	if code := e.do("PUT", "/api/v1/guide/link", map[string]string{"url": "javascript:x"}, nil); code != 400 {
		t.Errorf("address: %d", code)
	}
	if o := state(); o.Alerts.Arrived != 1 || !slices.Equal(o.Guide.Skipped, []string{"self"}) {
		t.Errorf("settled: %+v", o)
	}
	// What arrived under the old address says nothing about the new one.
	channel["values"] = map[string]string{"url": hook.URL + "/new"}
	if code := e.do("PUT", "/api/v1/channels/1", channel, nil); code != 204 {
		t.Fatalf("update: %d", code)
	}
	if o := state(); o.Alerts.Arrived != 0 {
		t.Errorf("after the change: %+v", o)
	}
	if code := e.do("PUT", "/api/v1/guide/steps/self", map[string]bool{"skip": false}, nil); code != 204 || len(state().Guide.Skipped) != 0 {
		t.Errorf("needed again: %d", code)
	}
	var viewer struct{ Token string }
	e.do("POST", "/api/v1/tokens", map[string]any{"name": "v", "role": "viewer"}, &viewer)
	e.token = viewer.Token
	for method, path := range map[string]string{"GET": "/api/v1/practice", "PUT": "/api/v1/guide/link"} {
		if code := e.do(method, path, map[string]string{}, nil); viewer.Token == "" || code != 403 {
			t.Errorf("%s %s as a viewer: %d", method, path, code)
		}
	}
}
