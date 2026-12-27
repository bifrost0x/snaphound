package service

import (
	"slices"
	"testing"
	"time"
)

func TestWorkIsNamedWhileItGoesOnAndAMomentLonger(t *testing.T) {
	s := &Service{works: map[string]work{}}
	if got := s.Working(); len(got) != 0 {
		t.Fatalf("idle: %v", got)
	}
	first, second := s.begin(WorkHunt), s.begin(WorkHunt)
	endSync := s.begin(WorkSync)
	first()
	if got := s.Working(); !slices.Equal(got, []string{WorkHunt, WorkSync}) {
		t.Errorf("at work: %v", got)
	}
	endSync()
	if got := s.Working(); !slices.Contains(got, WorkSync) {
		t.Errorf("just ended: %v", got)
	}
	w := s.works[WorkSync]
	w.ended = time.Now().Add(-workShown)
	s.works[WorkSync] = w
	if got := s.Working(); !slices.Equal(got, []string{WorkHunt}) {
		t.Errorf("one of two hunts goes on: %v", got)
	}
	second()
	if s.works[WorkHunt].running != 0 {
		t.Error("still running")
	}
}
