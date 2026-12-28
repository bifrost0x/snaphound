package service

import (
	"slices"
	"time"
)

// The kinds of work the interface shows while they go on.
const (
	WorkSync      = "sync"      // reads the list of backups of a source
	WorkScan      = "scan"      // reads a backup
	WorkRecheck   = "recheck"   // reads the files of findings again
	WorkDocuments = "documents" // reads documents for sensitive data
	WorkCatchUp   = "catchup"   // checks stored backups with an engine that is new
	WorkCheck     = "check"     // reads a backup again on request
	WorkHunt      = "hunt"      // searches all backups for something
	WorkDrill     = "drill"     // simulates an attack
	WorkReadTest  = "readtest"  // tries a restore
	WorkRules     = "rules"     // loads rules or hash lists
)

// workShown is how long finished work is still named. Much of it takes a
// second, and the interface asks every few seconds.
const workShown = 12 * time.Second

type work struct {
	running int
	ended   time.Time
}

// begin notes that work of a kind goes on until the returned func is called.
func (s *Service) begin(kind string) (end func()) {
	s.workMu.Lock()
	defer s.workMu.Unlock()
	w := s.works[kind]
	w.running++
	s.works[kind] = w
	return func() {
		s.workMu.Lock()
		defer s.workMu.Unlock()
		w := s.works[kind]
		w.running--
		w.ended = time.Now()
		s.works[kind] = w
	}
}

// Working names the kinds of work that go on or ended a moment ago.
func (s *Service) Working() []string {
	s.workMu.Lock()
	defer s.workMu.Unlock()
	out := []string{}
	for kind, w := range s.works {
		if w.running > 0 || time.Since(w.ended) < workShown {
			out = append(out, kind)
		}
	}
	slices.Sort(out)
	return out
}
