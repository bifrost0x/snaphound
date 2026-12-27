package service

import (
	"context"

	"github.com/bifrost0x/snaphound/internal/analyze"
)

// sensitiveScope names the rule for where sensitive data is looked for. A
// change of the rule gets a new name, and the stored findings follow once.
const sensitiveScope = "2"

func (s *Service) reviseSensitive(ctx context.Context) error {
	done, err := s.Store.Setting(ctx, "sensitive_scope")
	if err != nil || done == sensitiveScope {
		return err
	}
	removed, err := s.Store.ReviseSensitive(ctx, analyze.StillSensitive)
	if err != nil {
		return err
	}
	if removed > 0 {
		s.Log.Info("sensitive-data findings in files that are no longer looked at were removed", "findings", removed)
	}
	return s.Store.SetSetting(ctx, "sensitive_scope", sensitiveScope)
}
