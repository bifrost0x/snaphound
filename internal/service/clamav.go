package service

import (
	"context"
	"errors"
	"os"

	"github.com/bifrost0x/snaphound/internal/engine"
)

// ErrNoClam says that there is no virus scanner to switch on.
var ErrNoClam = errors.New("no virus scanner")

const (
	clamSetting = "clamav"
	// clamDefault is the scanner that compose.yaml starts next to Snaphound.
	clamDefault = "clamav:3310"
)

// ClamAddr is where clamd is reached once the virus scanner is on.
func ClamAddr() string {
	if addr := os.Getenv("SNAPHOUND_CLAMD"); addr != "" {
		return addr
	}
	return clamDefault
}

// ClamOn tells whether the virus scanner is switched on. Until somebody
// uses the switch, an address in the environment counts as on, which is how
// it was turned on before there was a switch.
func (s *Service) ClamOn(ctx context.Context) (bool, error) {
	v, err := s.Store.Setting(ctx, clamSetting)
	if err != nil {
		return false, err
	}
	if v == "" {
		return os.Getenv("SNAPHOUND_CLAMD") != "", nil
	}
	return v == "on", nil
}

// SetClam switches the virus scanner and loads the engines again. The
// scanner of compose.yaml reads the switch from /healthz and starts or stops
// by it. Without a scanner it stays off, because scans would wait for one
// that never comes.
func (s *Service) SetClam(ctx context.Context, on bool) error {
	v, addr := "off", ""
	if on {
		v, addr = "on", ClamAddr()
		if engine.ClamMissing(ctx, addr) {
			return ErrNoClam
		}
	}
	if err := s.Store.SetSetting(ctx, clamSetting, v); err != nil {
		return err
	}
	s.Engines.SetClam(addr)
	return s.ReloadRules(ctx)
}
