//go:build !linux

package disk

// The service runs on Linux. Elsewhere it is only built for development.
func confine() error { return nil }

func landlockVersion() int { return 0 }
